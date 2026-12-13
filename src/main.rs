//! Command-line interface for passmanutil.

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use passmanutil::clipboard::SecureClipboard;
use passmanutil::confirm;
use passmanutil::crypto::KdfParams;
use passmanutil::formats::{self, ExportOptions, Format};
use passmanutil::generator;
use passmanutil::insights::{self, InsightOptions, Severity};
use passmanutil::merge::{self, ConflictPolicy, MergeOptions};
use passmanutil::model::{ALL_KINDS, Entry, EntryKind};
use passmanutil::shred;
use passmanutil::storage;
use passmanutil::totp;
use passmanutil::tui;
use passmanutil::util::{self, sanitize_for_terminal as clean};
use passmanutil::vaultfile::VaultSession;

#[derive(Parser)]
#[command(
    name = "passmanutil",
    version,
    about = "Offline password manager: encrypted vault with a terminal UI, import/export/conversion between password managers (logins, notes, cards, identities, SSH keys, passkeys), lossless merge & de-duplication, password insights, generator, TOTP and secure shredding.",
    after_help = "Run without a subcommand to open the interactive terminal UI.\n\nExamples:\n  passmanutil -v my.pmv                      (terminal UI)\n  passmanutil init -v my.pmv\n  passmanutil import chrome_passwords.csv -v my.pmv --shred-source\n  passmanutil audit -v my.pmv --hibp pwned-passwords-sha1-ordered-by-hash-v8.txt\n  passmanutil export -v my.pmv --format bitwarden-json --out bw.json\n  passmanutil generate --words 6\n  passmanutil shred old_export.csv"
)]
struct Cli {
    #[command(flatten)]
    global: Global,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Args)]
struct Global {
    /// Path to the encrypted vault file.
    #[arg(short, long, global = true, env = "PASSMANUTIL_VAULT")]
    vault: Option<PathBuf>,
    /// Read the master password from the first line of standard input
    /// instead of prompting (for scripting).
    #[arg(long, global = true)]
    password_stdin: bool,
}

#[derive(Args, Clone)]
struct MergeArgs {
    /// What to do when the same account has different passwords:
    /// newest (newest becomes current, other kept in history),
    /// existing (keep current, incoming goes to history), keep-both.
    #[arg(long, default_value = "newest")]
    policy: String,
    /// Treat subdomains of the same site as one account
    /// (accounts.google.com == mail.google.com).
    #[arg(long)]
    loose: bool,
}

impl MergeArgs {
    fn options(&self) -> Result<MergeOptions> {
        Ok(MergeOptions { policy: ConflictPolicy::parse(&self.policy)?, loose: self.loose })
    }
}

#[derive(Args, Clone)]
struct ExportArgs {
    /// Do not fold unsupported data (extra URLs, custom fields, tags, TOTP…)
    /// into the notes column.
    #[arg(long)]
    no_fold: bool,
    /// Also fold old passwords (history) into notes for formats without history.
    #[arg(long)]
    include_history: bool,
    /// Also export items that are in the trash.
    #[arg(long)]
    include_trash: bool,
    /// Overwrite the output file if it exists.
    #[arg(long)]
    force: bool,
    /// Do not ask for confirmation before writing an unencrypted file.
    #[arg(long)]
    yes: bool,
}

impl ExportArgs {
    fn options(&self) -> ExportOptions {
        ExportOptions {
            fold_extras: !self.no_fold,
            include_history: self.include_history,
            include_trash: self.include_trash,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Open the interactive terminal UI (the default without a subcommand).
    Tui,
    /// Create a new, empty encrypted vault.
    Init {
        /// Allow a master password that zxcvbn rates as weak (not recommended).
        #[arg(long)]
        allow_weak: bool,
    },
    /// Import an export file from another password manager into the vault,
    /// merging duplicates without losing information.
    Import {
        /// Export file (CSV, JSON or .1pux).
        file: PathBuf,
        /// Input format (auto-detected if omitted). See `formats`.
        #[arg(short, long)]
        format: Option<String>,
        #[command(flatten)]
        merge: MergeArgs,
        /// Show what would happen without changing the vault.
        #[arg(long)]
        dry_run: bool,
        /// Securely shred the plaintext export after a successful import
        /// (asks for confirmation).
        #[arg(long)]
        shred_source: bool,
        /// Create the vault if it does not exist.
        #[arg(long)]
        create: bool,
    },
    /// Export the vault to another password manager's format (PLAINTEXT!).
    Export {
        /// Target format. See `formats`.
        #[arg(short, long)]
        format: String,
        /// Output file.
        #[arg(short, long)]
        out: PathBuf,
        /// Only export entries matching this search text.
        #[arg(long)]
        filter: Option<String>,
        #[command(flatten)]
        export: ExportArgs,
    },
    /// Convert an export file from one format to another without a vault.
    Convert {
        input: PathBuf,
        /// Input format (auto-detected if omitted).
        #[arg(long)]
        from: Option<String>,
        /// Output format.
        #[arg(long)]
        to: String,
        #[arg(short, long)]
        out: PathBuf,
        /// Also merge duplicate entries while converting.
        #[arg(long)]
        dedupe: bool,
        #[command(flatten)]
        merge: MergeArgs,
        #[command(flatten)]
        export: ExportArgs,
    },
    /// Merge several export files (any formats) into one output file or the vault.
    Merge {
        /// Input export files.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Write the merged result to this file instead of the vault.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Output format when using --out.
        #[arg(long, default_value = "native-json")]
        to: String,
        #[command(flatten)]
        merge: MergeArgs,
        #[command(flatten)]
        export: ExportArgs,
    },
    /// Find and merge duplicate entries inside the vault.
    Dedupe {
        #[command(flatten)]
        merge: MergeArgs,
        #[arg(long)]
        dry_run: bool,
    },
    /// List items (secrets are never shown here).
    List {
        /// Optional search text (title, URL, username, folder, tag, id prefix).
        query: Option<String>,
        /// Only items of this kind (login, note, card, identity, sshkey, other).
        #[arg(long)]
        kind: Option<String>,
        /// List the trash instead.
        #[arg(long)]
        trash: bool,
    },
    /// Show one entry.
    Show {
        /// Search text or id.
        query: String,
        /// Reveal the password and hidden fields.
        #[arg(long)]
        reveal: bool,
        /// Also show password history (requires --reveal).
        #[arg(long)]
        history: bool,
    },
    /// Add a new login (or secure note with --kind note) to the vault.
    Add {
        #[arg(long)]
        title: String,
        /// login or note (use the terminal UI for cards, identities and SSH keys).
        #[arg(long, default_value = "login")]
        kind: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        folder: Option<String>,
        /// Generate a random password of this length instead of prompting.
        #[arg(long)]
        generate: Option<usize>,
    },
    /// Change the password of an entry (old one goes to history).
    SetPassword {
        query: String,
        /// Generate a random password of this length instead of prompting.
        #[arg(long)]
        generate: Option<usize>,
    },
    /// Move an item to the trash (or delete it permanently with --permanent).
    Remove {
        query: String,
        /// Delete permanently instead of moving to the trash.
        #[arg(long)]
        permanent: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Restore an item from the trash.
    Restore { query: String },
    /// Permanently delete items in the trash.
    EmptyTrash {
        /// Only items older than the retention period in the settings.
        #[arg(long)]
        expired: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Copy a secret to the clipboard and clear it after a timeout.
    Copy {
        query: String,
        /// What to copy: password (default; card number / private key / note
        /// for other kinds), username, totp, url.
        #[arg(long, default_value = "password")]
        field: String,
        /// Seconds before the clipboard is cleared (default: vault setting).
        #[arg(long)]
        clear_after: Option<u64>,
    },
    /// Show or change vault settings.
    Settings {
        /// Lock the terminal UI after this many idle seconds (0 = never).
        #[arg(long)]
        auto_lock: Option<u64>,
        /// Clear copied secrets after this many seconds (0 = never).
        #[arg(long)]
        clipboard_clear: Option<u64>,
        /// Report passwords older than this many days (0 = off).
        #[arg(long)]
        max_password_age: Option<u32>,
        /// Default generated password length.
        #[arg(long)]
        generator_length: Option<usize>,
        /// Delete trashed items after this many days (0 = keep).
        #[arg(long)]
        trash_retention: Option<u32>,
    },
    /// Password health report: strength, reuse, similarity, breaches, hygiene.
    Audit {
        /// Audit an export file instead of the vault.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Format of --input (auto-detected if omitted).
        #[arg(long)]
        format: Option<String>,
        /// Have I Been Pwned "Pwned Passwords" SHA-1 file (ordered by hash) for offline breach checks.
        #[arg(long, env = "PASSMANUTIL_HIBP_FILE")]
        hibp: Option<PathBuf>,
        /// Plain-text blocklist file (one password per line).
        #[arg(long)]
        blocklist: Option<PathBuf>,
        /// Flag passwords older than this many days (0 = off; default: vault setting or 365).
        #[arg(long)]
        max_age_days: Option<u32>,
        /// Show every entry, not only those with issues.
        #[arg(long)]
        all: bool,
        /// Emit machine-readable JSON (no passwords included).
        #[arg(long)]
        json: bool,
    },
    /// Check the strength of a single password (prompted, never echoed).
    Check {
        /// Have I Been Pwned SHA-1 file for an offline breach check.
        #[arg(long, env = "PASSMANUTIL_HIBP_FILE")]
        hibp: Option<PathBuf>,
    },
    /// Generate random passwords, passphrases or PINs.
    Generate {
        /// Password length.
        #[arg(short, long, default_value_t = 20)]
        length: usize,
        /// Generate a diceware passphrase with this many words instead (EFF large wordlist).
        #[arg(short, long)]
        words: Option<usize>,
        /// Generate a numeric PIN with this many digits.
        #[arg(long)]
        pin: Option<usize>,
        #[arg(long)]
        no_upper: bool,
        #[arg(long)]
        no_lower: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
        /// Avoid look-alike characters (l, 1, I, O, 0 ...).
        #[arg(long)]
        no_ambiguous: bool,
        /// Passphrase word separator.
        #[arg(long, default_value = "-")]
        separator: String,
        /// Capitalize passphrase words.
        #[arg(long)]
        capitalize: bool,
        /// Add a random digit to a passphrase word.
        #[arg(long)]
        number: bool,
        /// How many to generate.
        #[arg(short, long, default_value_t = 1)]
        count: usize,
    },
    /// Show the current TOTP (2FA) code for an entry, or for a secret you enter.
    Totp {
        /// Search text or id; omit to type a secret / otpauth URI.
        query: Option<String>,
    },
    /// Securely overwrite and delete files (asks for confirmation in a dialog box).
    Shred {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Number of overwrite passes (last pass is zeros).
        #[arg(long, default_value_t = shred::DEFAULT_PASSES)]
        passes: u32,
        /// Ask on the terminal instead of showing a dialog box.
        #[arg(long)]
        no_gui: bool,
    },
    /// Change the vault's master password (and optionally KDF strength).
    Passwd {
        /// Argon2id memory in MiB (default 64).
        #[arg(long)]
        kdf_memory_mib: Option<u32>,
        /// Argon2id iterations (default 3).
        #[arg(long)]
        kdf_iterations: Option<u32>,
        #[arg(long)]
        allow_weak: bool,
    },
    /// Show vault statistics and encryption parameters.
    Info,
    /// Verify that the vault decrypts and is well-formed.
    Verify,
    /// Write an encrypted backup copy of the vault.
    Backup {
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// List supported import/export formats.
    Formats {
        /// Show what each format can hold (cards, identities, passkeys, ...).
        #[arg(long)]
        matrix: bool,
    },
}

fn main() {
    storage::harden_process();
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {}", clean(&e.to_string()));
        for cause in e.chain().skip(1) {
            eprintln!("  caused by: {}", clean(&cause.to_string()));
        }
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------- helpers

fn vault_path(g: &Global) -> Result<PathBuf> {
    g.vault.clone().context("no vault given: pass --vault <file> or set PASSMANUTIL_VAULT")
}

/// Vault used by the terminal UI when none is given.
fn default_vault() -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match home {
        Some(h) => PathBuf::from(h).join("passmanutil.pmv"),
        None => PathBuf::from("passmanutil.pmv"),
    }
}

fn read_secret(prompt: &str, g: &Global) -> Result<Zeroizing<String>> {
    if g.password_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).context("cannot read password from stdin")?;
        let pw = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
        line.clear();
        if pw.is_empty() {
            bail!("empty password on stdin");
        }
        return Ok(pw);
    }
    if !std::io::stdin().is_terminal() {
        bail!("no terminal to prompt for the password; use --password-stdin");
    }
    let pw = Zeroizing::new(rpassword::prompt_password(prompt).context("cannot read password")?);
    if pw.is_empty() {
        bail!("empty password");
    }
    Ok(pw)
}

fn new_master_password(g: &Global, allow_weak: bool) -> Result<Zeroizing<String>> {
    let pw = read_secret("New master password: ", g)?;
    if !g.password_stdin {
        let again = read_secret("Repeat master password: ", g)?;
        if *again != *pw {
            bail!("passwords do not match");
        }
    }
    let a = insights::analyze_password(&pw, &["passmanutil", "vault", "password"]);
    if a.score < 3 || a.length < 12 {
        let msg = format!(
            "master password is weak (zxcvbn {}/4, {} chars). Tip: `passmanutil generate --words 6` makes a strong, memorable passphrase.",
            a.score, a.length
        );
        if !allow_weak {
            bail!("{msg} Use --allow-weak to override.");
        }
        eprintln!("warning: {msg}");
    }
    Ok(pw)
}

fn open_session(g: &Global) -> Result<VaultSession> {
    let path = vault_path(g)?;
    if !path.exists() {
        bail!("vault {} does not exist (create it with `passmanutil init -v {}`)", path.display(), path.display());
    }
    let password = read_secret("Master password: ", g)?;
    VaultSession::open(&path, &password)
}

fn matches(e: &Entry, q: &str) -> bool {
    let q = q.to_lowercase();
    e.id.starts_with(&q)
        || e.title.to_lowercase().contains(&q)
        || e.username.to_lowercase().contains(&q)
        || e.email.to_lowercase().contains(&q)
        || e.folder.to_lowercase().contains(&q)
        || e.urls.iter().any(|u| u.to_lowercase().contains(&q))
        || e.tags.iter().any(|t| t.to_lowercase() == q)
}

fn find_one(entries: &[Entry], q: &str, trash: bool) -> Result<usize> {
    if let Some(i) = entries.iter().position(|e| e.id == q) {
        return Ok(i);
    }
    let hits: Vec<usize> =
        entries.iter().enumerate().filter(|(_, e)| e.is_trashed() == trash && matches(e, q)).map(|(i, _)| i).collect();
    match hits.len() {
        0 => bail!("no entry matches '{q}'"),
        1 => Ok(hits[0]),
        n => {
            eprintln!("{n} entries match '{}':", clean(q));
            for &i in hits.iter().take(20) {
                print_row(&entries[i]);
            }
            bail!("be more specific, or use the id shown in the first column")
        }
    }
}

fn print_row(e: &Entry) {
    println!(
        "{}  {:<8}  {:<28}  {:<28}  {}",
        &e.id[..e.id.len().min(8)],
        e.kind.as_str(),
        trunc(&clean(&e.label()), 28),
        trunc(&clean(e.login_name()), 28),
        trunc(&clean(e.primary_url().unwrap_or("")), 40)
    );
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).collect::<String>() + "…" }
}

fn load_input(path: &Path, fmt: Option<&str>) -> Result<formats::Imported> {
    let bytes = storage::read_file_limited(path)?;
    let fmt = fmt.map(Format::parse).transpose()?;
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let imp = formats::import(&bytes, fmt, &name).with_context(|| format!("cannot import {}", path.display()))?;
    for w in &imp.warnings {
        eprintln!("warning: {}", clean(w));
    }
    Ok(imp)
}

fn write_plaintext(out: &Path, data: &[u8], report: &formats::ExportReport, ea: &ExportArgs) -> Result<()> {
    for w in &report.warnings {
        eprintln!("warning: {}", clean(w));
    }
    if !report.skipped.is_empty() {
        eprintln!("{} item(s) cannot be represented in this format and are skipped:", report.skipped.len());
        for (l, r) in report.skipped.iter().take(30) {
            eprintln!("  - {}: {}", clean(l), clean(r));
        }
    }
    let count = report.written;
    if out.exists() && !ea.force {
        bail!("{} already exists (use --force to overwrite)", out.display());
    }
    if !ea.yes {
        eprintln!(
            "About to write {count} entries with UNENCRYPTED passwords to {}.\nAnyone who can read that file can read your passwords.",
            out.display()
        );
        if !confirm::yes_no("Continue?") {
            bail!("cancelled; nothing written");
        }
    }
    storage::write_new_file(out, data, ea.force)?;
    println!("Wrote {count} entries to {}", out.display());
    eprintln!("Reminder: after importing it elsewhere, destroy it with `passmanutil shred {}`", out.display());
    Ok(())
}

fn shred_with_confirmation(files: &[PathBuf], passes: u32, allow_gui: bool) -> Result<()> {
    let mut pre_warnings = Vec::new();
    let mut total: u64 = 0;
    for f in files {
        pre_warnings.extend(shred::preflight(f)?);
        total += std::fs::metadata(f)?.len();
    }
    let list = files.iter().map(|f| format!("  • {}", f.display())).collect::<Vec<_>>().join("\n");
    let message = format!(
        "Permanently destroy {} file(s) ({} bytes)?\n\n{}\n\nThe contents will be overwritten {} time(s) and deleted. This CANNOT be undone.\n\n{}",
        files.len(),
        total,
        list,
        passes,
        shred::caveats()
    );
    for w in &pre_warnings {
        eprintln!("warning: {w}");
    }
    if !confirm::confirm("passmanutil – confirm secure delete", &message, "Shred", "SHRED", allow_gui) {
        bail!("shred cancelled; no files were changed");
    }
    let mut failed = 0;
    for f in files {
        match shred::shred_file(f, passes) {
            Ok(o) => println!("shredded {} ({} bytes, {} passes)", f.display(), o.bytes, passes),
            Err(e) => {
                failed += 1;
                eprintln!("error: {}: {e:#}", f.display());
            }
        }
    }
    if failed > 0 {
        bail!("{failed} file(s) could not be shredded");
    }
    Ok(())
}

/// Wait until the clipboard clear is due, or until any key is pressed.
/// Raw mode makes Ctrl-C a key press, so it clears instead of killing us.
fn wait_and_clear(cb: &mut SecureClipboard) {
    use passmanutil::tui::app::poll_any_key;
    let raw = std::io::stdin().is_terminal() && ratatui::crossterm::terminal::enable_raw_mode().is_ok();
    while cb.has_pending() {
        if raw {
            if poll_any_key(std::time::Duration::from_millis(200)) {
                cb.clear_now();
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        cb.tick();
    }
    if raw {
        let _ = ratatui::crossterm::terminal::disable_raw_mode();
    }
}

fn print_merge_report(r: &merge::MergeReport) {
    println!("{}", r.summary());
    for d in r.details.iter().take(50) {
        println!("  - {d}");
    }
    if r.details.len() > 50 {
        println!("  … and {} more", r.details.len() - 50);
    }
}

// ---------------------------------------------------------------- commands

fn run(cli: Cli) -> Result<()> {
    let g = &cli.global;
    let Some(cmd) = cli.cmd else {
        return tui::run(g.vault.clone().unwrap_or_else(default_vault));
    };
    match cmd {
        Cmd::Tui => tui::run(g.vault.clone().unwrap_or_else(default_vault))?,
        Cmd::Formats { matrix } => {
            if matrix {
                print!("{:<16}", "format");
                for h in formats::MATRIX_HEADER {
                    print!(" {h:<7}");
                }
                println!();
                for f in formats::ALL_FORMATS {
                    print!("{:<16}", f.id());
                    for c in formats::matrix_row(*f) {
                        print!(" {c:<7}");
                    }
                    println!();
                }
                println!(
                    "\n✓ supported, · not supported. note = secure-note items, ident = identities, urls+ = several URLs per login,"
                );
                println!("passkey: ✓ = including the private key, meta = metadata only.");
                println!("Data a target cannot hold is folded into notes unless --no-fold is given; private passkey");
                println!("keys are only written to formats that use the same key encoding.");
                return Ok(());
            }
            println!("{:<16} {:<7} {:<7} description", "id", "import", "export");
            for f in formats::ALL_FORMATS {
                println!(
                    "{:<16} {:<7} {:<7} {}",
                    f.id(),
                    "yes",
                    if f.can_export() { "yes" } else { "no" },
                    f.description()
                );
            }
            println!(
                "\nAliases: edge/brave/opera/vivaldi=chrome, safari/icloud=apple-csv, bitwarden=bitwarden-csv, 1password=1password-csv, 1pux=1password-1pux, proton=protonpass-csv"
            );
            println!("Use `formats --matrix` to see which item types each format can hold.");
        }
        Cmd::Init { allow_weak } => {
            let path = vault_path(g)?;
            if path.exists() {
                bail!("{} already exists; refusing to overwrite an existing vault", path.display());
            }
            let pw = new_master_password(g, allow_weak)?;
            let params = KdfParams::default();
            VaultSession::create(&path, &pw, params)?;
            println!(
                "Created encrypted vault {} (Argon2id m={} MiB t={} p={}, XChaCha20-Poly1305)",
                path.display(),
                params.m_cost_kib / 1024,
                params.t_cost,
                params.p_cost
            );
            println!("There is NO way to recover the vault without the master password. Keep a backup of both.");
        }
        Cmd::Import { file, format, merge: ma, dry_run, shred_source, create } => {
            let opts = ma.options()?;
            let imp = load_input(&file, format.as_deref())?;
            let n = imp.entries.len();
            println!(
                "Read {n} items from {} (format: {})",
                file.display(),
                imp.detected.map(|f| f.id()).unwrap_or("?")
            );
            let path = vault_path(g)?;
            let mut s = if !path.exists() && create {
                let pw = new_master_password(g, false)?;
                VaultSession::new_unsaved(&path, &pw, KdfParams::default())?
            } else {
                open_session(g)?
            };
            let report = merge::merge_into(&mut s.vault.entries, imp.entries, opts);
            print_merge_report(&report);
            if dry_run {
                println!("(dry run: vault not modified)");
                return Ok(());
            }
            s.save()?;
            println!(
                "Vault saved ({} items). Previous version kept as {}",
                s.vault.live().count(),
                storage::backup_path(&s.path).display()
            );
            if shred_source {
                shred_with_confirmation(&[file], shred::DEFAULT_PASSES, true)?;
            } else {
                eprintln!(
                    "Tip: the export file contains plaintext passwords; remove it with `passmanutil shred {}`",
                    file.display()
                );
            }
        }
        Cmd::Export { format, out, filter, export } => {
            let fmt = Format::parse(&format)?;
            if !fmt.can_export() {
                bail!("{} cannot be exported", fmt.id());
            }
            let s = open_session(g)?;
            let entries: Vec<Entry> = s
                .vault
                .entries
                .iter()
                .filter(|e| filter.as_ref().map(|q| matches(e, q)).unwrap_or(true))
                .cloned()
                .collect();
            let (data, report) = formats::export(&entries, fmt, export.options())?;
            let data = Zeroizing::new(data);
            write_plaintext(&out, &data, &report, &export)?;
        }
        Cmd::Convert { input, from, to, out, dedupe, merge: ma, export } => {
            let fmt = Format::parse(&to)?;
            if !fmt.can_export() {
                bail!("{} cannot be written", fmt.id());
            }
            let imp = load_input(&input, from.as_deref())?;
            let mut entries = imp.entries;
            if dedupe {
                let (e, r) = merge::dedupe(entries, ma.options()?);
                print_merge_report(&r);
                entries = e;
            }
            let (data, report) = formats::export(&entries, fmt, export.options())?;
            let data = Zeroizing::new(data);
            write_plaintext(&out, &data, &report, &export)?;
        }
        Cmd::Merge { inputs, out, to, merge: ma, export } => {
            let opts = ma.options()?;
            let mut all = Vec::new();
            for f in &inputs {
                let imp = load_input(f, None)?;
                println!("Read {} items from {}", imp.entries.len(), f.display());
                let r = merge::merge_into(&mut all, imp.entries, opts);
                print_merge_report(&r);
            }
            match out {
                Some(out) => {
                    let fmt = Format::parse(&to)?;
                    let (data, report) = formats::export(&all, fmt, export.options())?;
                    let data = Zeroizing::new(data);
                    write_plaintext(&out, &data, &report, &export)?;
                }
                None => {
                    let mut s = open_session(g)?;
                    let r = merge::merge_into(&mut s.vault.entries, all, opts);
                    print_merge_report(&r);
                    s.save()?;
                    println!("Vault saved ({} items)", s.vault.live().count());
                }
            }
        }
        Cmd::Dedupe { merge: ma, dry_run } => {
            let mut s = open_session(g)?;
            let before = s.vault.live().count();
            let entries = std::mem::take(&mut s.vault.entries);
            let (entries, r) = merge::dedupe(entries, ma.options()?);
            s.vault.entries = entries;
            print_merge_report(&r);
            let after = s.vault.live().count();
            println!("{before} -> {after} items");
            if dry_run {
                println!("(dry run: vault not modified)");
            } else if after != before || r.merged_identical > 0 {
                s.save()?;
                println!("Vault saved.");
            }
        }
        Cmd::List { query, kind, trash } => {
            let s = open_session(g)?;
            let kind = kind.map(|k| EntryKind::parse(&k));
            let mut rows: Vec<&Entry> = s
                .vault
                .entries
                .iter()
                .filter(|e| e.is_trashed() == trash)
                .filter(|e| kind.map(|k| e.kind == k).unwrap_or(true))
                .filter(|e| query.as_ref().map(|q| matches(e, q)).unwrap_or(true))
                .collect();
            rows.sort_by_cached_key(|e| e.label().to_lowercase());
            for e in &rows {
                print_row(e);
            }
            let n = rows.len();
            println!("{n} item{}", if n == 1 { "" } else { "s" });
        }
        Cmd::Show { query, reveal, history } => {
            let s = open_session(g)?;
            let e = &s.vault.entries
                [find_one(&s.vault.entries, &query, false).or_else(|_| find_one(&s.vault.entries, &query, true))?];
            if reveal && e.reprompt && !g.password_stdin {
                let pw = read_secret("This item asks for the master password again: ", g)?;
                if !s.verify_password(&pw) {
                    bail!("wrong master password");
                }
            }
            println!("id             {}", e.id);
            for line in tui::view::detail_text(e, reveal) {
                println!("{line}");
            }
            if !e.password_history.is_empty() && reveal && history {
                println!("\nPassword history:");
                for h in &e.password_history {
                    println!(
                        "  {}  {}",
                        h.retired.map(util::fmt_date).unwrap_or_else(|| "?".into()),
                        clean(&h.password)
                    );
                }
            } else if !e.password_history.is_empty() {
                println!("(use --reveal --history to see previous passwords)");
            }
        }
        Cmd::Add { title, kind, url, username, email, notes, folder, generate } => {
            let kind = match EntryKind::parse(&kind) {
                k @ (EntryKind::Login | EntryKind::Note) => k,
                _ => bail!("--kind must be login or note here; use the terminal UI for cards, identities and SSH keys"),
            };
            let mut s = open_session(g)?;
            let mut e = Entry::new_kind(kind);
            e.title = title;
            if let Some(u) = url {
                e.add_url(&u);
            }
            e.username = username.unwrap_or_default();
            e.email = email.unwrap_or_default();
            e.notes = notes.unwrap_or_default();
            e.folder = folder.unwrap_or_default();
            if kind == EntryKind::Login {
                e.password = match generate {
                    Some(len) => generator::password(&generator::PasswordSpec { length: len, ..Default::default() })?.0,
                    None => {
                        if g.password_stdin {
                            bail!("with --password-stdin, use --generate for new entries");
                        }
                        let pw = Zeroizing::new(rpassword::prompt_password("Password for the new entry: ")?);
                        pw.to_string()
                    }
                };
            }
            let now = util::now();
            e.created = Some(now);
            e.modified = Some(now);
            if !e.password.is_empty() {
                e.password_changed = Some(now);
                let a = insights::analyze_password(&e.password, &[]);
                if a.score < 3 {
                    eprintln!("warning: this password is weak (zxcvbn {}/4)", a.score);
                }
            }
            e.add_source("manual");
            println!("Added {} ({})", clean(&e.label()), &e.id[..8]);
            s.vault.entries.push(e);
            s.save()?;
        }
        Cmd::SetPassword { query, generate } => {
            let mut s = open_session(g)?;
            let i = find_one(&s.vault.entries, &query, false)?;
            let newpw = match generate {
                Some(len) => generator::password(&generator::PasswordSpec { length: len, ..Default::default() })?.0,
                None => {
                    let pw = Zeroizing::new(rpassword::prompt_password("New password: ")?);
                    pw.to_string()
                }
            };
            let now = util::now();
            let e = &mut s.vault.entries[i];
            let old = std::mem::replace(&mut e.password, newpw);
            e.add_history(&old, Some(now));
            e.password_changed = Some(now);
            e.modified = Some(now);
            println!("Password updated for {} (previous one kept in history)", clean(&e.label()));
            s.save()?;
        }
        Cmd::Remove { query, permanent, yes } => {
            let mut s = open_session(g)?;
            let i = find_one(&s.vault.entries, &query, false).or_else(|_| find_one(&s.vault.entries, &query, true))?;
            print_row(&s.vault.entries[i]);
            if permanent || s.vault.entries[i].is_trashed() {
                if !yes && !confirm::yes_no("Delete this item permanently?") {
                    bail!("cancelled");
                }
                s.vault.entries.remove(i);
                s.save()?;
                println!("Deleted. (The previous vault version is in {})", storage::backup_path(&s.path).display());
            } else {
                s.vault.entries[i].deleted = Some(util::now());
                s.save()?;
                println!("Moved to the trash (undo with `passmanutil restore`).");
            }
        }
        Cmd::Restore { query } => {
            let mut s = open_session(g)?;
            let i = find_one(&s.vault.entries, &query, true)?;
            s.vault.entries[i].deleted = None;
            s.save()?;
            println!("Restored {}", clean(&s.vault.entries[i].label()));
        }
        Cmd::EmptyTrash { expired, yes } => {
            let mut s = open_session(g)?;
            let days = if expired { s.vault.settings.trash_retention_days } else { 0 };
            if expired && days == 0 {
                println!("Trash retention is off (0 days); nothing to do.");
                return Ok(());
            }
            let n = s.vault.entries.iter().filter(|e| e.is_trashed()).count();
            if n == 0 {
                println!("The trash is empty.");
                return Ok(());
            }
            if !expired && !yes && !confirm::yes_no(&format!("Permanently delete {n} item(s) in the trash?")) {
                bail!("cancelled");
            }
            let removed = s.vault.purge_trash(days);
            s.save()?;
            println!("Deleted {removed} item(s) permanently.");
        }
        Cmd::Copy { query, field, clear_after } => {
            let mut s = open_session(g)?;
            let i = find_one(&s.vault.entries, &query, false)?;
            let e = &s.vault.entries[i];
            let secret = matches!(field.as_str(), "password" | "totp");
            if secret && e.reprompt && !g.password_stdin {
                let pw = read_secret("This item asks for the master password again: ", g)?;
                if !s.verify_password(&pw) {
                    bail!("wrong master password");
                }
            }
            let value = Zeroizing::new(match field.as_str() {
                "password" => {
                    tui::app::primary_secret(e).map(|(_, v)| v).context("this item has no password or secret")?
                }
                "username" => {
                    if e.login_name().is_empty() {
                        bail!("this item has no username");
                    }
                    e.login_name().to_string()
                }
                "url" => e.primary_url().context("this item has no URL")?.to_string(),
                "totp" => {
                    if e.totp.is_empty() {
                        bail!("this item has no TOTP secret");
                    }
                    let cfg = totp::parse(&e.totp)?;
                    totp::totp_at(&cfg, util::now().max(0) as u64).0
                }
                other => bail!("unknown field '{other}' (use password, username, totp or url)"),
            });
            let secs = clear_after.unwrap_or(s.vault.settings.clipboard_clear_secs);
            let label = e.label();
            s.vault.entries[i].last_used = Some(util::now());
            let mut cb = SecureClipboard::new();
            cb.copy(&value, if secret { secs } else { 0 })?;
            drop(value);
            let _ = s.save();
            drop(s); // forget the decrypted vault while we wait
            println!("Copied the {field} of {} to the clipboard.", clean(&label));
            if secret && secs > 0 {
                println!("It will be cleared in {secs} s; press any key to clear it now.");
                wait_and_clear(&mut cb);
                println!("Clipboard cleared.");
            } else {
                // On X11/Wayland the clipboard is owned by this process: give
                // clipboard managers a moment to take it over.
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        }
        Cmd::Settings { auto_lock, clipboard_clear, max_password_age, generator_length, trash_retention } => {
            let mut s = open_session(g)?;
            let changed = auto_lock.is_some()
                || clipboard_clear.is_some()
                || max_password_age.is_some()
                || generator_length.is_some()
                || trash_retention.is_some();
            let st = &mut s.vault.settings;
            if let Some(v) = auto_lock {
                if v != 0 && v < 30 {
                    bail!("--auto-lock must be 0 (off) or at least 30 seconds");
                }
                st.auto_lock_secs = v;
            }
            if let Some(v) = clipboard_clear {
                st.clipboard_clear_secs = v;
            }
            if let Some(v) = max_password_age {
                st.max_password_age_days = v;
            }
            if let Some(v) = generator_length {
                if !(8..=256).contains(&v) {
                    bail!("--generator-length must be 8-256");
                }
                st.generator_length = v;
            }
            if let Some(v) = trash_retention {
                st.trash_retention_days = v;
            }
            println!("auto-lock          {} s", st.auto_lock_secs);
            println!("clipboard-clear    {} s", st.clipboard_clear_secs);
            println!("max-password-age   {} days", st.max_password_age_days);
            println!("generator-length   {}", st.generator_length);
            println!("trash-retention    {} days", st.trash_retention_days);
            if changed {
                s.save()?;
                println!("Settings saved.");
            }
        }
        Cmd::Audit { input, format, hibp, blocklist, max_age_days, all, json } => {
            let (entries, default_age) = match &input {
                Some(f) => (load_input(f, format.as_deref())?.entries, 365),
                None => {
                    let s = open_session(g)?;
                    (s.vault.entries.clone(), s.vault.settings.max_password_age_days)
                }
            };
            let opts = InsightOptions { hibp_file: hibp, blocklist, max_age_days: max_age_days.unwrap_or(default_age) };
            let r = insights::report(&entries, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
                return Ok(());
            }
            print_audit(&r, all);
        }
        Cmd::Check { hibp } => {
            let pw = read_secret("Password to check (not echoed): ", g)?;
            let a = insights::analyze_password(&pw, &[]);
            let verdict = ["very weak", "weak", "fair", "strong", "very strong"][a.score as usize];
            println!("Strength:        {verdict} (zxcvbn score {}/4)", a.score);
            println!("Length:          {} characters", a.length);
            println!("Guesses needed:  ~10^{:.1} (≈{:.0} bits)", a.guesses_log10, a.bits);
            println!("Time to crack:");
            println!("  online attack, unthrottled (10/s):      {}", a.crack_time_online);
            println!("  offline, slow hash (10k/s, e.g. bcrypt): {}", a.crack_time_offline_slow);
            println!("  offline, fast hash (10^10/s, e.g. MD5): {}", a.crack_time_offline_fast);
            if let Some(w) = &a.warning {
                println!("Warning:         {w}");
            }
            for s in &a.suggestions {
                println!("Suggestion:      {s}");
            }
            if a.length < 15 {
                println!(
                    "Note:            NIST SP 800-63B-4 asks for at least 15 characters for passwords used without 2FA."
                );
            }
            if let Some(h) = hibp {
                let mut f = insights::PwnedFile::open(&h)?;
                match f.count(&pw)? {
                    0 => println!("Breach check:    not found in the Pwned Passwords file"),
                    n => println!("Breach check:    FOUND {n} times in known breaches — do not use this password"),
                }
            }
        }
        Cmd::Generate {
            length,
            words,
            pin,
            no_upper,
            no_lower,
            no_digits,
            no_symbols,
            no_ambiguous,
            separator,
            capitalize,
            number,
            count,
        } => {
            if count == 0 || count > 1000 {
                bail!("--count must be between 1 and 1000");
            }
            let mut bits = 0.0;
            for _ in 0..count {
                let (s, b) = if let Some(n) = pin {
                    generator::pin(n)?
                } else if let Some(w) = words {
                    generator::passphrase(&generator::PassphraseSpec {
                        words: w,
                        separator: separator.clone(),
                        capitalize,
                        add_number: number,
                    })?
                } else {
                    generator::password(&generator::PasswordSpec {
                        length,
                        lower: !no_lower,
                        upper: !no_upper,
                        digits: !no_digits,
                        symbols: !no_symbols,
                        avoid_ambiguous: no_ambiguous,
                    })?
                };
                let s = Zeroizing::new(s);
                println!("{}", s.as_str());
                bits = b;
            }
            eprintln!("(≈{bits:.0} bits of entropy each, from the OS CSPRNG)");
        }
        Cmd::Totp { query } => {
            let (secret, label) = match query {
                Some(q) => {
                    let s = open_session(g)?;
                    let e = &s.vault.entries[find_one(&s.vault.entries, &q, false)?];
                    if e.totp.is_empty() {
                        bail!("{} has no TOTP secret stored", clean(&e.label()));
                    }
                    (Zeroizing::new(e.totp.clone()), e.label())
                }
                None => (read_secret("TOTP secret or otpauth:// URI: ", g)?, "secret".to_string()),
            };
            let cfg = totp::parse(&secret)?;
            let now = util::now().max(0) as u64;
            let (code, left) = totp::totp_at(&cfg, now);
            let (next, _) = totp::totp_at(&cfg, now + cfg.period);
            println!("{}: {code}  (valid {left}s more; next: {next})", clean(&label));
        }
        Cmd::Shred { files, passes, no_gui } => {
            shred_with_confirmation(&files, passes, !no_gui)?;
        }
        Cmd::Passwd { kdf_memory_mib, kdf_iterations, allow_weak } => {
            let mut s = open_session(g)?;
            eprintln!("Vault unlocked. Now choose the new master password.");
            let newpw = new_master_password(g, allow_weak)?;
            let mut params = s.params();
            if let Some(m) = kdf_memory_mib {
                params.m_cost_kib = m.checked_mul(1024).context("memory too large")?;
            }
            if let Some(t) = kdf_iterations {
                params.t_cost = t;
            }
            s.change_password(&newpw, params)?;
            println!(
                "Master password changed. Note: {} still opens with the OLD password; shred it once you have verified the new one.",
                storage::backup_path(&s.path).display()
            );
        }
        Cmd::Info => {
            let s = open_session(g)?;
            let v = &s.vault;
            let p = s.params();
            println!("Vault:        {}", s.path.display());
            println!(
                "Encryption:   XChaCha20-Poly1305, key from Argon2id (m={} MiB, t={}, p={})",
                p.m_cost_kib / 1024,
                p.t_cost,
                p.p_cost
            );
            println!("Format:       version {}", v.format_version);
            println!(
                "Items:        {} ({} in trash)",
                v.live().count(),
                v.entries.iter().filter(|e| e.is_trashed()).count()
            );
            let parts: Vec<String> = ALL_KINDS
                .iter()
                .map(|k| format!("{} {}", v.live().filter(|e| e.kind == *k).count(), k.display().to_lowercase()))
                .collect();
            println!("  {}", parts.join(", "));
            println!("  with TOTP: {}", v.live().filter(|e| !e.totp.is_empty()).count());
            println!("  passkeys: {}", v.live().map(|e| e.passkeys.len()).sum::<usize>());
            println!(
                "  flagged for review: {}",
                v.live()
                    .filter(|e| e.tags.iter().any(|t| t == merge::CONFLICT_TAG || t == merge::POSSIBLE_DUP_TAG))
                    .count()
            );
            println!("Created:      {}", v.created.map(util::fmt_time).unwrap_or_default());
            println!("Modified:     {}", v.modified.map(util::fmt_time).unwrap_or_default());
        }
        Cmd::Verify => {
            let s = open_session(g)?;
            let mut ids = std::collections::HashSet::new();
            let dups = s.vault.entries.iter().filter(|e| !ids.insert(e.id.clone())).count();
            println!("OK: vault decrypted and authenticated; {} items", s.vault.entries.len());
            if dups > 0 {
                println!("warning: {dups} duplicate item id(s)");
            }
        }
        Cmd::Backup { out, force } => {
            let path = vault_path(g)?;
            let data = storage::read_file_limited(&path)?;
            if !passmanutil::crypto::is_vault(&data) {
                bail!("{} is not a vault", path.display());
            }
            storage::write_new_file(&out, &data, force)?;
            println!("Encrypted backup written to {} (opens with the same master password)", out.display());
        }
    }
    Ok(())
}

fn print_audit(r: &insights::Report, all: bool) {
    println!("Password health: {}/100", r.health_score);
    println!("Logins analysed: {} ({} with 2FA/TOTP stored)", r.total_logins, r.with_totp);
    println!("Breach check:    {}", r.breach_check);
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    println!(
        "Issues: {} breached, {} blocklisted, {} weak, {} fair, {} reused, {} similar, {} short, {} contain names, {} http, {} empty, {} old",
        c("breached"),
        c("blocklisted"),
        c("weak"),
        c("fair"),
        c("reused"),
        c("similar"),
        c("short"),
        c("personal"),
        c("http"),
        c("empty"),
        c("old")
    );
    if !r.reused_groups.is_empty() {
        println!("\nReused passwords ({} groups):", r.reused_groups.len());
        for g in r.reused_groups.iter().take(25) {
            println!("  • {}", g.join(" | "));
        }
    }
    if !r.similar_groups.is_empty() {
        println!("\nNear-identical passwords ({} groups):", r.similar_groups.len());
        for g in r.similar_groups.iter().take(25) {
            println!("  • {}", g.join(" | "));
        }
    }
    println!("\nPer entry (most severe first):");
    for e in &r.entries {
        let shown: Vec<&insights::Issue> = e.issues.iter().filter(|i| all || i.severity != Severity::Info).collect();
        if shown.is_empty() && !all {
            continue;
        }
        let score = e.analysis.as_ref().map(|a| format!("score {}/4, {} chars", a.score, a.length)).unwrap_or_default();
        println!("- {} ({}) [{}]", e.label, e.login, score);
        for i in &e.issues {
            println!("    {:<8} {}", i.severity.as_str(), i.message);
        }
    }
    println!(
        "\nMethod: zxcvbn guess estimation (Wheeler, USENIX Security 2016); length/blocklist rules from NIST SP 800-63B-4. Everything runs offline."
    );
}
