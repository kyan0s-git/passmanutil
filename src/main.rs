//! Command-line interface for passmanutil.

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use passmanutil::confirm;
use passmanutil::crypto::KdfParams;
use passmanutil::formats::{self, ExportOptions, Format};
use passmanutil::generator;
use passmanutil::insights::{self, InsightOptions, Severity};
use passmanutil::merge::{self, ConflictPolicy, MergeOptions};
use passmanutil::model::{Entry, Vault};
use passmanutil::shred;
use passmanutil::storage;
use passmanutil::totp;
use passmanutil::util::{self, sanitize_for_terminal as clean};
use passmanutil::vaultfile;

#[derive(Parser)]
#[command(
    name = "passmanutil",
    version,
    about = "Offline password manager utility: encrypted vault, import/export between password managers, lossless merge & de-duplication, password insights, generator, TOTP and secure shredding.",
    after_help = "Examples:\n  passmanutil init -v my.pmv\n  passmanutil import chrome_passwords.csv -v my.pmv --shred-source\n  passmanutil audit -v my.pmv --hibp pwned-passwords-sha1-ordered-by-hash-v8.txt\n  passmanutil export -v my.pmv --format bitwarden-json --out bw.json\n  passmanutil generate --words 6\n  passmanutil shred old_export.csv"
)]
struct Cli {
    #[command(flatten)]
    global: Global,
    #[command(subcommand)]
    cmd: Cmd,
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
    /// Overwrite the output file if it exists.
    #[arg(long)]
    force: bool,
    /// Do not ask for confirmation before writing an unencrypted file.
    #[arg(long)]
    yes: bool,
}

impl ExportArgs {
    fn options(&self) -> ExportOptions {
        ExportOptions { fold_extras: !self.no_fold, include_history: self.include_history }
    }
}

#[derive(Subcommand)]
enum Cmd {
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
    /// List entries (passwords are never shown here).
    List {
        /// Optional search text (title, URL, username, folder, tag, id prefix).
        query: Option<String>,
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
    /// Add a new login to the vault.
    Add {
        #[arg(long)]
        title: String,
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
    /// Remove an entry from the vault.
    Remove {
        query: String,
        #[arg(long)]
        yes: bool,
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
        /// Flag passwords older than this many days (informational, 0 = off).
        #[arg(long, default_value_t = 365)]
        max_age_days: u32,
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
    Formats,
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

struct Session {
    path: PathBuf,
    vault: Vault,
    password: Zeroizing<String>,
    params: KdfParams,
}

impl Session {
    fn open(g: &Global) -> Result<Session> {
        let path = vault_path(g)?;
        if !path.exists() {
            bail!("vault {} does not exist (create it with `passmanutil init -v {}`)", path.display(), path.display());
        }
        let password = read_secret("Master password: ", g)?;
        let (vault, params) = vaultfile::load(&path, &password)?;
        Ok(Session { path, vault, password, params })
    }

    fn save(&mut self) -> Result<()> {
        self.vault.touch();
        vaultfile::save(&self.path, &self.vault, &self.password, &self.params)
    }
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

fn find_one(v: &Vault, q: &str) -> Result<usize> {
    if let Some(i) = v.find_by_id(q) {
        return Ok(i);
    }
    let hits: Vec<usize> = v.entries.iter().enumerate().filter(|(_, e)| matches(e, q)).map(|(i, _)| i).collect();
    match hits.len() {
        0 => bail!("no entry matches '{q}'"),
        1 => Ok(hits[0]),
        n => {
            eprintln!("{n} entries match '{}':", clean(q));
            for &i in hits.iter().take(20) {
                print_row(&v.entries[i]);
            }
            bail!("be more specific, or use the id shown in the first column")
        }
    }
}

fn print_row(e: &Entry) {
    println!(
        "{}  {:<28}  {:<28}  {}",
        &e.id[..e.id.len().min(8)],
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

fn write_plaintext(out: &Path, data: &[u8], warnings: &[String], ea: &ExportArgs, count: usize) -> Result<()> {
    for w in warnings {
        eprintln!("warning: {w}");
    }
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
    eprintln!(
        "Reminder: after importing it elsewhere, destroy it with `passmanutil shred {}`",
        out.display()
    );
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
    match cli.cmd {
        Cmd::Formats => {
            println!("{:<16} {:<7} {:<7} description", "id", "import", "export");
            for f in formats::ALL_FORMATS {
                println!("{:<16} {:<7} {:<7} {}", f.id(), "yes", if f.can_export() { "yes" } else { "no" }, f.description());
            }
            println!("\nAliases: edge/brave/opera/vivaldi=chrome, safari/icloud=apple-csv, bitwarden=bitwarden-csv, 1password=1password-csv, 1pux=1password-1pux");
        }
        Cmd::Init { allow_weak } => {
            let path = vault_path(g)?;
            if path.exists() {
                bail!("{} already exists; refusing to overwrite an existing vault", path.display());
            }
            let pw = new_master_password(g, allow_weak)?;
            let params = KdfParams::default();
            vaultfile::save(&path, &Vault::new(), &pw, &params)?;
            println!("Created encrypted vault {} (Argon2id m={} MiB t={} p={}, XChaCha20-Poly1305)", path.display(), params.m_cost_kib / 1024, params.t_cost, params.p_cost);
            println!("There is NO way to recover the vault without the master password. Keep a backup of both.");
        }
        Cmd::Import { file, format, merge: ma, dry_run, shred_source, create } => {
            let opts = ma.options()?;
            let imp = load_input(&file, format.as_deref())?;
            let n = imp.entries.len();
            println!("Read {n} entries from {} (format: {})", file.display(), imp.detected.map(|f| f.id()).unwrap_or("?"));
            let path = vault_path(g)?;
            let mut s = if !path.exists() && create {
                let pw = new_master_password(g, false)?;
                Session { path, vault: Vault::new(), password: pw, params: KdfParams::default() }
            } else {
                Session::open(g)?
            };
            let report = merge::merge_into(&mut s.vault.entries, imp.entries, opts);
            print_merge_report(&report);
            if dry_run {
                println!("(dry run: vault not modified)");
                return Ok(());
            }
            s.save()?;
            println!("Vault saved ({} entries). Previous version kept as {}", s.vault.entries.len(), storage::backup_path(&s.path).display());
            if shred_source {
                shred_with_confirmation(&[file], shred::DEFAULT_PASSES, true)?;
            } else {
                eprintln!("Tip: the export file contains plaintext passwords; remove it with `passmanutil shred {}`", file.display());
            }
        }
        Cmd::Export { format, out, filter, export } => {
            let fmt = Format::parse(&format)?;
            if !fmt.can_export() {
                bail!("{} cannot be exported", fmt.id());
            }
            let s = Session::open(g)?;
            let entries: Vec<Entry> = s.vault.entries.iter().filter(|e| filter.as_ref().map(|q| matches(e, q)).unwrap_or(true)).cloned().collect();
            let (data, warnings) = formats::export(&entries, fmt, export.options())?;
            let data = Zeroizing::new(data);
            write_plaintext(&out, &data, &warnings, &export, entries.len())?;
        }
        Cmd::Convert { input, from, to, out, dedupe, merge: ma, export } => {
            let fmt = Format::parse(&to)?;
            let imp = load_input(&input, from.as_deref())?;
            let mut entries = imp.entries;
            if dedupe {
                let (e, r) = merge::dedupe(entries, ma.options()?);
                print_merge_report(&r);
                entries = e;
            }
            let (data, warnings) = formats::export(&entries, fmt, export.options())?;
            let data = Zeroizing::new(data);
            write_plaintext(&out, &data, &warnings, &export, entries.len())?;
        }
        Cmd::Merge { inputs, out, to, merge: ma, export } => {
            let opts = ma.options()?;
            let mut all = Vec::new();
            for f in &inputs {
                let imp = load_input(f, None)?;
                println!("Read {} entries from {}", imp.entries.len(), f.display());
                let r = merge::merge_into(&mut all, imp.entries, opts);
                print_merge_report(&r);
            }
            match out {
                Some(out) => {
                    let fmt = Format::parse(&to)?;
                    let (data, warnings) = formats::export(&all, fmt, export.options())?;
                    let data = Zeroizing::new(data);
                    write_plaintext(&out, &data, &warnings, &export, all.len())?;
                }
                None => {
                    let mut s = Session::open(g)?;
                    let r = merge::merge_into(&mut s.vault.entries, all, opts);
                    print_merge_report(&r);
                    s.save()?;
                    println!("Vault saved ({} entries)", s.vault.entries.len());
                }
            }
        }
        Cmd::Dedupe { merge: ma, dry_run } => {
            let mut s = Session::open(g)?;
            let before = s.vault.entries.len();
            let entries = std::mem::take(&mut s.vault.entries);
            let (entries, r) = merge::dedupe(entries, ma.options()?);
            s.vault.entries = entries;
            print_merge_report(&r);
            println!("{before} -> {} entries", s.vault.entries.len());
            if dry_run {
                println!("(dry run: vault not modified)");
            } else if s.vault.entries.len() != before || r.merged_identical > 0 {
                s.save()?;
                println!("Vault saved.");
            }
        }
        Cmd::List { query } => {
            let s = Session::open(g)?;
            let mut n = 0;
            for e in s.vault.entries.iter().filter(|e| query.as_ref().map(|q| matches(e, q)).unwrap_or(true)) {
                print_row(e);
                n += 1;
            }
            println!("{n} entr{}", if n == 1 { "y" } else { "ies" });
        }
        Cmd::Show { query, reveal, history } => {
            let s = Session::open(g)?;
            let e = &s.vault.entries[find_one(&s.vault, &query)?];
            let p = |k: &str, v: &str| {
                if !v.is_empty() {
                    println!("{k:<16} {}", clean(v));
                }
            };
            p("id", &e.id);
            p("kind", e.kind.as_str());
            p("title", &e.title);
            p("username", &e.username);
            p("email", &e.email);
            p("password", &if reveal { e.password.clone() } else { util::mask(&e.password) });
            for (i, u) in e.urls.iter().enumerate() {
                p(if i == 0 { "url" } else { "" }, u);
            }
            p("folder", &e.folder);
            p("tags", &e.tags.join(", "));
            p("totp", &if e.totp.is_empty() { String::new() } else if reveal { e.totp.clone() } else { "(set — use `totp`)".into() });
            for f in &e.fields {
                let v = if f.hidden && !reveal { util::mask(&f.value) } else { f.value.clone() };
                p(&format!("[{}]", trunc(&f.name, 14)), &v);
            }
            if !e.notes.is_empty() {
                println!("notes:\n{}", clean(&e.notes));
            }
            p("created", &e.created.map(util::fmt_time).unwrap_or_default());
            p("modified", &e.modified.map(util::fmt_time).unwrap_or_default());
            p("pw changed", &e.password_changed.map(util::fmt_time).unwrap_or_default());
            p("sources", &e.sources.join(", "));
            if !e.password_history.is_empty() {
                if reveal && history {
                    println!("password history:");
                    for h in &e.password_history {
                        println!("  {}  {}", h.retired.map(util::fmt_date).unwrap_or_else(|| "?".into()), clean(&h.password));
                    }
                } else {
                    println!("{:<16} {} old password(s) (use --reveal --history)", "history", e.password_history.len());
                }
            }
        }
        Cmd::Add { title, url, username, email, notes, folder, generate } => {
            let mut s = Session::open(g)?;
            let mut e = Entry::new();
            e.title = title;
            if let Some(u) = url {
                e.add_url(&u);
            }
            e.username = username.unwrap_or_default();
            e.email = email.unwrap_or_default();
            e.notes = notes.unwrap_or_default();
            e.folder = folder.unwrap_or_default();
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
            let now = util::now();
            e.created = Some(now);
            e.modified = Some(now);
            e.password_changed = Some(now);
            e.add_source("manual");
            let a = insights::analyze_password(&e.password, &[]);
            if a.score < 3 {
                eprintln!("warning: this password is weak (zxcvbn {}/4)", a.score);
            }
            println!("Added {} ({})", clean(&e.label()), &e.id[..8]);
            s.vault.entries.push(e);
            s.save()?;
        }
        Cmd::SetPassword { query, generate } => {
            let mut s = Session::open(g)?;
            let i = find_one(&s.vault, &query)?;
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
        Cmd::Remove { query, yes } => {
            let mut s = Session::open(g)?;
            let i = find_one(&s.vault, &query)?;
            print_row(&s.vault.entries[i]);
            if !yes && !confirm::yes_no("Remove this entry from the vault?") {
                bail!("cancelled");
            }
            s.vault.entries.remove(i);
            s.save()?;
            println!("Removed. (The previous vault version is in {})", storage::backup_path(&s.path).display());
        }
        Cmd::Audit { input, format, hibp, blocklist, max_age_days, all, json } => {
            let entries = match &input {
                Some(f) => load_input(f, format.as_deref())?.entries,
                None => Session::open(g)?.vault.entries.clone(),
            };
            let opts = InsightOptions { hibp_file: hibp, blocklist, max_age_days };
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
                println!("Note:            NIST SP 800-63B-4 asks for at least 15 characters for passwords used without 2FA.");
            }
            if let Some(h) = hibp {
                let mut f = insights::PwnedFile::open(&h)?;
                match f.count(&pw)? {
                    0 => println!("Breach check:    not found in the Pwned Passwords file"),
                    n => println!("Breach check:    FOUND {n} times in known breaches — do not use this password"),
                }
            }
        }
        Cmd::Generate { length, words, pin, no_upper, no_lower, no_digits, no_symbols, no_ambiguous, separator, capitalize, number, count } => {
            if count == 0 || count > 1000 {
                bail!("--count must be between 1 and 1000");
            }
            let mut bits = 0.0;
            for _ in 0..count {
                let (s, b) = if let Some(n) = pin {
                    generator::pin(n)?
                } else if let Some(w) = words {
                    generator::passphrase(&generator::PassphraseSpec { words: w, separator: separator.clone(), capitalize, add_number: number })?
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
                    let s = Session::open(g)?;
                    let e = &s.vault.entries[find_one(&s.vault, &q)?];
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
            let mut s = Session::open(g)?;
            eprintln!("Vault unlocked. Now choose the new master password.");
            let newpw = new_master_password(g, allow_weak)?;
            if let Some(m) = kdf_memory_mib {
                s.params.m_cost_kib = m.checked_mul(1024).context("memory too large")?;
            }
            if let Some(t) = kdf_iterations {
                s.params.t_cost = t;
            }
            s.password = newpw;
            s.save()?;
            println!("Master password changed. Note: {} still opens with the OLD password; shred it once you have verified the new one.", storage::backup_path(&s.path).display());
        }
        Cmd::Info => {
            let s = Session::open(g)?;
            let v = &s.vault;
            println!("Vault:        {}", s.path.display());
            println!("Encryption:   XChaCha20-Poly1305, key from Argon2id (m={} MiB, t={}, p={})", s.params.m_cost_kib / 1024, s.params.t_cost, s.params.p_cost);
            println!("Entries:      {}", v.entries.len());
            let count = |k: passmanutil::model::EntryKind| v.entries.iter().filter(|e| e.kind == k).count();
            use passmanutil::model::EntryKind as K;
            println!("  logins {}, notes {}, cards {}, identities {}, other {}", count(K::Login), count(K::Note), count(K::Card), count(K::Identity), count(K::Other));
            println!("  with TOTP: {}", v.entries.iter().filter(|e| !e.totp.is_empty()).count());
            println!("  flagged merge-conflict: {}", v.entries.iter().filter(|e| e.tags.iter().any(|t| t == merge::CONFLICT_TAG)).count());
            println!("Created:      {}", v.created.map(util::fmt_time).unwrap_or_default());
            println!("Modified:     {}", v.modified.map(util::fmt_time).unwrap_or_default());
        }
        Cmd::Verify => {
            let s = Session::open(g)?;
            let mut ids = std::collections::HashSet::new();
            let dups = s.vault.entries.iter().filter(|e| !ids.insert(e.id.clone())).count();
            println!("OK: vault decrypted and authenticated; {} entries", s.vault.entries.len());
            if dups > 0 {
                println!("warning: {dups} duplicate entry id(s)");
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
        c("breached"), c("blocklisted"), c("weak"), c("fair"), c("reused"), c("similar"), c("short"), c("personal"), c("http"), c("empty"), c("old")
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
    println!("\nMethod: zxcvbn guess estimation (Wheeler, USENIX Security 2016); length/blocklist rules from NIST SP 800-63B-4. Everything runs offline.");
}
