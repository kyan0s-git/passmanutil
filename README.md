# passmanutil

An offline password manager written in Rust, with a full **terminal user interface** (ratatui) and a scriptable command line. It can:

- keep logins, secure notes, payment cards, identities, SSH keys and **passkeys** in an **encrypted vault** (Argon2id + XChaCha20-Poly1305),
- **import, export and convert** between Chrome, Edge, Brave, Firefox, 1Password, Bitwarden, Proton Pass, NordPass, Keeper, Apple Passwords, LastPass, Dashlane and KeePassXC files, mapping each item type onto the target's own schema,
- **merge** several exports and **de-duplicate** items (logins, notes, cards, identities, SSH keys, passkeys and custom fields) without losing information,
- give **offline password insights**: strength, reuse, near-duplicates, breach checks and NIST guidance,
- **securely shred** plaintext export files, after you confirm in a dialog box,
- **generate** passwords, passphrases and PINs, and show live **TOTP** two-factor codes,
- copy secrets to the clipboard with **automatic clearing**, lock itself when idle, keep a **trash**, and re-ask the master password for sensitive items.

It never opens a network connection.

---

## Building

### Install and upgrade

| | Mac and Linux | Windows |
| --- | --- | --- |
| Install | `sh setup.sh` | `powershell -ExecutionPolicy Bypass -File setup.ps1` |
| Upgrade | `sh upgrade.sh` | `powershell -ExecutionPolicy Bypass -File upgrade.ps1` |

Run these in a clone of this repository. Setup builds passmanutil, opens a test vault with it, installs it for your user account and then deletes the build files and everything it downloaded, Rust included if you did not have it. Your vaults are not touched. Upgrading does nothing when there is nothing new; `--check` (`-Check`) only looks.

### Build only

You need `git` and Rust 1.88 or newer ([rustup.rs](https://rustup.rs); `rustup update` upgrades an older install). The scripts fetch the latest source, run the tests and build a release binary into `./bin`.

**Linux / macOS**

```bash
bash build.sh        # copy build.sh anywhere and run it, or run it inside a checkout
```

**Windows (PowerShell)**

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

| `build.sh`        | `build.ps1`     | Meaning                                                    |
|-------------------|-----------------|------------------------------------------------------------|
| `--repo URL`      | `-Repo URL`     | Repository to clone (default: this GitHub repo; env `PASSMANUTIL_REPO`) |
| `--branch NAME`   | `-Branch NAME`  | Branch or tag (default: the repository's default branch)   |
| `--dir PATH`      | `-Dir PATH`     | Source directory (default `./passmanutil-src`, or the checkout the script is in) |
| `--out PATH`      | `-Out PATH`     | Where to put the binary (default `./bin`)                  |
| `--skip-tests`    | `-SkipTests`    | Don't run the test suite                                   |
| `--install`       | `-Install`      | Also `cargo install` into `~/.cargo/bin`                   |
| `--install-rust`  | `-InstallRust`  | Install Rust with the official rustup installer if it is missing |

If the source directory has uncommitted changes, the scripts stop without touching it. Otherwise they update it with a fast-forward pull, so local history is never rewritten. The repository is private, so `git` will ask for your GitHub credentials (or use your credential helper / SSH URL via `--repo`).

Manual build: `cargo build --release --locked`; the binary is `target/release/passmanutil`.

---

## Quick start

```bash
passmanutil -v my.pmv          # open the terminal UI (creates the vault if it doesn't exist)
```

Without `-v` the UI opens `~/passmanutil.pmv` (you can type another path on the unlock screen).

### Terminal UI

```
┌ Vault ───────────┐┌ All items (42) ─────────────┐┌ Details ─────────────────────┐
│All items       42││▌★🔑 GitHub  alice           ││🔑 GitHub  Login  ★           │
│Favorites        3││  🔑 Google  alice@gmail.com ⛁││Username       alice          │
│Logins          30││  💳 Visa  •••• 1111         ││Password       ••••••••       │
│Secure notes     5││  📝 Wifi                     ││2FA code       123 456  ▮▮▮ 17s│
│…                 ││                             ││…                             │
```

| Keys | Action |
|---|---|
| `↑↓` `j k` `PgUp PgDn` `g G` | Move · `Tab` / `←→` switch between sidebar and list · `/` search · `J K` scroll details |
| `n` / `e` / `d` / `f` | New item (login, note, card, identity, SSH key, other) / edit / move to trash (delete forever in Trash) / favorite |
| `r` / `y` | Reveal secrets for 60 s / show password history |
| `c` `u` `t` `o` | Copy password (card number, private key or note for other kinds) / username / current 2FA code / URL |
| `Space` then `m` | Mark items, then merge them into the highlighted one |
| `R` / `E` | Restore from trash / empty trash |
| `i` / `x` | Import wizard with a dry-run preview (and optional shredding of the source) / export wizard |
| `D` / `a` / `p` | Find & merge duplicates (with preview) / password health audit / generator |
| `S` / `P` / `,` / `F` | Shred a file (type `SHRED` to confirm) / change master password / settings / format capability matrix |
| `L` `Ctrl-L` / `q` / `?` | Lock / quit / help |

In forms: `Tab`/`↑↓` move, `Ctrl-S` saves, `Ctrl-R` shows hidden values, `Ctrl-G` generates a password, `Esc` cancels. Custom fields are edited as `name: value` lines; a leading `*` makes a field hidden.

Every change is saved immediately (the previous encrypted version is kept as `<vault>.bak`). If another program changed the vault file while it was open, the save is refused instead of overwriting it.

### Command line

```bash
passmanutil init -v my.pmv                                    # create a vault
passmanutil import ~/Downloads/Chrome\ Passwords.csv -v my.pmv --shred-source
passmanutil import bitwarden_export.json -v my.pmv            # duplicates are merged
passmanutil audit -v my.pmv                                   # password health report
passmanutil list -v my.pmv github
passmanutil show -v my.pmv github --reveal
passmanutil export -v my.pmv --format protonpass-csv --out proton.csv
passmanutil shred proton.csv                                  # after importing it into Proton Pass
```

Set `PASSMANUTIL_VAULT=my.pmv` to skip `-v`. For scripting, `--password-stdin` reads the master password from the first line of stdin.

### All commands

| Command | Purpose |
|---|---|
| *(none)*, `tui` | Open the terminal UI |
| `init` | Create a new encrypted vault (refuses weak master passwords unless `--allow-weak`) |
| `import FILE` | Import an export into the vault and merge duplicates (`--format`, `--policy`, `--loose`, `--dry-run`, `--shred-source`, `--create`) |
| `export` | Write the vault in another manager's format (plaintext; asks first) |
| `convert IN --to FMT -o OUT` | Convert between formats without a vault (`--dedupe` to merge duplicates too) |
| `merge A B C… [-o OUT]` | Merge several exports into one file, or into the vault |
| `dedupe` | Merge duplicate entries already in the vault |
| `list [QUERY]`, `show QUERY [--reveal] [--history]` | Browse items (`--kind card`, `--trash`); secrets are hidden unless you pass `--reveal` |
| `add`, `set-password` | Add a login or note (`--kind note`), change a password (`--generate N`; the old password goes to history) |
| `remove`, `restore`, `empty-trash` | Move to the trash (`--permanent` to delete), restore, purge (`--expired` uses the retention setting) |
| `copy QUERY [--field password\|username\|totp\|url]` | Copy to the clipboard; secrets are cleared after the configured time (any key clears at once) |
| `settings` | Show or change auto-lock, clipboard clearing, password age, generator length and trash retention |
| `audit` | Offline password insights (`--hibp FILE`, `--blocklist FILE`, `--json`, `--all`, `--input FILE` to audit an export without a vault) |
| `check` | Check one password, typed at a prompt that doesn't echo it |
| `generate` | Passwords (`-l 24`, `--no-symbols`, `--no-ambiguous`), passphrases (`--words 6 --capitalize --number`), PINs (`--pin 6`) |
| `totp [QUERY]` | Current 2FA code for an entry, or for a secret/otpauth URI you paste |
| `shred FILES…` | Securely delete files after you confirm in a dialog box (`--passes N`, `--no-gui`) |
| `passwd` | Change the master password and optionally the Argon2 cost (`--kdf-memory-mib`, `--kdf-iterations`) |
| `info`, `verify`, `backup -o FILE` | Vault statistics, integrity check, encrypted backup copy |
| `formats [--matrix]` | List the supported formats and what each can hold |

---

## Supported formats

| id | Import | Export | How to get the file |
|---|:-:|:-:|---|
| `chrome` | ✓ | ✓ | Chrome/Edge/Brave/Opera/Vivaldi → Password Manager → Settings → Export passwords |
| `firefox` | ✓ | ✓ | about:logins → ⋯ → Export Passwords (Firefox CSV has no notes column) |
| `bitwarden-csv` / `bitwarden-json` | ✓ | ✓ | Tools → Export vault → `.json` or `.csv` (unencrypted; encrypted exports are refused with an explanation) |
| `1password-csv` | ✓ | ✓ | 1Password → File → Export → CSV |
| `1password-1pux` | ✓ | – | 1Password 8 → File → Export → 1PUX (the full-fidelity format) |
| `protonpass-csv` | ✓ | ✓ | Proton Pass → Settings → Export → CSV |
| `nordpass-csv` | ✓ | ✓ | NordPass → Settings → Export items |
| `keeper-csv` / `keeper-json` | ✓ | ✓ | Keeper → Settings → Export. The CSV has no header row, so pass `--format keeper-csv` |
| `protonpass-json` | ✓ | ✓ | Proton Pass → Settings → Export → JSON (unencrypted `.json` or the `.zip`) — cards, identities, passkeys, custom fields |
| `apple-csv` | ✓ | ✓ | Passwords app / Safari → File → Export All Passwords (macOS), or iCloud Keychain |
| `lastpass-csv` | ✓ | ✓ | LastPass → Advanced options → Export. Card and address secure notes become cards and identities |
| `dashlane-csv` | ✓ | ✓ | Dashlane → Settings → Export → CSV (credentials file) |
| `keepassxc-csv` | ✓ | ✓ | KeePassXC → Database → Export → CSV |
| `generic-csv` | ✓ | ✓ | Any CSV whose columns are recognisable (`title`, `url`, `username`, `password`, …) |
| `native-json` | ✓ | ✓ | This tool's own lossless plaintext format |

The format is **auto-detected** from the header row or JSON structure. Pass `--format` to override.

### Converting schemas between managers

Each item type is mapped to the target's native structure when it has one: Bitwarden `card` / `identity` / `sshKey` / `fido2Credentials`, Proton Pass `creditCard` / `identity` / `passkeys` / `extraFields`, 1Password categories and field ids, Keeper `$paymentCard` fields, NordPass card and address columns, LastPass `NoteType:` notes, and so on. `passmanutil formats --matrix` (or `F` in the UI) shows what each format can hold:

```
format           import  export  note    cards   ident   ssh     passkey totp    fields  urls+   history folder  tags
chrome           ✓       ✓       ·       ·       ·       ·       ·       ·       ·       ·       ·       ·       ·
bitwarden-json   ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ·
protonpass-json  ✓       ✓       ✓       ✓       ✓       ·       ✓       ✓       ✓       ✓       ·       ✓       ·
1password-1pux   ✓       ·       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓       ✓
…
```

When the target can't hold something, it is folded into the item's notes as readable text (unless `--no-fold`). Items the target can't represent at all (for example a secure note in Chrome's CSV) are skipped and listed in the export report.

**Passkeys.** A passkey's private key is only written to a format that stores keys in the same encoding (Bitwarden JSON ⇄ Bitwarden JSON, Proton Pass ⇄ Proton Pass, native JSON). For any other target the passkey's metadata (site, user, credential id) is kept in the notes and you get a warning: you'll need to register a new passkey on that site. Private keys are never folded into notes.

**Nothing is silently dropped on import.** Columns that aren't recognised are kept as custom fields. Values that look secret (PIN, CVV, card number…) are marked hidden.

**On export**, data the target format can't hold (extra URLs, custom fields, tags, folder, TOTP) is folded into the notes column so it survives the move. `--no-fold` turns this off. Password history is only exported to Bitwarden JSON and native JSON, or folded into notes with `--include-history`. You get a warning whenever something can't be represented.

> Exported CSV/JSON files are **plaintext**. Import them straight into the target manager, and don't open them in a spreadsheet: values starting with `=`, `+`, `-` or `@` can trigger formula injection. Shred them afterwards.

---

## Merging and de-duplication

Two items are treated as the **same thing** when:

| Item | Matched on |
|---|---|
| Login | host and username/e-mail (case-insensitive; `www.` and trailing slashes ignored). Passkey-only logins use the passkey's site. With `--loose`, subdomains of one site match (`accounts.google.com` = `mail.google.com`). Without a URL: title + username |
| Secure note | title |
| Card | card number (digits only) |
| Identity | full name + e-mail |
| SSH key | fingerprint, or public key |

Items in the trash are never merge targets. In the UI you can also mark any items with `Space` and merge them by hand with `m`.

When entries are merged:

- URLs, tags, custom fields, **passkeys**, sources and password history are **combined** (union). Passkeys with the same credential id are combined attribute by attribute; a second encoding of the same private key is kept too.
- Different notes are **concatenated** under a `--- merged from <source> ---` marker, unless one already contains the other. For secure notes whose texts conflict, `newest` puts the newer text first; `keep-both` keeps both notes.
- Card, identity and SSH-key attributes are merged **field by field**: empty values are filled in, differing values are kept as `Alternate …` fields (hidden for secrets like card numbers, CVV, SSN or private keys).
- Other differing values (title, e-mail, folder, TOTP secret) are kept as `Alternate …` custom fields. Favorite and re-prompt flags are combined.
- A **different password is never thrown away.** It's handled by `--policy`:
  - `newest` (default): the most recently changed password becomes current, using the exports' modification timestamps. The other password moves to password history.
  - `existing`: the password already in the vault stays current. The incoming one goes to history.
  - `keep-both`: no merge. Both entries are kept and tagged `possible-duplicate`.
- Every merge with a password or note conflict is tagged `merge-conflict` so you can review it: `passmanutil list merge-conflict`, or the **Needs review** view in the UI.

Use `--dry-run` to preview. Each save also keeps the previous encrypted vault as `<vault>.bak`.

---

## Password insights: how they work

Everything is computed locally. The checks follow published, reputable guidance:

1. **Strength: zxcvbn.** This is the estimator from D. L. Wheeler, *"zxcvbn: Low-Budget Password Strength Estimation"*, USENIX Security 2016. It doesn't count character classes. Instead it searches for the patterns attackers actually try: common-password and dictionary lists, names, keyboard walks, dates, repeats, sequences and l33t substitutions. From that it estimates how many guesses a cracker would need, and reports a 0–4 score, guesses as a power of 10, crack-time estimates and feedback. The paper found this approach far more accurate than rule-based meters.
2. **Length and rules: NIST SP 800-63B-4 (2025).** NIST requires at least **15 characters** for a password used as the only factor, and at least **8** when combined with another factor. The audit uses the 8-character threshold for entries that have a TOTP secret stored. NIST also says *not* to impose composition rules or forced periodic changes. So old passwords are only reported as informational, and there is no "must contain a symbol" rule.
3. **Blocklist / breach screening (also required by NIST).** For an offline breach check, download Have I Been Pwned's *Pwned Passwords* SHA-1 list (ordered by hash) once, using the official [PwnedPasswordsDownloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader). Then pass it with `--hibp FILE` or `PASSMANUTIL_HIBP_FILE`. Each password is SHA-1 hashed in memory and found with a binary search over the file, so nothing leaves your machine. `--blocklist FILE` accepts your own plain-text list.
4. **Reuse and near-reuse.** The audit finds identical passwords on different accounts, the main risk in credential-stuffing attacks. It also finds trivial variations (`Summer2023!` / `Summer2024!`, `P@ssw0rd` / `password1`) using edit distance ≤ 2 and a "base form" that undoes l33t substitutions and trailing digits/symbols.
5. **Hygiene.** Passwords that contain the username or site name, login URLs using plain `http://`, and logins with no password.

The report ends with a 0–100 **health score**: 100 minus the average severity-weighted penalty per login. `--json` gives a machine-readable report. It never contains passwords.

---

## Security design

| Area | What passmanutil does |
|---|---|
| Vault encryption | XChaCha20-Poly1305 (AEAD) with a fresh random 192-bit nonce on every save. The whole header (KDF parameters, salt, nonce) is authenticated, so tampering is detected |
| Key derivation | Argon2id, default m = 64 MiB, t = 3, p = 4 (RFC 9106 §4's recommended option for limited-memory systems; above the OWASP minimum). Random 256-bit salt. Parameters are stored per vault and can be raised with `passwd` |
| Hostile input | Vault KDF parameters are bounds-checked before use (no memory or CPU blow-up from a crafted file). Inputs are size-limited (256 MiB). 1PUX archives are zip-bomb-guarded. Terminal control characters in imported data are neutralised before printing |
| Writes | Atomic: temp file → fsync → rename → fsync of the directory. A crash leaves the old or the new file, never a half-written one. Every save is test-decrypted before it replaces the old vault. Files are created owner-only (0600 on Unix). Symlinks are refused |
| Memory | Secrets are zeroized on drop (`zeroize`). Core dumps are disabled. On Linux the process is marked non-dumpable, which also blocks same-user ptrace and `/proc/<pid>/mem` |
| Randomness | Everything comes from the OS CSPRNG (`getrandom`). Selection uses rejection sampling, so there is no modulo bias |
| Session | The vault key is derived once per session and kept only in memory (zeroized on drop); every save uses a fresh nonce. The UI **auto-locks** after an idle time (default 5 min), dropping the decrypted vault and key. Wrong master passwords add an increasing delay, and the UI locks after 5 failed re-prompts |
| Clipboard | Copied secrets carry the platform's "don't record" hints (Windows: excluded from clipboard history, cloud sync and monitoring; macOS: concealed type; Linux: KDE password-manager hint), and are cleared after 20 s by default, but only if the clipboard still holds the value that was copied |
| Sensitive items | Items marked *re-ask master password* need the master password again before their secrets are shown, copied or edited. Revealed secrets hide again after 60 s |
| Concurrency | Saves are refused if the vault file was changed by another program since it was opened, instead of silently overwriting those changes |
| Plaintext | Passwords are never printed unless you pass `--reveal`. Plaintext exports need confirmation (`--yes` on the CLI, typing `EXPORT` in the UI), refuse to overwrite without `--force`, and remind you to shred. `audit --json` never includes passwords |
| Errors | All failures produce a clear message and a non-zero exit code. There are no panics on bad input. A wrong password and a corrupted vault give the same error, so the error reveals nothing about which happened |

**Secure shredding.** `shred` refuses symlinks, directories and devices, and warns about hard links. It overwrites the file *N* times (random data, then zeros last, with an fsync after each pass), truncates it, renames it to random names and deletes it. Before anything happens you confirm in a **native dialog box**:

- Windows: `MessageBoxW`
- macOS: AppleScript
- Linux: `zenity` / `kdialog`

If no dialog is available, you type `SHRED` in the terminal instead. In the terminal UI the confirmation is a modal dialog where you type `SHRED`. The UI refuses to shred the open vault, and after a master-password change it offers to shred the `.bak` that still opens with the old password. With neither a dialog nor a terminal it does nothing. Arguments are passed directly to the dialog program, never through a shell, so file names can't inject commands.

As NIST SP 800-88 explains, overwriting is reliable on spinning disks but **not on SSDs/flash, copy-on-write filesystems (APFS, btrfs, ZFS), snapshots or synced/backed-up folders**. Use full-disk encryption (BitLocker, FileVault, LUKS), and keep plaintext exports on disk for as short a time as possible.

---

## Development

```bash
cargo test            # unit tests + end-to-end CLI test
cargo clippy --all-targets
```

Module overview: `model` (item types), `crypto` (vault container and session key), `vaultfile` (open/save with conflict detection), `storage` (safe I/O), `formats/*` (importers, exporters and the capability matrix), `merge`, `insights`, `generator`, `totp`, `clipboard`, `shred`, `confirm` (dialogs), `tui/*` (terminal UI: `app` state, `view` drawing, `form`, `editor`), `main` (CLI).

The UI is tested headlessly: `tui::tests` drives the app with key events and renders it into ratatui's `TestBackend`.

References: Wheeler 2016 (USENIX Security, zxcvbn) · NIST SP 800-63B-4 · NIST SP 800-88 Rev. 1 · RFC 9106 (Argon2) · OWASP Password Storage Cheat Sheet · RFC 4226 / RFC 6238 (HOTP/TOTP) · EFF Large Wordlist for passphrases · Have I Been Pwned Pwned Passwords.
