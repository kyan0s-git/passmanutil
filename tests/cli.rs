//! End-to-end tests of the compiled binary.

use std::io::Write;
use std::process::{Command, Stdio};

const MP: &str = "violet-anchor-cobalt-ripple-meadow-42";

fn run(dir: &std::path::Path, args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_passmanutil"))
        .args(args)
        .current_dir(dir)
        .env_remove("PASSMANUTIL_VAULT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let o = child.wait_with_output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}

#[test]
fn full_workflow() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    std::fs::write(
        p.join("chrome.csv"),
        "name,url,username,password,note\nEx,https://example.com,alice,Old-Pass-1,n1\nGH,https://github.com,alice,qkF7#vP2!xR9zL4m@wT8,\n",
    )
    .unwrap();
    std::fs::write(
        p.join("bw.json"),
        r#"{"encrypted":false,"folders":[],"items":[{"type":1,"name":"Ex","notes":"n2","revisionDate":"2030-01-01T00:00:00Z","login":{"username":"alice","password":"New-Pass-2","uris":[{"uri":"https://example.com/login"}]}}]}"#,
    )
    .unwrap();
    let pw = format!("{MP}\n");

    let (ok, _, err) = run(p, &["-v", "v.pmv", "--password-stdin", "init"], &pw);
    assert!(ok, "{err}");
    let (ok, _, _) = run(p, &["-v", "v.pmv", "--password-stdin", "init"], &pw);
    assert!(!ok, "init must refuse to overwrite an existing vault");

    assert!(run(p, &["-v", "v.pmv", "--password-stdin", "import", "chrome.csv"], &pw).0);
    let (ok, out, err) = run(p, &["-v", "v.pmv", "--password-stdin", "import", "bw.json"], &pw);
    assert!(ok, "{err}");
    assert!(out.contains("1 merged with a conflict"), "{out}");

    let (ok, out, _) = run(p, &["-v", "v.pmv", "--password-stdin", "show", "example", "--reveal", "--history"], &pw);
    assert!(ok);
    assert!(
        out.contains("New-Pass-2") && out.contains("Old-Pass-1") && out.contains("n1") && out.contains("n2"),
        "{out}"
    );

    // Wrong password is rejected and the vault is untouched.
    let before = std::fs::read(p.join("v.pmv")).unwrap();
    let (ok, _, err) = run(p, &["-v", "v.pmv", "--password-stdin", "list"], "nope\n");
    assert!(!ok && err.contains("wrong master password"), "{err}");
    assert_eq!(before, std::fs::read(p.join("v.pmv")).unwrap());

    // Plaintext export requires --yes when there is no terminal.
    let (ok, _, _) = run(p, &["-v", "v.pmv", "--password-stdin", "export", "-f", "chrome", "-o", "out.csv"], &pw);
    assert!(!ok && !p.join("out.csv").exists());
    let (ok, _, err) =
        run(p, &["-v", "v.pmv", "--password-stdin", "export", "-f", "chrome", "-o", "out.csv", "--yes"], &pw);
    assert!(ok, "{err}");
    let csv = std::fs::read_to_string(p.join("out.csv")).unwrap();
    assert!(csv.contains("New-Pass-2") && csv.contains("github.com"));

    let (ok, out, _) = run(p, &["-v", "v.pmv", "--password-stdin", "audit", "--json"], &pw);
    assert!(ok);
    assert!(!out.contains("New-Pass-2"), "audit output must never contain passwords");

    // Trash and restore.
    let (ok, out, err) = run(p, &["-v", "v.pmv", "--password-stdin", "remove", "github"], &pw);
    assert!(ok && out.contains("trash"), "{err}");
    let (_, out, _) = run(p, &["-v", "v.pmv", "--password-stdin", "list"], &pw);
    assert!(!out.contains("github"), "{out}");
    let (_, out, _) = run(p, &["-v", "v.pmv", "--password-stdin", "list", "--trash"], &pw);
    assert!(out.contains("github"), "{out}");
    assert!(run(p, &["-v", "v.pmv", "--password-stdin", "restore", "github"], &pw).0);
    let (_, out, _) = run(p, &["-v", "v.pmv", "--password-stdin", "list"], &pw);
    assert!(out.contains("github") && out.contains("2 items"), "{out}");

    // Settings are stored inside the encrypted vault.
    let (ok, _, err) = run(p, &["-v", "v.pmv", "--password-stdin", "settings", "--auto-lock", "10"], &pw);
    assert!(!ok, "auto-lock below 30 s must be refused: {err}");
    assert!(run(p, &["-v", "v.pmv", "--password-stdin", "settings", "--auto-lock", "120"], &pw).0);
    let (_, out, _) = run(p, &["-v", "v.pmv", "--password-stdin", "settings"], &pw);
    assert!(out.contains("120 s"), "{out}");

    // Schema conversion between managers, including structured items.
    std::fs::write(
        p.join("bw2.json"),
        r#"{"encrypted":false,"folders":[],"items":[
          {"type":3,"name":"Visa","card":{"cardholderName":"Ada","number":"4111111111111111","expMonth":"7","expYear":"2031","code":"123"}},
          {"type":2,"name":"Wifi","notes":"ssid: home","secureNote":{"type":0}},
          {"type":1,"name":"Pk","login":{"username":"bob","uris":[{"uri":"https://pk.example"}],"fido2Credentials":[{"credentialId":"abc","rpId":"pk.example","userName":"bob","keyValue":"SECRETKEY","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256","counter":"0","discoverable":"true"}]}}]}"#,
    )
    .unwrap();
    let (ok, _, err) = run(p, &["convert", "bw2.json", "--to", "protonpass-json", "-o", "pp.json", "--yes"], "");
    assert!(ok, "{err}");
    assert!(err.contains("passkey"), "expected a passkey key-format warning: {err}");
    let pp = std::fs::read_to_string(p.join("pp.json")).unwrap();
    assert!(pp.contains("creditCard") && pp.contains("4111111111111111") && pp.contains("ssid: home"), "{pp}");
    assert!(!pp.contains("SECRETKEY"), "incompatible passkey key must not be written");
    let (ok, _, err) = run(p, &["convert", "pp.json", "--to", "bitwarden-json", "-o", "back.json", "--yes"], "");
    assert!(ok, "{err}");
    let back = std::fs::read_to_string(p.join("back.json")).unwrap();
    assert!(back.contains("\"cardholderName\": \"Ada\"") || back.contains("\"cardholderName\":\"Ada\""), "{back}");
    let (ok, out, _) = run(p, &["formats", "--matrix"], "");
    assert!(ok && out.contains("passkey") && out.contains("protonpass-json"), "{out}");

    // Shred without a terminal or GUI must refuse and keep the file.
    let (ok, _, _) = run(p, &["shred", "--no-gui", "out.csv"], "SHRED\n");
    assert!(!ok && p.join("out.csv").exists());
}
