//! `diff` and `batch` are meant for scheduled jobs, where the exit code *is*
//! the interface. These tests drive the real binary. The batch test uses only
//! the local-corpus source, so nothing here touches the network.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use vestigium::model::*;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vestigium"))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vestigium-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn report(email: &str, breaches: &[&str]) -> Report {
    Report {
        schema_version: SCHEMA_VERSION,
        tool: "test".into(),
        generated_at: "2026-12-15T00:00:00Z".into(),
        target: TargetInfo {
            input: email.into(),
            email: email.into(),
            local: email.split('@').next().unwrap().into(),
            domain: "example.com".into(),
            canonical_email: None,
        },
        reference_data: ReferenceData {
            hibp_catalogue_breaches: None,
        },
        sources: vec![],
        timeline: breaches
            .iter()
            .map(|b| Breach {
                canonical: b.to_lowercase(),
                title: b.to_string(),
                domain: None,
                date: Some("2025-06".into()),
                records: None,
                data_classes: BTreeSet::from(["Passwords".to_string()]),
                seen_by: BTreeSet::from(["hibp".to_string()]),
                confidence: Confidence::High,
                in_hibp_catalogue: true,
                sensitive: false,
                description: None,
            })
            .collect(),
        findings: vec![],
    }
}

fn write(path: &Path, r: &Report) {
    std::fs::write(path, serde_json::to_string(r).unwrap()).unwrap();
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

#[test]
fn diff_exit_codes_distinguish_change_quiet_and_error() {
    let dir = scratch("diff");
    let (old, new, other, junk) = (
        dir.join("old.json"),
        dir.join("new.json"),
        dir.join("other.json"),
        dir.join("junk.json"),
    );
    write(&old, &report("a@example.com", &["Alpha"]));
    write(&new, &report("a@example.com", &["Alpha", "Beta"]));
    write(&other, &report("b@example.com", &[]));
    std::fs::write(&junk, "not json").unwrap();

    let o = bin().arg("diff").arg(&old).arg(&old).output().unwrap();
    assert_eq!(code(&o), 0, "identical reports must pass");
    assert!(String::from_utf8_lossy(&o.stdout).contains("no change"));

    let o = bin().arg("diff").arg(&old).arg(&new).output().unwrap();
    assert_eq!(code(&o), 1, "a new breach must fail the job");
    assert!(String::from_utf8_lossy(&o.stdout).contains("+ breach     Beta"));

    let o = bin()
        .args(["diff", "--fail-on", "credential"])
        .arg(&old)
        .arg(&new)
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "a breach is not a credential");

    let o = bin().arg("diff").arg(&old).arg(&other).output().unwrap();
    assert_eq!(
        code(&o),
        2,
        "different addresses are an error, not a change"
    );

    let o = bin().arg("diff").arg(&old).arg(&junk).output().unwrap();
    assert_eq!(code(&o), 2, "unreadable input is an error");

    let o = bin()
        .args(["diff", "--json"])
        .arg(&old)
        .arg(&new)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v[0]["added"][0]["label"], "Beta");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diff_over_directories_treats_new_addresses_as_new_exposure() {
    let dir = scratch("dirs");
    let (old, new) = (dir.join("old"), dir.join("new"));
    std::fs::create_dir_all(&old).unwrap();
    std::fs::create_dir_all(&new).unwrap();
    write(
        &old.join("a@example.com.json"),
        &report("a@example.com", &["Alpha"]),
    );
    write(
        &new.join("a@example.com.json"),
        &report("a@example.com", &["Alpha"]),
    );
    write(
        &new.join("c@example.com.json"),
        &report("c@example.com", &["Gamma"]),
    );

    let o = bin().arg("diff").arg(&old).arg(&new).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(code(&o), 1, "{out}");
    assert!(out.contains("a@example.com: no change"));
    assert!(out.contains("c@example.com: no previous scan"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn batch_writes_private_scrubbed_reports_that_diff_accepts() {
    let dir = scratch("batch");
    let corpus = dir.join("corpus");
    std::fs::create_dir_all(&corpus).unwrap();
    std::fs::write(
        corpus.join("combo.txt"),
        "a@example.com:SuperSecret123\nb@example.com:another-one\n",
    )
    .unwrap();
    let list = dir.join("addresses.txt");
    std::fs::write(
        &list,
        "# team mailboxes\na@example.com\n\nB@Example.com  # duplicate after normalizing\nb@example.com\n",
    )
    .unwrap();
    let out = dir.join("reports");

    let o = bin()
        .arg("batch")
        .arg(&list)
        .arg("--out-dir")
        .arg(&out)
        .args(["--only", "local", "--format", "markdown", "--no-cache"])
        .arg("--local-dir")
        .arg(&corpus)
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));

    let mut files: Vec<String> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            "a@example.com.json",
            "a@example.com.md",
            "b@example.com.json",
            "b@example.com.md"
        ],
        "one report per unique address"
    );

    for f in &files {
        let body = std::fs::read_to_string(out.join(f)).unwrap();
        assert!(!body.contains("SuperSecret123"), "cleartext in {f}");
        assert!(!body.contains("another-one"), "cleartext in {f}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&out.join("a@example.com.json")), 0o600);
    }

    // The batch output is valid diff input.
    let o = bin().arg("diff").arg(&out).arg(&out).output().unwrap();
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn batch_rejects_an_invalid_line_with_its_location() {
    let dir = scratch("badlist");
    let list = dir.join("list.txt");
    std::fs::write(&list, "a@example.com\nnot-an-address\n").unwrap();
    let o = bin()
        .arg("batch")
        .arg(&list)
        .arg("--out-dir")
        .arg(dir.join("out"))
        .output()
        .unwrap();
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("list.txt:2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn batch_leaves_an_existing_directory_alone_but_warns() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("existing");
    let out = dir.join("shared");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
    let corpus = dir.join("corpus");
    std::fs::create_dir_all(&corpus).unwrap();
    let list = dir.join("list.txt");
    std::fs::write(&list, "a@example.com\n").unwrap();

    let o = bin()
        .arg("batch")
        .arg(&list)
        .arg("--out-dir")
        .arg(&out)
        .args(["--only", "local", "--no-cache"])
        .arg("--local-dir")
        .arg(&corpus)
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o755,
        "an existing directory's permissions were changed"
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("accessible to other users"));
    // The report file itself is still private.
    let file = std::fs::metadata(out.join("a@example.com.json")).unwrap();
    assert_eq!(file.permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}
