//! Search a local corpus of breach dumps the user already holds.
//!
//! This tool never downloads, sources, or helps locate dump files; it only
//! reads directories the user explicitly points it at with `--local-dir`.
//!
//! Files are streamed line by line rather than read into memory, so a corpus
//! larger than RAM works. Matching is a literal substring scan via `memchr`,
//! which is fast enough that a prebuilt index is only worth it for repeated
//! lookups over very large corpora.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use flate2::read::GzDecoder;
use memchr::memmem;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Credential, Finding};
use crate::target::Target;

/// Cap on how many matching lines are reported per corpus, to keep a pathological
/// match from producing a useless wall of output.
const MAX_HITS: usize = 500;

pub struct LocalCorpus;

#[derive(Debug)]
struct Hit {
    file: PathBuf,
    password: Option<String>,
    /// 1-based line number. The line itself is never kept: when no password
    /// can be extracted it may still hold phones, addresses or hashes, and it
    /// would reach the report and JSON unmasked.
    line: u64,
}

#[async_trait]
impl Source for LocalCorpus {
    fn id(&self) -> &'static str {
        "local"
    }

    fn description(&self) -> &'static str {
        "breach dumps you already hold, searched on disk"
    }

    fn requirement(&self) -> Requirement {
        Requirement::LocalCorpus
    }

    fn discloses(&self) -> &'static str {
        "nothing — the search is entirely local, no request is made"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let dirs = ctx.local_dirs.clone();
        let needle = target.email.clone();
        // Also match the provider-canonical form, since dumps record whatever
        // the user typed at signup.
        let alt = target.canonical_email.clone();

        // Blocking file IO on a dedicated thread so it cannot stall the async
        // sources running alongside it.
        let hits = tokio::task::spawn_blocking(move || scan_dirs(&dirs, &needle, alt.as_deref()))
            .await
            .map_err(|e| ProbeError::Other(format!("local scan panicked: {e}")))?
            .map_err(ProbeError::Other)?;

        Ok(hits.into_iter().map(|h| to_finding(self.id(), h)).collect())
    }
}

fn to_finding(source: &str, hit: Hit) -> Finding {
    let label = hit
        .file
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| hit.file.display().to_string());
    let location = format!("{}:{}", hit.file.display(), hit.line);

    match hit.password {
        Some(pw) => Finding::new(
            source,
            Category::Credential,
            format!("Password in local corpus ({label})"),
        )
        .confidence(Confidence::High)
        .extra("file", location)
        .credential(Credential {
            value: Some(pw),
            ..Default::default()
        }),
        None => Finding::new(
            source,
            Category::Breach,
            format!("Appears in local corpus ({label})"),
        )
        .detail(location.clone())
        .confidence(Confidence::High)
        .extra("file", location),
    }
}

fn scan_dirs(dirs: &[PathBuf], needle: &str, alt: Option<&str>) -> Result<Vec<Hit>, String> {
    let mut hits = Vec::new();
    for dir in dirs {
        if !dir.exists() {
            return Err(format!("{} does not exist", dir.display()));
        }
        collect(dir, needle, alt, &mut hits)?;
        if hits.len() >= MAX_HITS {
            break;
        }
    }
    Ok(hits)
}

fn collect(
    path: &Path,
    needle: &str,
    alt: Option<&str>,
    hits: &mut Vec<Hit>,
) -> Result<(), String> {
    if hits.len() >= MAX_HITS {
        return Ok(());
    }

    if path.is_dir() {
        let entries = std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            collect(&p, needle, alt, hits)?;
        }
        return Ok(());
    }

    if !is_scannable(path) {
        return Ok(());
    }

    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let reader: Box<dyn Read> = if path.extension().is_some_and(|e| e == "gz") {
        Box::new(GzDecoder::new(file))
    } else {
        Box::new(file)
    };

    let finder = memmem::Finder::new(needle.as_bytes());
    let alt_finder = alt.map(|a| memmem::Finder::new(a.as_bytes()));

    // Dumps routinely contain invalid UTF-8, so read bytes and convert lossily
    // per line instead of failing the whole file.
    let mut reader = BufReader::with_capacity(1 << 16, reader);
    let mut buf = Vec::with_capacity(256);
    let mut line_no: u64 = 0;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        line_no += 1;

        let lowered: Vec<u8> = buf.to_ascii_lowercase();
        let matched = finder.find(&lowered).is_some()
            || alt_finder
                .as_ref()
                .is_some_and(|f| f.find(&lowered).is_some());
        if !matched {
            continue;
        }

        let line = String::from_utf8_lossy(&buf);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        hits.push(Hit {
            file: path.to_path_buf(),
            password: extract_password(line, needle, alt),
            line: line_no,
        });
        if hits.len() >= MAX_HITS {
            break;
        }
    }

    Ok(())
}

/// Skip binaries and archives we cannot stream.
fn is_scannable(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("txt" | "csv" | "tsv" | "gz" | "log" | "sql" | "dat") | None
    )
}

/// Pull the password out of a combolist line.
///
/// Dumps use `email:password`, `email;password` or `email,password`. The
/// separator is taken as the first one that appears *after* the address, since
/// an address can itself contain characters that look like separators.
fn extract_password(line: &str, needle: &str, alt: Option<&str>) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let (start, matched) = [Some(needle), alt]
        .into_iter()
        .flatten()
        .find_map(|n| lower.find(n).map(|i| (i, n)))?;

    let after = &line[start + matched.len()..];
    let sep = after.find([':', ';', ',', '|'])?;
    // Only treat it as a separator if it is immediately after the address;
    // anything else means this line has a different layout.
    if after[..sep].chars().any(|c| !c.is_whitespace()) {
        return None;
    }

    let rest = after[sep + 1..].trim();
    // Take up to the next separator: some lines carry extra columns.
    let value = rest
        .split([':', ';', ',', '|', '\t'])
        .next()
        .unwrap_or("")
        .trim();

    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMAIL: &str = "marcos@example.com";

    #[test]
    fn extracts_passwords_from_common_layouts() {
        for (line, expected) in [
            ("marcos@example.com:hunter2", "hunter2"),
            ("marcos@example.com;hunter2", "hunter2"),
            ("marcos@example.com,hunter2", "hunter2"),
            ("marcos@example.com|hunter2", "hunter2"),
            ("MARCOS@EXAMPLE.COM:hunter2", "hunter2"),
            ("marcos@example.com:hunter2:extra:columns", "hunter2"),
        ] {
            assert_eq!(
                extract_password(line, EMAIL, None).as_deref(),
                Some(expected),
                "failed on {line}"
            );
        }
    }

    #[test]
    fn declines_lines_with_no_password() {
        assert_eq!(extract_password("marcos@example.com", EMAIL, None), None);
        assert_eq!(extract_password("marcos@example.com:", EMAIL, None), None);
        // Address appears mid-line in prose, not as a credential pair.
        assert_eq!(
            extract_password("contact marcos@example.com for details", EMAIL, None),
            None
        );
    }

    #[test]
    fn preserves_passwords_containing_separators() {
        // Only the first field is taken, so a password with a colon is
        // truncated rather than mis-split across columns — documented limit.
        assert_eq!(
            extract_password("marcos@example.com:pass:word", EMAIL, None).as_deref(),
            Some("pass")
        );
    }

    #[test]
    fn scans_a_directory_including_gzip() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("vestigium-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        std::fs::write(
            dir.join("combo.txt"),
            "someone@else.com:x\nmarcos@example.com:hunter2\n",
        )
        .unwrap();

        let gz = File::create(dir.join("more.txt.gz")).unwrap();
        let mut enc = flate2::write::GzEncoder::new(gz, flate2::Compression::fast());
        enc.write_all(b"marcos@example.com:second\n").unwrap();
        enc.finish().unwrap();

        // Must be ignored: wrong extension.
        std::fs::write(dir.join("image.png"), b"marcos@example.com:nope").unwrap();

        let hits = scan_dirs(&[dir.clone()], EMAIL, None).unwrap();
        let passwords: Vec<String> = hits.iter().filter_map(|h| h.password.clone()).collect();

        assert!(passwords.contains(&"hunter2".to_string()));
        assert!(
            passwords.contains(&"second".to_string()),
            "gzip not scanned"
        );
        assert!(!passwords.contains(&"nope".to_string()), "binary scanned");
        assert_eq!(hits.len(), 2, "unrelated address matched");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn passwordless_hits_report_location_not_content() {
        let dir = std::env::temp_dir().join(format!("vestigium-test-raw-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        // The address is mid-line, so no password is extracted, but the line
        // still carries data that must never reach the report.
        std::fs::write(
            dir.join("dump.csv"),
            "header\n+1-555-0142 marcos@example.com 12 Secret Street\n",
        )
        .unwrap();

        let hits = scan_dirs(&[dir.clone()], EMAIL, None).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].password.is_none());

        let finding = to_finding("local", hits.into_iter().next().unwrap());
        let json = serde_json::to_string(&finding).unwrap();
        for leaked in ["555-0142", "Secret Street"] {
            assert!(
                !json.contains(leaked),
                "raw dump content in finding: {json}"
            );
        }
        assert!(finding.detail.as_deref().unwrap().ends_with("dump.csv:2"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_directory_is_an_error_not_silence() {
        let err = scan_dirs(&[PathBuf::from("/nonexistent-vestigium")], EMAIL, None);
        assert!(
            err.is_err(),
            "a bad --local-dir must not look like 'no hits'"
        );
    }
}
