//! Writing reports to disk. Reports describe a real person's exposure, so
//! everything here is owner-only (0600 files, 0700 directories on Unix)
//! rather than whatever the umask would allow.

use std::path::Path;

use anyhow::{Context, Result};

pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    // `mode` only applies on creation; tighten a pre-existing file too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(contents.as_bytes())?;
    Ok(())
}

/// Make sure `path` is a directory to write reports into.
///
/// A directory this creates is made owner-only. An existing one is left
/// exactly as it is, because `--out-dir .` must not quietly change the
/// permissions of a folder the user already had. If other users can read
/// it, the returned warning says so.
pub fn prepare_output_dir(path: &Path) -> Result<Option<String>> {
    if path.exists() {
        if !path.is_dir() {
            anyhow::bail!("{} exists and is not a directory", path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Ok(Some(format!(
                    "{} is accessible to other users (mode {mode:o}); reports describe real \
                     exposure, consider `chmod 700 {}`",
                    path.display(),
                    path.display()
                )));
            }
        }
        return Ok(None);
    }

    std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", path.display()))?;
    }
    Ok(None)
}

/// A filesystem-safe file stem for an address. Keeps it recognizable while
/// ruling out path separators and anything a shell or Windows would trip on.
pub fn file_stem_for(email: &str) -> String {
    email
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "@._+-".contains(c) {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems_cannot_escape_the_directory() {
        assert_eq!(file_stem_for("A.B+tag@Example.com"), "a.b+tag@example.com");
        assert_eq!(file_stem_for("../../etc/passwd"), ".._.._etc_passwd");
        assert!(!file_stem_for("a/b\\c@d").contains(['/', '\\']));
    }
}
