//! On-disk response cache.
//!
//! Two reasons this exists: free APIs have tight rate limits and iterating on
//! the report layout would otherwise hammer them, and repeat lookups of the
//! same address should be instant. Cached bodies describe a real person's
//! breach exposure, so entries are written 0600 under a 0700 directory.

use anyhow::Result;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone)]
pub struct Cache {
    dir: Option<PathBuf>,
    ttl_secs: u64,
    read_enabled: bool,
}

impl Cache {
    pub fn new(ttl_secs: u64, read_enabled: bool) -> Cache {
        let dir = directories::ProjectDirs::from("", "", "vestigium")
            .map(|d| d.cache_dir().to_path_buf());
        if let Some(d) = &dir {
            let _ = std::fs::create_dir_all(d);
            restrict(d, 0o700);
        }
        Cache {
            dir,
            ttl_secs,
            read_enabled,
        }
    }

    pub fn disabled() -> Cache {
        Cache {
            dir: None,
            ttl_secs: 0,
            read_enabled: false,
        }
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    fn path_for(&self, key: &str) -> Option<PathBuf> {
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        self.dir
            .as_ref()
            .map(|d| d.join(format!("{}.json", &digest[..32])))
    }

    /// Returns the cached body if present and still within the configured TTL.
    pub fn get(&self, key: &str) -> Option<String> {
        self.get_with_ttl(key, self.ttl_secs)
    }

    /// Same, against a caller-supplied TTL. Reference data such as the breach
    /// catalogue is allowed to live far longer than per-account lookups.
    pub fn get_with_ttl(&self, key: &str, ttl_secs: u64) -> Option<String> {
        if !self.read_enabled || ttl_secs == 0 {
            return None;
        }
        let path = self.path_for(key)?;
        let age = self.age_secs(key)?;
        if age > ttl_secs {
            return None;
        }
        std::fs::read_to_string(&path).ok()
    }

    /// Store a body. Cache misses and write failures are never fatal.
    pub fn put(&self, key: &str, body: &str) {
        let Some(path) = self.path_for(key) else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&path, body).is_ok() {
            restrict(&path, 0o600);
        }
    }

    /// Age in seconds of a cached entry, whatever the TTL. Used for reporting
    /// reference data freshness.
    pub fn age_secs(&self, key: &str) -> Option<u64> {
        let path = self.path_for(key)?;
        let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
        SystemTime::now()
            .duration_since(modified)
            .ok()
            .map(|d| d.as_secs())
    }

    pub fn purge(&self) -> Result<usize> {
        let Some(dir) = &self.dir else { return Ok(0) };
        let mut n = 0;
        if dir.exists() {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                if entry.path().extension().is_some_and(|e| e == "json") {
                    std::fs::remove_file(entry.path())?;
                    n += 1;
                }
            }
        }
        Ok(n)
    }
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) {}
