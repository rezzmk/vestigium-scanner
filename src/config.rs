//! Configuration: optional API keys and runtime knobs.
//!
//! Keys resolve from, in order: `VESTIGIUM_<NAME>_KEY` env var, then
//! `~/.config/vestigium/config.toml`. Values are never printed back.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Every key the tool knows how to use, with the env var and signup hint shown
/// when a source has to be skipped for want of it.
pub const KNOWN_KEYS: &[(&str, &str, &str)] = &[
    ("hibp", "VESTIGIUM_HIBP_KEY", "haveibeenpwned.com/API/Key"),
    ("leakcheck", "VESTIGIUM_LEAKCHECK_KEY", "leakcheck.io"),
    ("dehashed", "VESTIGIUM_DEHASHED_KEY", "dehashed.com"),
    ("hunter", "VESTIGIUM_HUNTER_KEY", "hunter.io"),
    ("emailrep", "VESTIGIUM_EMAILREP_KEY", "emailrep.io"),
    (
        "github",
        "VESTIGIUM_GITHUB_KEY",
        "github.com/settings/tokens",
    ),
];

#[derive(Debug, Default, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    keys: BTreeMap<String, String>,
    #[serde(default)]
    user_agent: Option<String>,
    #[serde(default)]
    cache_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Config {
    keys: BTreeMap<String, String>,
    pub user_agent: String,
    pub cache_ttl_secs: u64,
    pub config_path: Option<PathBuf>,
    /// Set when the config file holds API keys but other users can read it.
    pub permission_warning: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            keys: BTreeMap::new(),
            user_agent: default_user_agent(),
            cache_ttl_secs: 86_400,
            config_path: None,
            permission_warning: None,
        }
    }
}

pub fn default_user_agent() -> String {
    format!("vestigium/{}", env!("CARGO_PKG_VERSION"))
}

pub fn config_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "vestigium").map(|d| d.config_dir().join("config.toml"))
}

impl Config {
    pub fn load() -> Result<Config> {
        let path = config_path();
        let mut file = ConfigFile::default();
        let mut found = None;
        let mut permission_warning = None;

        if let Some(p) = &path {
            if p.exists() {
                let raw = std::fs::read_to_string(p)
                    .with_context(|| format!("reading {}", p.display()))?;
                file = toml::from_str(&raw).with_context(|| format!("parsing {}", p.display()))?;
                let has_keys = file.keys.values().any(|v| !v.trim().is_empty());
                permission_warning = key_file_warning(p, has_keys);
                found = Some(p.clone());
            }
        }

        let mut keys: BTreeMap<String, String> = file
            .keys
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .filter(|(_, v)| !v.trim().is_empty())
            .collect();

        // Environment wins over the file.
        for (name, env, _) in KNOWN_KEYS {
            if let Ok(v) = std::env::var(env) {
                if !v.trim().is_empty() {
                    keys.insert(name.to_string(), v.trim().to_string());
                }
            }
        }

        Ok(Config {
            keys,
            user_agent: file.user_agent.unwrap_or_else(default_user_agent),
            cache_ttl_secs: file.cache_ttl_secs.unwrap_or(86_400),
            config_path: found,
            permission_warning,
        })
    }

    pub fn key(&self, name: &str) -> Option<&str> {
        self.keys.get(name).map(String::as_str)
    }

    pub fn has_key(&self, name: &str) -> bool {
        self.keys.contains_key(name)
    }

    /// Where a key came from, for `vestigium config`. Never the value itself.
    pub fn key_origin(&self, name: &str) -> Option<&'static str> {
        if !self.has_key(name) {
            return None;
        }
        let env = KNOWN_KEYS
            .iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, e, _)| *e);
        match env {
            Some(e) if std::env::var(e).is_ok_and(|v| !v.trim().is_empty()) => Some("environment"),
            _ => Some("config file"),
        }
    }

    pub fn signup_hint(name: &str) -> &'static str {
        KNOWN_KEYS
            .iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, _, h)| *h)
            .unwrap_or("")
    }

    pub fn env_var(name: &str) -> &'static str {
        KNOWN_KEYS
            .iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, e, _)| *e)
            .unwrap_or("")
    }
}

/// Like ssh with a private key: a file holding API keys should be readable
/// by its owner only. Returns the warning to print, if any.
pub fn key_file_warning(path: &std::path::Path, has_keys: bool) -> Option<String> {
    if !has_keys {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Some(format!(
                "{} holds API keys and is readable by other users (mode {mode:o}); \
                 run `chmod 600 {}`",
                path.display(),
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn warns_about_readable_key_files_only() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("vestigium-cfg-{}.toml", std::process::id()));
        std::fs::write(&p, "[keys]\nhibp = \"x\"\n").unwrap();

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(key_file_warning(&p, true).is_some_and(|w| w.contains("chmod 600")));
        // No keys in it: nothing to protect.
        assert!(key_file_warning(&p, false).is_none());

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(key_file_warning(&p, true).is_none());
        let _ = std::fs::remove_file(&p);
    }
}
