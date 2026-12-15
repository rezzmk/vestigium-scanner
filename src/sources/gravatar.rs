//! Gravatar — a globally-recognised avatar keyed by the MD5 of an email
//! address. When one exists, the public profile often carries a real name,
//! location, and a list of linked social accounts.

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

pub struct Gravatar;

#[derive(Debug, Deserialize)]
struct Profile {
    #[serde(default)]
    entry: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(rename = "preferredUsername", default)]
    preferred_username: String,
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(rename = "aboutMe", default)]
    about_me: String,
    #[serde(rename = "currentLocation", default)]
    current_location: String,
    #[serde(rename = "profileUrl", default)]
    profile_url: String,
    #[serde(default)]
    name: Option<Name>,
    #[serde(default)]
    accounts: Vec<Account>,
    #[serde(default)]
    urls: Vec<Link>,
}

#[derive(Debug, Deserialize)]
struct Name {
    #[serde(rename = "formatted", default)]
    formatted: String,
}

#[derive(Debug, Deserialize)]
struct Account {
    #[serde(default)]
    domain: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    url: String,
    #[serde(rename = "shortname", default)]
    shortname: String,
    #[serde(default)]
    verified: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct Link {
    #[serde(default)]
    title: String,
    #[serde(default)]
    value: String,
}

#[async_trait]
impl Source for Gravatar {
    fn id(&self) -> &'static str {
        "gravatar"
    }

    fn description(&self) -> &'static str {
        "public avatar profile: real name, location, linked social accounts"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Free
    }

    fn discloses(&self) -> &'static str {
        "an MD5 hash of the email address — the address itself never leaves the machine"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let url = format!("https://www.gravatar.com/{}.json", target.md5);
        let Some(profile) = ctx.http.get_json::<Profile>(&url, &[], None).await? else {
            // 404 is Gravatar's "no profile for this hash" — a real answer.
            return Ok(Vec::new());
        };
        let Some(entry) = profile.entry.into_iter().next() else {
            return Ok(Vec::new());
        };

        let mut findings = Vec::new();

        let display = [
            entry.display_name.as_str(),
            entry
                .name
                .as_ref()
                .map(|n| n.formatted.as_str())
                .unwrap_or(""),
            entry.preferred_username.as_str(),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("(unnamed)")
        .to_string();

        let mut f = Finding::new(
            self.id(),
            Category::Profile,
            format!("Gravatar profile: {display}"),
        )
        .confidence(Confidence::High)
        .extra(
            "avatar",
            format!("https://www.gravatar.com/avatar/{}", target.md5),
        );

        if !entry.profile_url.is_empty() {
            f = f.url(&entry.profile_url);
        }
        if !entry.current_location.is_empty() {
            f = f.extra("location", &entry.current_location);
        }
        if !entry.about_me.is_empty() {
            f = f.detail(&entry.about_me);
        }
        if !entry.preferred_username.is_empty() {
            f = f.extra("username", &entry.preferred_username);
        }
        findings.push(f);

        // Linked accounts are self-declared by the profile owner, which makes
        // them high-confidence identity links rather than guesses.
        for a in entry.accounts {
            let service = if !a.shortname.is_empty() {
                a.shortname.clone()
            } else {
                a.domain.clone()
            };
            if service.is_empty() && a.url.is_empty() {
                continue;
            }
            let label = if a.username.is_empty() {
                format!("{service} account")
            } else {
                format!("{service}: {}", a.username)
            };
            let mut af = Finding::new(self.id(), Category::Profile, label)
                .detail("Linked from the owner's own Gravatar profile")
                .confidence(Confidence::High);
            if !a.url.is_empty() {
                af = af.url(&a.url);
            }
            if a.verified
                .is_some_and(|v| v == serde_json::Value::Bool(true) || v == "true")
            {
                af = af.extra("verified", "true");
            }
            findings.push(af);
        }

        for l in entry.urls {
            if l.value.is_empty() {
                continue;
            }
            let title = if l.title.is_empty() {
                "Linked site".to_string()
            } else {
                l.title
            };
            findings.push(
                Finding::new(self.id(), Category::Profile, title)
                    .url(&l.value)
                    .detail("Listed on the owner's own Gravatar profile")
                    .confidence(Confidence::High),
            );
        }

        Ok(findings)
    }
}
