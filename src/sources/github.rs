//! GitHub. Commits carry the author's email in plain sight, so a single commit
//! can tie an address to a real name, a username, and a body of work.
//!
//! Works unauthenticated but GitHub allows only ~10 search requests a minute
//! that way, so a token is used when present and the lack of one is reported
//! rather than silently degrading.

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::http::HttpError;
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

pub struct GitHub;

#[derive(Debug, Deserialize)]
struct UserSearch {
    #[serde(default)]
    items: Vec<UserItem>,
}

#[derive(Debug, Deserialize)]
struct UserItem {
    #[serde(default)]
    login: String,
    #[serde(default)]
    html_url: String,
}

#[derive(Debug, Deserialize)]
struct CommitSearch {
    #[serde(default)]
    total_count: u64,
    #[serde(default)]
    items: Vec<CommitItem>,
}

#[derive(Debug, Deserialize)]
struct CommitItem {
    #[serde(default)]
    commit: CommitDetail,
    #[serde(default)]
    repository: Option<Repo>,
    #[serde(default)]
    html_url: String,
}

#[derive(Debug, Default, Deserialize)]
struct CommitDetail {
    #[serde(default)]
    author: Option<CommitAuthor>,
}

#[derive(Debug, Deserialize)]
struct CommitAuthor {
    #[serde(default)]
    name: String,
    #[serde(default)]
    date: String,
}

#[derive(Debug, Deserialize)]
struct Repo {
    #[serde(default)]
    full_name: String,
}

#[async_trait]
impl Source for GitHub {
    fn id(&self) -> &'static str {
        "github"
    }

    fn description(&self) -> &'static str {
        "public commits and accounts bearing this address (token raises the rate limit)"
    }

    fn requirement(&self) -> Requirement {
        // Works with no credentials; a token only raises the rate limit.
        Requirement::Free
    }

    fn discloses(&self) -> &'static str {
        "the full email address, as a GitHub search query"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let mut headers = vec![("accept", "application/vnd.github+json".to_string())];
        if let Some(token) = ctx.config.key("github") {
            headers.push(("authorization", format!("Bearer {token}")));
        }

        let mut findings = Vec::new();
        let encoded = urlencoding::encode(&target.email).to_string();

        // Accounts with this address set as their public email.
        let url = format!("https://api.github.com/search/users?q={encoded}+in:email");
        match ctx.http.get_json::<UserSearch>(&url, &headers, None).await {
            Ok(Some(users)) => {
                for u in users.items.iter().take(5) {
                    findings.push(
                        Finding::new(
                            self.id(),
                            Category::Profile,
                            format!("GitHub account: {}", u.login),
                        )
                        .url(&u.html_url)
                        .detail("This address is set as the account's public email")
                        .confidence(Confidence::High),
                    );
                }
            }
            Ok(None) => {}
            Err(HttpError::Unauthorized) if ctx.config.key("github").is_none() => {
                return Err(ProbeError::Other(
                    "GitHub requires a token for search — set VESTIGIUM_GITHUB_KEY".into(),
                ));
            }
            Err(e) => return Err(ProbeError::Http(e)),
        }

        // Commits authored with this address. Searching commits needs auth, so
        // skip the request entirely when there is no token rather than burning
        // a rate-limit slot on a guaranteed rejection.
        if ctx.config.key("github").is_some() {
            let url = format!(
                "https://api.github.com/search/commits?q=author-email:{encoded}&per_page=20"
            );
            match ctx
                .http
                .get_json::<CommitSearch>(&url, &headers, None)
                .await
            {
                Ok(Some(commits)) => {
                    // The author name on a commit is whatever git was configured
                    // with — often the person's real name.
                    let mut names: Vec<String> = commits
                        .items
                        .iter()
                        .filter_map(|c| c.commit.author.as_ref())
                        .map(|a| a.name.clone())
                        .filter(|n| !n.is_empty())
                        .collect();
                    names.sort();
                    names.dedup();

                    if !names.is_empty() {
                        findings.push(
                            Finding::new(
                                self.id(),
                                Category::Profile,
                                format!("Git author name: {}", names.join(", ")),
                            )
                            .detail("Taken from the author field of public commits")
                            .confidence(Confidence::High),
                        );
                    }

                    let mut repos: Vec<String> = commits
                        .items
                        .iter()
                        .filter_map(|c| c.repository.as_ref())
                        .map(|r| r.full_name.clone())
                        .filter(|n| !n.is_empty())
                        .collect();
                    repos.sort();
                    repos.dedup();

                    if commits.total_count > 0 {
                        let mut f = Finding::new(
                            self.id(),
                            Category::Profile,
                            format!("{} public commit(s) by this address", commits.total_count),
                        )
                        .confidence(Confidence::High);
                        if !repos.is_empty() {
                            f = f.detail(format!("repositories: {}", repos.join(", ")));
                        }
                        if let Some(first) = commits.items.first() {
                            if !first.html_url.is_empty() {
                                f = f.url(&first.html_url);
                            }
                        }
                        if let Some(date) = commits
                            .items
                            .iter()
                            .filter_map(|c| c.commit.author.as_ref())
                            .map(|a| a.date.clone())
                            .find(|d| !d.is_empty())
                        {
                            f = f.date(date.chars().take(10).collect::<String>());
                        }
                        findings.push(f);
                    }
                }
                Ok(None) => {}
                Err(e) => return Err(ProbeError::Http(e)),
            }
        } else {
            findings.push(
                Finding::new(
                    self.id(),
                    Category::Summary,
                    "Commit search skipped (GitHub requires a token for it)",
                )
                .detail("Set VESTIGIUM_GITHUB_KEY to search commits by author email")
                .confidence(Confidence::Low),
            );
        }

        Ok(findings)
    }
}
