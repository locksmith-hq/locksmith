//! What a service account's trust pins (ci-and-terminal-secrets.md, "What a trust must pin").
//!
//! A trust is described in the platform's own words and never as a pattern: every check is an exact value, or one of a
//! fixed list this file holds. The checks are worked out from the stored description at each sign-in, so a rule added
//! here holds for the trusts that exist already.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;

use crate::workload::{GITHUB_ISSUER, normalise_issuer, shared_issuer};

const GITLAB_ISSUER: &str = "https://gitlab.com";
const TERRAFORM_ISSUER: &str = "https://app.terraform.io";
/// Longest text a trust may pin a claim to.
const MAX_TEXT: usize = 255;
/// Most claims of a general trust, the subject not counted.
const MAX_CLAIMS: usize = 8;
/// Claims the verifier itself checks, or that differ in every token.
const RESERVED: [&str; 8] = ["iss", "aud", "sub", "exp", "iat", "nbf", "jti", "typ"];

/// The GitHub events that only someone who can write to the repository causes. Others are refused: `pull_request_target`,
/// `issue_comment` and `workflow_run` run on the main branch for an outsider, so a branch does not tell them apart.
const GITHUB_EVENTS: &[&str] = &[
    "push",
    "workflow_dispatch",
    "schedule",
    "release",
    "repository_dispatch",
    "deployment",
    "merge_group",
];
/// The same for GitLab. A merge request's pipeline names the source branch, which the asker chooses.
const GITLAB_SOURCES: &[&str] = &["push", "web", "schedule", "api", "trigger", "pipeline"];

/// The job, run or workload that may sign in, in the words of its platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "platform", rename_all = "snake_case", deny_unknown_fields)]
pub enum Trusted {
    /// GitHub Actions on github.com. Needs an environment, a branch or both. Runs of `pull_request`,
    /// `pull_request_target`, `issue_comment` and other events an outsider can cause are always refused.
    Github {
        /// `owner/name`.
        repository: String,
        /// The repository's number, because a name can be taken over by another owner.
        repository_id: String,
        /// The GitHub environment the job must name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        /// The one branch the run must be on, by its name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
    },
    /// GitLab CI/CD. Needs an environment, a branch or both, and always a protected branch or tag. Merge request
    /// pipelines are always refused.
    Gitlab {
        /// Your own GitLab's address. Without one it is `https://gitlab.com`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        /// The project's number.
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
    },
    /// A run of one HCP Terraform or Terraform Enterprise workspace.
    HcpTerraform {
        /// Your Terraform Enterprise's address. Without one it is `https://app.terraform.io`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        /// `org-...`.
        organization_id: String,
        /// `ws-...`.
        workspace_id: String,
        /// `plan` or `apply`: one trust for each.
        run_phase: RunPhase,
    },
    /// Any other issuer of your own, such as a Kubernetes cluster.
    Oidc {
        issuer: String,
        /// The exact `sub`.
        subject: String,
        /// Other claims that must have exactly these values.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        claims: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunPhase {
    Plan,
    Apply,
}

/// What one claim must be.
#[derive(Debug, PartialEq, Eq)]
enum Must {
    Be(String),
    BeOneOf(&'static [&'static str]),
}

impl Trusted {
    /// Refuses a trust that would let in more than it says. The text is safe to return to the caller.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.issuer()?;
        match self {
            Self::Github {
                repository,
                repository_id,
                environment,
                branch,
            } => {
                let named = repository.split_once('/').is_some_and(|(owner, name)| {
                    !owner.is_empty() && !name.is_empty() && !name.contains('/')
                });
                if !named || !exact(repository) {
                    return Err("`repository` must be `owner/name`");
                }
                if !number(repository_id) {
                    return Err("`repository_id` must be the repository's number");
                }
                place(environment.as_deref(), branch.as_deref())
            }
            Self::Gitlab {
                project_id,
                environment,
                branch,
                ..
            } => {
                if !number(project_id) {
                    return Err("`project_id` must be the project's number");
                }
                place(environment.as_deref(), branch.as_deref())
            }
            Self::HcpTerraform {
                organization_id,
                workspace_id,
                ..
            } => {
                if !tagged(organization_id, "org-") {
                    return Err("`organization_id` must be the id that starts with `org-`");
                }
                if !tagged(workspace_id, "ws-") {
                    return Err("`workspace_id` must be the id that starts with `ws-`");
                }
                Ok(())
            }
            Self::Oidc {
                issuer,
                subject,
                claims,
            } => {
                if shared_issuer(issuer) {
                    return Err(
                        "every customer of this platform shares its issuer: use the platform's own kind of trust where there is one",
                    );
                }
                if !exact(subject) {
                    return Err("`subject` must be the exact `sub`, without `*`");
                }
                if claims.len() > MAX_CLAIMS {
                    return Err("a trust checks at most 8 more claims");
                }
                if claims
                    .iter()
                    .any(|(k, v)| !exact(k) || !exact(v) || RESERVED.contains(&k.as_str()))
                {
                    return Err(
                        "`claims` needs claim names and their exact values, without `*`, and not the standard claims",
                    );
                }
                Ok(())
            }
        }
    }

    /// Whether a production secret may be read through it. A GitHub job needs a GitHub environment for that, because it is
    /// where a person can be asked first; a branch alone has no such step.
    pub fn for_production(&self) -> bool {
        !matches!(
            self,
            Self::Github {
                environment: None,
                ..
            }
        )
    }

    /// The address whose keys sign the identity tokens.
    pub fn issuer(&self) -> Result<String, &'static str> {
        let given = match self {
            Self::Github { .. } => return Ok(GITHUB_ISSUER.to_owned()),
            Self::Gitlab { issuer, .. } => issuer.as_deref().unwrap_or(GITLAB_ISSUER),
            Self::HcpTerraform { issuer, .. } => issuer.as_deref().unwrap_or(TERRAFORM_ISSUER),
            Self::Oidc { issuer, .. } => issuer,
        };
        normalise_issuer(given).map_err(|e| e.detail())
    }

    fn checks(&self) -> Vec<(&str, Must)> {
        let be = |v: &str| Must::Be(v.to_owned());
        let mut out = Vec::new();
        match self {
            Self::Github {
                repository,
                repository_id,
                environment,
                branch,
            } => {
                out.push(("repository", be(repository)));
                out.push(("repository_id", be(repository_id)));
                out.push(("event_name", Must::BeOneOf(GITHUB_EVENTS)));
                if let Some(e) = environment {
                    out.push(("environment", be(e)));
                }
                if let Some(b) = branch {
                    out.push(("ref", Must::Be(format!("refs/heads/{b}"))));
                }
            }
            Self::Gitlab {
                project_id,
                environment,
                branch,
                ..
            } => {
                out.push(("project_id", be(project_id)));
                out.push(("ref_protected", be("true")));
                out.push(("pipeline_source", Must::BeOneOf(GITLAB_SOURCES)));
                if let Some(e) = environment {
                    out.push(("environment", be(e)));
                }
                if let Some(b) = branch {
                    out.push(("ref_type", be("branch")));
                    out.push(("ref", be(b)));
                }
            }
            Self::HcpTerraform {
                organization_id,
                workspace_id,
                run_phase,
                ..
            } => {
                out.push(("terraform_organization_id", be(organization_id)));
                out.push(("terraform_workspace_id", be(workspace_id)));
                let phase = match run_phase {
                    RunPhase::Plan => "plan",
                    RunPhase::Apply => "apply",
                };
                out.push(("terraform_run_phase", be(phase)));
            }
            Self::Oidc {
                subject, claims, ..
            } => {
                out.push(("sub", be(subject)));
                out.extend(claims.iter().map(|(k, v)| (k.as_str(), be(v))));
            }
        }
        out
    }

    /// Whether the claims of a verified identity token are those of this trust. A missing claim fails.
    pub fn accepts(&self, claims: &Map<String, Value>) -> bool {
        self.checks().iter().all(|(claim, must)| {
            text(claims, claim).is_some_and(|actual| match must {
                Must::Be(value) => actual == *value,
                Must::BeOneOf(values) => values.contains(&actual.as_str()),
            })
        })
    }

    /// What the audit log keeps of a verified token: the claims this trust checks, then which run it was.
    pub fn named(&self, claims: &Map<String, Value>) -> Vec<(String, String)> {
        let run: &[&str] = match self {
            Self::Github { .. } => &["run_id", "sha", "ref", "workflow_ref"],
            Self::Gitlab { .. } => &["pipeline_id", "job_id", "sha", "ref"],
            Self::HcpTerraform { .. } => &["terraform_run_id"],
            Self::Oidc { .. } => &[],
        };
        let checks = self.checks();
        let mut names: Vec<&str> = checks.iter().map(|(claim, _)| *claim).collect();
        for claim in run {
            if !names.contains(claim) {
                names.push(claim);
            }
        }
        names
            .into_iter()
            .filter_map(|claim| Some((claim.to_owned(), text(claims, claim)?)))
            .collect()
    }
}

/// A claim as text. Platforms differ in whether a number or a yes is a JSON string.
fn text(claims: &Map<String, Value>, name: &str) -> Option<String> {
    match claims.get(name)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// An environment, a branch or both: the repository alone would let in anyone who can push any branch.
fn place(environment: Option<&str>, branch: Option<&str>) -> Result<(), &'static str> {
    if environment.is_none() && branch.is_none() {
        return Err(
            "name an environment or one branch: with the repository alone, anyone who can push any branch could sign in",
        );
    }
    if environment.is_some_and(|e| !exact(e)) {
        return Err("`environment` must be one name, without `*`");
    }
    if branch.is_some_and(|b| !exact(b) || b.starts_with("refs/")) {
        return Err("`branch` must be the name of one branch, such as `main`, without `*`");
    }
    Ok(())
}

/// One value and not a pattern. Nothing treats `*` as one; it is refused because its writer expects it to be.
fn exact(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TEXT
        && s.trim() == s
        && !s.contains('*')
        && !s.chars().any(char::is_control)
}

fn number(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

fn tagged(s: &str, prefix: &str) -> bool {
    s.len() <= MAX_TEXT
        && s.strip_prefix(prefix)
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn trust(v: Value) -> Trusted {
        serde_json::from_value(v).unwrap()
    }

    fn refused(v: Value) -> bool {
        serde_json::from_value::<Trusted>(v.clone()).map_or(true, |t| t.validate().is_err())
    }

    /// `base` with `changes` over it; a null takes the member away.
    fn with(base: &Value, changes: Value) -> Value {
        let mut out = base.clone();
        for (k, v) in changes.as_object().unwrap() {
            if v.is_null() {
                out.as_object_mut().unwrap().remove(k);
            } else {
                out[k] = v.clone();
            }
        }
        out
    }

    fn accepts(t: &Trusted, claims: Value) -> bool {
        t.accepts(claims.as_object().unwrap())
    }

    #[test]
    fn a_github_trust_takes_one_place_of_one_repository_and_no_outsiders_event() {
        let base = json!({ "platform": "github", "repository": "acme/shop", "repository_id": "42", "environment": "production" });
        let t = trust(base.clone());
        assert_eq!(t.validate(), Ok(()));
        assert_eq!(t.issuer().unwrap(), GITHUB_ISSUER);
        for bad in [
            json!({ "environment": null }),
            json!({ "environment": "*" }),
            json!({ "environment": "prod*" }),
            json!({ "branch": "release/*" }),
            json!({ "branch": "refs/heads/main" }),
            json!({ "branch": "" }),
            json!({ "repository": "acme" }),
            json!({ "repository": "acme/*" }),
            json!({ "repository": "acme/shop/x" }),
            json!({ "repository": "/shop" }),
            json!({ "repository_id": null }),
            json!({ "repository_id": "shop" }),
            json!({ "issuer": "https://evil.example" }),
        ] {
            assert!(refused(with(&base, bad.clone())), "{bad}");
        }

        let run = json!({
            "repository": "acme/shop", "repository_id": "42", "environment": "production",
            "event_name": "push", "ref": "refs/heads/main", "run_id": "7", "actor": "someone",
        });
        assert!(accepts(&t, run.clone()));
        for other in [
            json!({ "repository_id": "43" }),
            json!({ "repository": "evil/shop" }),
            json!({ "environment": "staging" }),
            json!({ "environment": null }),
            json!({ "event_name": "pull_request" }),
            json!({ "event_name": "pull_request_target" }),
            json!({ "event_name": "issue_comment" }),
            json!({ "event_name": "workflow_run" }),
            json!({ "event_name": null }),
        ] {
            assert!(!accepts(&t, with(&run, other.clone())), "{other}");
        }
        assert_eq!(
            t.named(run.as_object().unwrap()),
            [
                ("repository", "acme/shop"),
                ("repository_id", "42"),
                ("event_name", "push"),
                ("environment", "production"),
                ("run_id", "7"),
                ("ref", "refs/heads/main"),
            ]
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
        );

        let branch = trust(with(
            &base,
            json!({ "environment": null, "branch": "main" }),
        ));
        assert_eq!(branch.validate(), Ok(()));
        assert!(accepts(&branch, run.clone()));
        for r in ["refs/heads/main2", "refs/tags/main", "refs/pull/1/merge"] {
            assert!(!accepts(&branch, with(&run, json!({ "ref": r }))), "{r}");
        }
    }

    #[test]
    fn a_gitlab_trust_needs_a_protected_ref_and_refuses_merge_requests() {
        let base = json!({ "platform": "gitlab", "project_id": "20", "branch": "main" });
        let t = trust(base.clone());
        assert_eq!(t.validate(), Ok(()));
        assert_eq!(t.issuer().unwrap(), "https://gitlab.com");
        let own = trust(with(
            &base,
            json!({ "issuer": "https://git.acme.example/" }),
        ));
        assert_eq!(own.issuer().unwrap(), "https://git.acme.example");
        for bad in [
            json!({ "branch": null }),
            json!({ "project_id": "acme/shop" }),
            json!({ "issuer": "http://git.acme.example" }),
        ] {
            assert!(refused(with(&base, bad.clone())), "{bad}");
        }
        let job = json!({
            "project_id": "20", "ref": "main", "ref_type": "branch", "ref_protected": "true",
            "pipeline_source": "push",
        });
        assert!(accepts(&t, job.clone()));
        // The same claims as JSON numbers and booleans.
        assert!(accepts(
            &t,
            with(&job, json!({ "project_id": 20, "ref_protected": true }))
        ));
        for other in [
            json!({ "project_id": "21" }),
            json!({ "ref_protected": "false" }),
            json!({ "ref_protected": null }),
            json!({ "ref_type": "tag" }),
            json!({ "pipeline_source": "merge_request_event" }),
            json!({ "pipeline_source": "external_pull_request_event" }),
            json!({ "pipeline_source": ["push"] }),
        ] {
            assert!(!accepts(&t, with(&job, other.clone())), "{other}");
        }
        let env = trust(with(
            &base,
            json!({ "branch": null, "environment": "production" }),
        ));
        assert!(!accepts(&env, job.clone()));
        assert!(accepts(
            &env,
            with(&job, json!({ "environment": "production" }))
        ));
    }

    #[test]
    fn a_terraform_trust_is_one_phase_of_one_workspace() {
        let base = json!({ "platform": "hcp_terraform", "organization_id": "org-a1", "workspace_id": "ws-b2", "run_phase": "apply" });
        let t = trust(base.clone());
        assert_eq!(t.validate(), Ok(()));
        assert_eq!(t.issuer().unwrap(), "https://app.terraform.io");
        for bad in [
            json!({ "organization_id": "acme" }),
            json!({ "workspace_id": "ws-" }),
            json!({ "workspace_id": "ws-*" }),
            json!({ "run_phase": "*" }),
            json!({ "run_phase": null }),
        ] {
            assert!(refused(with(&base, bad.clone())), "{bad}");
        }
        let run = json!({
            "terraform_organization_id": "org-a1", "terraform_workspace_id": "ws-b2",
            "terraform_run_phase": "apply", "terraform_run_id": "run-1",
        });
        assert!(accepts(&t, run.clone()));
        assert!(!accepts(
            &t,
            with(&run, json!({ "terraform_run_phase": "plan" }))
        ));
        assert!(!accepts(
            &t,
            with(&run, json!({ "terraform_workspace_id": "ws-c3" }))
        ));
        let plan = trust(with(&base, json!({ "run_phase": "plan" })));
        assert!(!accepts(&plan, run));
    }

    #[test]
    fn a_general_trust_is_exact_and_never_on_a_shared_issuer() {
        let base = json!({ "platform": "oidc", "issuer": "https://k8s.acme.example", "subject": "system:serviceaccount:ci:deploy" });
        let t = trust(base.clone());
        assert_eq!(t.validate(), Ok(()));
        let many: Map<String, Value> = (0..9).map(|i| (format!("c{i}"), json!("v"))).collect();
        for bad in [
            json!({ "subject": "system:serviceaccount:ci:*" }),
            json!({ "subject": "" }),
            json!({ "issuer": "http://k8s.acme.example" }),
            json!({ "issuer": GITHUB_ISSUER }),
            json!({ "issuer": "https://gitlab.com" }),
            json!({ "issuer": "https://app.terraform.io/" }),
            json!({ "claims": { "aud": "x" } }),
            json!({ "claims": { "team": "a*" } }),
            json!({ "claims": many }),
        ] {
            assert!(refused(with(&base, bad.clone())), "{bad}");
        }
        let two = trust(with(&base, json!({ "claims": { "team": "shop" } })));
        assert_eq!(two.validate(), Ok(()));
        let sub = "system:serviceaccount:ci:deploy";
        assert!(accepts(&t, json!({ "sub": sub })));
        assert!(!accepts(
            &t,
            json!({ "sub": "system:serviceaccount:ci:deploy2" })
        ));
        assert!(!accepts(&two, json!({ "sub": sub })));
        assert!(accepts(&two, json!({ "sub": sub, "team": "shop" })));
    }
}
