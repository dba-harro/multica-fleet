//! `SharedAgentProfile`: an agent profile defined by the admins in `fleet-system` and available
//! read-only to the OIDC groups it lists (empty: everyone), like `SharedSkillset`. It holds
//! `SharedEnvSet` names (highest priority first; its variables come only from them, HOME-128),
//! admin `McpServer` names and `SharedSkillset` names. The controller writes the allowed profiles
//! into the account's `env-profiles` Secret as `<name>.json` with the env sets expanded into
//! `vars` (users' own profiles are written as `user-<name>.json`); the portal only lists them and
//! lets agents pick them.

use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Prefix under which users' own agent profiles are offered to agents and written for the
/// machine; names of shared profiles cannot start with it.
pub const USER_PREFIX: &str = "user-";

#[derive(CustomResource, Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "fleet.multica-community.github.io",
    version = "v1alpha1",
    kind = "SharedAgentProfile",
    namespaced,
    shortname = "fap",
    category = "fleet",
    printcolumn(
        name = "Description",
        type_ = "string",
        json_path = ".spec.description"
    ),
    printcolumn(name = "Groups", type_ = "string", json_path = ".spec.groups")
)]
#[serde(rename_all = "camelCase")]
pub struct SharedAgentProfileSpec {
    /// One line shown to users.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// OIDC groups whose members may use the profile; empty: every user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Names of admin `McpServer`s (resolved with the user's groups).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<String>,
    /// Names of `SharedSkillset`s (resolved with the user's groups).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skillsets: Vec<String>,
    /// Names of `SharedEnvSet`s, highest priority first (resolved with the user's groups).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_sets: Vec<String>,
}

/// Agent profile name (users' and shared): a short DNS label.
pub fn valid_name(n: &str) -> bool {
    (1..=30).contains(&n.len())
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && !n.ends_with('-')
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Environment variable name.
pub fn valid_var(k: &str) -> bool {
    (1..=128).contains(&k.len())
        && k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Name a user's own profile (stored as `name`) goes by in the agents map and on the machine.
pub fn user_name(name: &str) -> String {
    format!("{USER_PREFIX}{name}")
}

/// Consistency check; an invalid profile is never handed to a machine or offered to users.
pub fn validate(name: &str, s: &SharedAgentProfileSpec) -> Result<(), String> {
    if !valid_name(name) {
        return Err(
            "name: lowercase letters, digits and `-`, a letter first (at most 30 characters)"
                .into(),
        );
    }
    if name.starts_with(USER_PREFIX) {
        return Err(format!(
            "name: the prefix `{USER_PREFIX}` is reserved for users' own agent profiles"
        ));
    }
    crate::shared_env_set::validate_picks(&s.env_sets, true)?;
    for m in &s.mcp_servers {
        if m.starts_with(USER_PREFIX) {
            return Err(format!("mcpServers: {m} is a user's own server"));
        }
    }
    for set in &s.skillsets {
        if set.starts_with(USER_PREFIX) {
            return Err(format!("skillsets: {set} is a user's own skill set"));
        }
    }
    Ok(())
}

/// A user in one of `groups` may use the profile (no groups: everyone).
pub fn allowed(s: &SharedAgentProfileSpec, groups: &[String]) -> bool {
    s.groups.is_empty() || s.groups.iter().any(|g| groups.contains(g))
}

/// The valid shared profiles a user in `groups` may use, sorted by name.
pub fn allowed_profiles<'a>(
    all: &'a [SharedAgentProfile],
    groups: &[String],
) -> Vec<&'a SharedAgentProfile> {
    let mut list: Vec<_> = all
        .iter()
        .filter(|p| allowed(&p.spec, groups) && validate(&p.name_any(), &p.spec).is_ok())
        .collect();
    list.sort_by_key(|p| p.name_any());
    list
}

/// A profile as an entry of the profiles Secret (`{description, envSets, mcpServers, skillsets}`,
/// env sets not yet expanded into `vars`, MCP names not yet resolved).
pub fn profile_doc(s: &SharedAgentProfileSpec) -> Value {
    json!({
        "description": s.description,
        "envSets": s.env_sets,
        "mcpServers": s.mcp_servers,
        "skillsets": s.skillsets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(name: &str, yaml: &str) -> SharedAgentProfile {
        SharedAgentProfile::new(name, serde_yaml::from_str(yaml).unwrap())
    }

    #[test]
    fn validates_names_and_refs() {
        let ok = shared(
            "team",
            "description: Team\ngroups: [dev]\nenvSets: [github]\nmcpServers: [docs]\nskillsets: [review]\n",
        );
        assert_eq!(validate("team", &ok.spec), Ok(()));
        assert!(allowed(&ok.spec, &["dev".into()]));
        assert!(!allowed(&ok.spec, &["ops".into()]));
        assert!(validate("user-team", &ok.spec).is_err());
        assert!(validate("Team", &ok.spec).is_err());
        assert!(validate("a_b", &ok.spec).is_err());
        let mut bad = ok.spec.clone();
        bad.mcp_servers.push("user-x".into());
        assert!(validate("team", &bad).is_err());
        let mut bad = ok.spec.clone();
        bad.skillsets.push("user-x".into());
        assert!(validate("team", &bad).is_err());
        let mut bad = ok.spec.clone();
        bad.env_sets.push("user-ops".into());
        assert!(validate("team", &bad).is_err());
        assert_eq!(user_name("ops"), "user-ops");
    }

    #[test]
    fn allowed_profiles_and_doc() {
        let all = [
            shared("team", "groups: [dev]\nenvSets: [b, a]"),
            shared("open", "mcpServers: [docs]"),
            shared("broken", "envSets: [user-x]"),
        ];
        let names = |g: &[String]| {
            allowed_profiles(&all, g)
                .iter()
                .map(|p| p.name_any())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&["dev".into()]), ["open", "team"]);
        assert_eq!(names(&[]), ["open"]);
        let doc = profile_doc(&all[0].spec);
        assert_eq!(doc["envSets"], json!(["b", "a"]));
        assert!(doc.get("vars").is_none());
        assert_eq!(profile_doc(&all[1].spec)["mcpServers"], json!(["docs"]));
    }
}
