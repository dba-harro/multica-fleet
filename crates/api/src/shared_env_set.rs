//! `SharedEnvSet`: a named set of environment variables defined by the admins in `fleet-system`
//! and available to the OIDC groups it lists (empty: everyone), like `SharedSkillset` (HOME-128).
//! It holds plain variables and variables taken from Secrets in `fleet-system` (`secretVars`).
//! Agent profiles (users' own and `SharedAgentProfile`s) pick env sets by name instead of holding
//! variables themselves; users' own env sets go by `user-<name>`.
//!
//! Priority: the env sets of a profile are listed highest priority first. When two of them set
//! the same variable, the earlier one wins ([`resolve`]); nothing is refused. [`expand`] turns a
//! profile's `envSets` into its variables; the controller writes them as the profile's `vars` for
//! the machine, the portal shows them on the Agents page.
//!
//! Users' own env sets live in the account's profiles Secret under [`USER_ENV_SETS_KEY`]
//! (`{"<name>": {"description", "vars": {…}}}`, plain values only); that map is not copied to
//! machines.

use std::collections::{BTreeMap, BTreeSet};

use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Prefix under which users' own env sets are picked; names of shared env sets cannot start
/// with it.
pub const USER_PREFIX: &str = "user-";
/// Most variables (plain and secret together) in one env set.
pub const MAX_VARS: usize = 200;
/// Largest variable value.
pub const MAX_VALUE_BYTES: usize = 16 * 1024;
/// Most env sets one agent profile picks.
pub const MAX_PER_PROFILE: usize = 20;
/// Key of the profiles Secret holding a user's own env sets.
pub const USER_ENV_SETS_KEY: &str = "user-envsets.map";

#[derive(CustomResource, Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "fleet.multica-community.github.io",
    version = "v1alpha1",
    kind = "SharedEnvSet",
    namespaced,
    shortname = "fes",
    category = "fleet",
    printcolumn(
        name = "Description",
        type_ = "string",
        json_path = ".spec.description"
    ),
    printcolumn(name = "Groups", type_ = "string", json_path = ".spec.groups")
)]
#[serde(rename_all = "camelCase")]
pub struct SharedEnvSetSpec {
    /// One line shown to users.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// OIDC groups whose members may use the env set; empty: every user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Environment variables, shown to users.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    /// Environment variables read from Secrets in `fleet-system`; users never see the values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_vars: BTreeMap<String, SecretVarRef>,
}

/// Secret key in `fleet-system` holding a variable's value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecretVarRef {
    pub name: String,
    pub key: String,
}

/// Env set name (users' and shared): a short DNS label, as for agent profiles.
pub fn valid_name(n: &str) -> bool {
    crate::shared_agent_profile::valid_name(n)
}

/// Name a user's own env set (stored as `name`) goes by in agent profiles.
pub fn user_name(name: &str) -> String {
    format!("{USER_PREFIX}{name}")
}

/// Checks variable names and values (plain and secret) of an env set (users' own sets have no
/// secret variables).
pub fn validate_vars(
    vars: &BTreeMap<String, String>,
    secret_vars: &BTreeMap<String, SecretVarRef>,
) -> Result<(), String> {
    if vars.len() + secret_vars.len() > MAX_VARS {
        return Err(format!("at most {MAX_VARS} variables"));
    }
    for k in vars.keys().chain(secret_vars.keys()) {
        if !crate::shared_agent_profile::valid_var(k) {
            return Err(format!("variable {k:?}: not a variable name"));
        }
        if crate::profile::reserved_env(k) {
            return Err(format!("variable {k}: set by the machine itself"));
        }
    }
    for (k, v) in vars {
        if v.len() > MAX_VALUE_BYTES || v.contains('\0') {
            return Err(format!("variable {k}: value too long"));
        }
        if secret_vars.contains_key(k) {
            return Err(format!("variable {k}: set in both vars and secretVars"));
        }
    }
    for (k, r) in secret_vars {
        if r.name.trim().is_empty() || r.key.trim().is_empty() {
            return Err(format!("secretVars.{k}: name and key are required"));
        }
    }
    Ok(())
}

/// Consistency check; an invalid env set is never resolved or offered to users.
pub fn validate(name: &str, s: &SharedEnvSetSpec) -> Result<(), String> {
    if !valid_name(name) {
        return Err(
            "name: lowercase letters, digits and `-`, a letter first (at most 30 characters)"
                .into(),
        );
    }
    if name.starts_with(USER_PREFIX) {
        return Err(format!(
            "name: the prefix `{USER_PREFIX}` is reserved for users' own env sets"
        ));
    }
    validate_vars(&s.vars, &s.secret_vars)
}

/// Checks the env set names an agent profile picks (highest priority first). `shared_only`:
/// a `SharedAgentProfile`, which cannot pick users' own sets.
pub fn validate_picks(names: &[String], shared_only: bool) -> Result<(), String> {
    if names.len() > MAX_PER_PROFILE {
        return Err(format!("envSets: at most {MAX_PER_PROFILE}"));
    }
    for (i, n) in names.iter().enumerate() {
        let plain = n.strip_prefix(USER_PREFIX).unwrap_or(n);
        if !valid_name(plain) {
            return Err(format!("envSets: {n:?} is not an env set name"));
        }
        if shared_only && n.starts_with(USER_PREFIX) {
            return Err(format!("envSets: {n} is a user's own env set"));
        }
        if names[..i].contains(n) {
            return Err(format!("envSets: {n} is listed twice"));
        }
    }
    Ok(())
}

/// A user in one of `groups` may use the env set (no groups: everyone).
pub fn allowed(s: &SharedEnvSetSpec, groups: &[String]) -> bool {
    s.groups.is_empty() || s.groups.iter().any(|g| groups.contains(g))
}

/// The valid shared env sets a user in `groups` may use, sorted by name.
pub fn allowed_sets<'a>(all: &'a [SharedEnvSet], groups: &[String]) -> Vec<&'a SharedEnvSet> {
    let mut list: Vec<_> = all
        .iter()
        .filter(|s| allowed(&s.spec, groups) && validate(&s.name_any(), &s.spec).is_ok())
        .collect();
    list.sort_by_key(|s| s.name_any());
    list
}

/// The variables of a shared env set. `secret` looks up a Secret key in `fleet-system`; a missing
/// value leaves the variable unset.
pub fn set_vars(
    s: &SharedEnvSetSpec,
    secret: impl Fn(&SecretVarRef) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut vars = s.vars.clone();
    for (k, r) in &s.secret_vars {
        if let Some(v) = secret(r) {
            vars.insert(k.clone(), v);
        }
    }
    vars
}

/// A variable one source sets and a higher priority source replaces with another value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Overridden {
    pub var: String,
    /// Source whose value is used.
    pub winner: String,
    /// Source whose value is not.
    pub loser: String,
}

/// Merged variables of `sources` (`(name, vars)`, highest priority first): for each variable the
/// value and name of the first source that sets it, plus every variable a later source sets to
/// another value.
pub fn resolve<'a>(
    sources: impl IntoIterator<Item = (&'a str, &'a BTreeMap<String, String>)>,
) -> (BTreeMap<String, (String, String)>, Vec<Overridden>) {
    let mut merged: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut overridden = vec![];
    for (name, vars) in sources {
        for (k, v) in vars {
            match merged.get(k) {
                Some((value, winner)) => {
                    if value != v {
                        overridden.push(Overridden {
                            var: k.clone(),
                            winner: winner.clone(),
                            loser: name.to_string(),
                        });
                    }
                }
                None => {
                    merged.insert(k.clone(), (v.clone(), name.to_string()));
                }
            }
        }
    }
    (merged, overridden)
}

/// A user's own env set (an entry of [`USER_ENV_SETS_KEY`]).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct UserEnvSet {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
}

/// Checks a user's own env set (stored under `name`).
pub fn validate_user(name: &str, s: &UserEnvSet) -> Result<(), String> {
    if !valid_name(name) {
        return Err(
            "name: lowercase letters, digits and `-`, a letter first (at most 30 characters)"
                .into(),
        );
    }
    validate_vars(&s.vars, &BTreeMap::new())
}

/// The valid entries of a stored [`USER_ENV_SETS_KEY`] map; anything else is skipped.
pub fn parse_user_map(raw: &serde_json::Value) -> BTreeMap<String, UserEnvSet> {
    let mut out = BTreeMap::new();
    for (name, value) in raw.as_object().into_iter().flatten() {
        let Ok(s) = serde_json::from_value::<UserEnvSet>(value.clone()) else {
            continue;
        };
        if validate_user(name, &s).is_ok() {
            out.insert(name.clone(), s);
        }
    }
    out
}

/// The env set names an agent profile document picks (`envSets`, highest priority first).
pub fn picks_of(doc: &serde_json::Value) -> Vec<String> {
    doc["envSets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

/// The variables an agent profile gets from its env sets.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Expanded {
    /// Variable -> (value, name of the env set it comes from, as picked).
    pub vars: BTreeMap<String, (String, String)>,
    /// Variables whose value comes from a Secret (users never see it).
    pub secret: BTreeSet<String>,
    /// Variables a lower priority env set sets to another value.
    pub overridden: Vec<Overridden>,
}

impl Expanded {
    /// Just the values.
    pub fn values(&self) -> BTreeMap<String, String> {
        self.vars
            .iter()
            .map(|(k, (v, _))| (k.clone(), v.clone()))
            .collect()
    }
}

/// Expands `picks` (highest priority first): `user-<name>` from the user's own sets `user`, plain
/// names from the valid `shared` sets `groups` may use, with Secret values from `secret`. Names
/// that are gone or not allowed are skipped.
pub fn expand(
    picks: &[String],
    user: &BTreeMap<String, UserEnvSet>,
    shared: &[SharedEnvSet],
    groups: &[String],
    secret: impl Fn(&SecretVarRef) -> Option<String>,
) -> Expanded {
    let allowed = allowed_sets(shared, groups);
    let mut sources: Vec<(String, BTreeMap<String, String>, BTreeSet<String>)> = vec![];
    for pick in picks {
        if sources.iter().any(|(n, _, _)| n == pick) {
            continue;
        }
        if let Some(own) = pick.strip_prefix(USER_PREFIX) {
            if let Some(s) = user.get(own) {
                sources.push((pick.clone(), s.vars.clone(), BTreeSet::new()));
            }
        } else if let Some(s) = allowed.iter().find(|s| s.name_any() == *pick) {
            let hidden = s.spec.secret_vars.keys().cloned().collect();
            sources.push((pick.clone(), set_vars(&s.spec, &secret), hidden));
        }
    }
    let (vars, overridden) = resolve(sources.iter().map(|(n, v, _)| (n.as_str(), v)));
    let secret = vars
        .iter()
        .filter(|(k, (_, from))| {
            sources
                .iter()
                .any(|(n, _, hidden)| n == from && hidden.contains(*k))
        })
        .map(|(k, _)| k.clone())
        .collect();
    Expanded {
        vars,
        secret,
        overridden,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(name: &str, yaml: &str) -> SharedEnvSet {
        SharedEnvSet::new(name, serde_yaml::from_str(yaml).unwrap())
    }

    #[test]
    fn validates_names_and_vars() {
        let ok = shared(
            "github",
            "description: GitHub\ngroups: [dev]\nvars: {GH_HOST: github.com}\nsecretVars:\n  GH_TOKEN: {name: s, key: k}\n",
        );
        assert_eq!(validate("github", &ok.spec), Ok(()));
        assert!(allowed(&ok.spec, &["dev".into()]));
        assert!(!allowed(&ok.spec, &["ops".into()]));
        assert!(validate("user-github", &ok.spec).is_err());
        assert!(validate("GitHub", &ok.spec).is_err());
        let mut bad = ok.spec.clone();
        bad.vars.insert("GH_TOKEN".into(), "x".into());
        assert!(validate("github", &bad).is_err());
        let mut bad = ok.spec.clone();
        bad.vars.insert("FLEET_X".into(), "off".into());
        assert!(validate("github", &bad).is_err());
        let mut bad = ok.spec.clone();
        bad.vars.insert("A".into(), "x".repeat(MAX_VALUE_BYTES + 1));
        assert!(validate("github", &bad).is_err());
        let mut bad = ok.spec.clone();
        bad.secret_vars.insert(
            "K".into(),
            SecretVarRef {
                name: " ".into(),
                key: "k".into(),
            },
        );
        assert!(validate("github", &bad).is_err());
        assert_eq!(user_name("ops"), "user-ops");
    }

    #[test]
    fn validates_picks() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            validate_picks(&names(&["github", "user-ops"]), false),
            Ok(())
        );
        assert!(validate_picks(&names(&["user-ops"]), true).is_err());
        assert!(validate_picks(&names(&["a", "a"]), false).is_err());
        assert!(validate_picks(&names(&["user-"]), false).is_err());
        assert!(validate_picks(&names(&["A"]), false).is_err());
        let many: Vec<String> = (0..=MAX_PER_PROFILE).map(|i| format!("s{i}")).collect();
        assert!(validate_picks(&many, false).is_err());
    }

    #[test]
    fn allowed_sets_and_vars_with_secrets() {
        let all = [
            shared("team", "groups: [dev]\nvars: {A: '1'}"),
            shared(
                "open",
                "vars: {P: x}\nsecretVars: {T: {name: s, key: k}, M: {name: s, key: gone}}",
            ),
            shared("broken", "vars: {'': x}"),
        ];
        let names = |g: &[String]| {
            allowed_sets(&all, g)
                .iter()
                .map(|s| s.name_any())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&["dev".into()]), ["open", "team"]);
        assert_eq!(names(&[]), ["open"]);
        let vars = set_vars(&all[1].spec, |r| (r.key == "k").then(|| "secret".into()));
        assert_eq!(vars["T"], "secret");
        assert_eq!(vars["P"], "x");
        assert!(!vars.contains_key("M"));
    }

    #[test]
    fn first_source_wins() {
        let m = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>()
        };
        let high = m(&[("A", "1"), ("B", "same")]);
        let low = m(&[("A", "2"), ("B", "same"), ("C", "3")]);
        let (merged, overridden) = resolve([("high", &high), ("low", &low)]);
        assert_eq!(merged["A"], ("1".into(), "high".into()));
        assert_eq!(merged["B"], ("same".into(), "high".into()));
        assert_eq!(merged["C"], ("3".into(), "low".into()));
        assert_eq!(
            overridden,
            [Overridden {
                var: "A".into(),
                winner: "high".into(),
                loser: "low".into()
            }]
        );
    }

    #[test]
    fn expands_picks_in_priority_order() {
        let all = [
            shared(
                "github",
                "vars: {GH_HOST: github.com, A: shared}\nsecretVars: {GH_TOKEN: {name: s, key: k}}",
            ),
            shared("team", "groups: [dev]\nvars: {T: '1'}"),
        ];
        let user = parse_user_map(&serde_json::json!({
            "ops": {"description": "Ops", "vars": {"A": "mine", "GH_TOKEN": "own"}},
            "bad": {"vars": {"FLEET_X": "1"}},
            "Bad": {"vars": {}},
            "junk": 3,
        }));
        assert_eq!(user.keys().collect::<Vec<_>>(), ["ops"]);
        let picks = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let secret = |r: &SecretVarRef| (r.key == "k").then(|| "tok".to_string());
        let ex = expand(
            &picks(&["github", "user-ops", "team", "gone", "user-bad"]),
            &user,
            &all,
            &[],
            secret,
        );
        assert_eq!(ex.vars["A"], ("shared".into(), "github".into()));
        assert_eq!(ex.vars["GH_TOKEN"], ("tok".into(), "github".into()));
        assert!(!ex.vars.contains_key("T"), "team is not allowed");
        assert_eq!(ex.secret, BTreeSet::from(["GH_TOKEN".to_string()]));
        assert_eq!(ex.overridden.len(), 2);
        assert_eq!(ex.values()["GH_HOST"], "github.com");
        // the own set first: its values win and are not secret
        let ex = expand(&picks(&["user-ops", "github"]), &user, &all, &[], secret);
        assert_eq!(ex.vars["GH_TOKEN"], ("own".into(), "user-ops".into()));
        assert!(ex.secret.is_empty());
        assert_eq!(
            picks_of(&serde_json::json!({"envSets": ["a", 1, "b"]})),
            ["a", "b"]
        );
    }
}
