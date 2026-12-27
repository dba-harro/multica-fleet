//! Admin-defined `SharedAgentProfile` and `SharedEnvSet` resources (system namespace), read-only
//! for the portal, and the profile names agents use: a user's own profile `<name>` goes by
//! `user-<name>` (as the controller writes it for the machine), a shared profile by its plain
//! name. A profile's variables come only from the env sets it picks (HOME-128), expanded here the
//! same way the controller does for the machine ([`api::shared_env_set::expand`]).

use std::collections::BTreeMap;

use api::shared_agent_profile;
use api::shared_env_set;
use api::{SharedAgentProfile, SharedEnvSet};
use kube::ResourceExt;
use kube::api::{Api, ListParams};
use serde_json::{Value, json};

use crate::AppState;

/// The admins' shared agent profiles and env sets (each sorted by name).
#[derive(Clone, Debug, Default)]
pub struct Shared {
    pub profiles: Vec<SharedAgentProfile>,
    pub env_sets: Vec<SharedEnvSet>,
}

/// All `SharedAgentProfile` and `SharedEnvSet` resources in the system namespace.
pub async fn all(st: &AppState) -> Result<Shared, crate::AppError> {
    let ns = &st.0.config.system_namespace;
    let lp = ListParams::default();
    let profile_api = Api::<SharedAgentProfile>::namespaced(st.0.kube.clone(), ns);
    let env_set_api = Api::<SharedEnvSet>::namespaced(st.0.kube.clone(), ns);
    let (profiles, env_sets) = tokio::try_join!(profile_api.list(&lp), env_set_api.list(&lp))
        .map_err(crate::AppError::kube)?;
    let mut profiles = profiles.items;
    profiles.sort_by_key(|s| s.name_any());
    let mut env_sets = env_sets.items;
    env_sets.sort_by_key(|s| s.name_any());
    Ok(Shared { profiles, env_sets })
}

/// Value shown for (and compared in collision checks of) a secret variable.
pub fn secret_placeholder(r: &api::SecretVarRef) -> String {
    format!("(Secret {}/{})", r.name, r.key)
}

/// The user's own env sets stored in the profiles Secret.
pub fn user_env_sets(
    stored: &BTreeMap<String, Value>,
) -> BTreeMap<String, shared_env_set::UserEnvSet> {
    stored
        .get(crate::secrets::USER_ENV_SETS_ENTRY)
        .map(shared_env_set::parse_user_map)
        .unwrap_or_default()
}

/// The stored profiles Secret entries as agents see them: own profiles renamed `user-<name>`,
/// every other entry (subscriptions, agents map, own MCP servers) unchanged, plus the valid shared
/// profiles the groups may use under their plain name. Every profile gets its env sets expanded
/// into `vars`, with `varSources` (variable -> env set) and `secretVars` (the names whose values
/// stay hidden; their values are placeholders); a shared entry carries `shared: true`.
pub fn for_agents(
    stored: &BTreeMap<String, Value>,
    all: &Shared,
    groups: &[String],
) -> BTreeMap<String, Value> {
    for_agents_with(stored, all, groups, |r| Some(secret_placeholder(r)))
}

/// [`for_agents`] with the values of shared secret variables from `secret` (`None`: unset, as the
/// controller leaves a variable whose Secret/key is missing); the Reveal of the agent detail page
/// passes the real Secret values here.
pub fn for_agents_with(
    stored: &BTreeMap<String, Value>,
    all: &Shared,
    groups: &[String],
    secret: impl Fn(&api::SecretVarRef) -> Option<String>,
) -> BTreeMap<String, Value> {
    let user_sets = user_env_sets(stored);
    let expand = |mut doc: Value| {
        let picks = shared_env_set::picks_of(&doc);
        let ex = shared_env_set::expand(&picks, &user_sets, &all.env_sets, groups, &secret);
        let sources: BTreeMap<_, _> = ex.vars.iter().map(|(k, (_, from))| (k, from)).collect();
        doc["vars"] = json!(ex.values());
        doc["varSources"] = json!(sources);
        doc["secretVars"] = json!(ex.secret);
        doc
    };
    let mut out: BTreeMap<String, Value> = stored
        .iter()
        .map(|(k, v)| {
            if crate::secrets::is_profile(k) {
                (shared_agent_profile::user_name(k), expand(v.clone()))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    for p in shared_agent_profile::allowed_profiles(&all.profiles, groups) {
        let mut doc = expand(shared_agent_profile::profile_doc(&p.spec));
        doc["shared"] = json!(true);
        out.insert(p.name_any(), doc);
    }
    out
}

/// A shared agent profile as the Agent profiles page shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct SharedProfileView {
    pub name: String,
    pub description: String,
    pub groups: Vec<String>,
    /// Env set names, highest priority first.
    pub env_sets: Vec<String>,
    pub mcp: Vec<String>,
    pub skillsets: Vec<String>,
    /// The viewer's groups allow it and the resource is valid.
    pub available: bool,
    pub valid: Result<(), String>,
}

/// Profiles to show: users only the valid ones their groups allow; admins all with their status.
pub fn system_views(
    all: &[SharedAgentProfile],
    groups: &[String],
    admin: bool,
) -> Vec<SharedProfileView> {
    let mut views: Vec<_> = all
        .iter()
        .map(|p| {
            let name = p.name_any();
            let valid = shared_agent_profile::validate(&name, &p.spec);
            SharedProfileView {
                available: shared_agent_profile::allowed(&p.spec, groups) && valid.is_ok(),
                valid,
                description: p.spec.description.clone(),
                groups: p.spec.groups.clone(),
                env_sets: p.spec.env_sets.clone(),
                mcp: p.spec.mcp_servers.clone(),
                skillsets: p.spec.skillsets.clone(),
                name,
            }
        })
        .filter(|v| admin || v.available)
        .collect();
    views.sort_by(|a, b| a.name.cmp(&b.name));
    views
}

/// A shared profile entry of [`for_agents`].
pub fn is_shared(entry: &Value) -> bool {
    entry["shared"].as_bool().unwrap_or(false)
}

/// Variable names of a [`for_agents`] entry whose values stay hidden.
pub fn secret_vars_of(entry: &Value) -> Vec<String> {
    entry["secretVars"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_profiles_get_prefix_and_allowed_shared_profiles_are_added() {
        let all = Shared {
            profiles: vec![
                SharedAgentProfile::new(
                    "team",
                    serde_yaml::from_str("groups: [dev]\nenvSets: [team]").unwrap(),
                ),
                SharedAgentProfile::new("bad", serde_yaml::from_str("envSets: [user-x]").unwrap()),
            ],
            env_sets: vec![SharedEnvSet::new(
                "team",
                serde_yaml::from_str("vars: {A: '1'}\nsecretVars: {T: {name: s, key: k}}").unwrap(),
            )],
        };
        let stored = BTreeMap::from([
            (
                "team".to_string(),
                json!({"vars": {"OLD": "x"}, "envSets": ["user-mine", "team"]}),
            ),
            ("sub_max".to_string(), json!({"vars": {"S": "1"}})),
            (crate::secrets::AGENTS_ENTRY.to_string(), json!({})),
            (
                crate::secrets::USER_ENV_SETS_ENTRY.to_string(),
                json!({"mine": {"vars": {"A": "mine"}}}),
            ),
        ]);
        let view = for_agents(&stored, &all, &["dev".into()]);
        let keys: Vec<_> = view.keys().cloned().collect();
        assert_eq!(
            keys,
            [
                crate::secrets::AGENTS_ENTRY,
                crate::secrets::USER_ENV_SETS_ENTRY,
                "sub_max",
                "team",
                "user-team"
            ]
        );
        assert_eq!(
            view["user-team"]["vars"],
            json!({"A": "mine", "T": "(Secret s/k)"})
        );
        assert_eq!(view["user-team"]["varSources"]["A"], "user-mine");
        assert_eq!(secret_vars_of(&view["user-team"]), ["T"]);
        assert_eq!(view["sub_max"]["vars"]["S"], "1");
        assert!(is_shared(&view["team"]) && !is_shared(&view["user-team"]));
        assert_eq!(view["team"]["vars"], json!({"A": "1", "T": "(Secret s/k)"}));
        assert_eq!(secret_vars_of(&view["team"]), ["T"]);
        let view = for_agents(&stored, &all, &[]);
        assert!(!view.contains_key("team"));
        let names = |v: Vec<SharedProfileView>| v.into_iter().map(|v| v.name).collect::<Vec<_>>();
        let profiles = &all.profiles;
        assert_eq!(
            names(system_views(profiles, &["dev".into()], false)),
            ["team"]
        );
        assert!(names(system_views(profiles, &[], false)).is_empty());
        let admin = system_views(profiles, &[], true);
        assert_eq!(names(admin.clone()), ["bad", "team"]);
        assert!(admin[0].valid.is_err() && !admin[1].available);
        assert_eq!(admin[1].env_sets, ["team"]);
    }
}
