//! Env sets page (`/env-sets`, HOME-128): the user's own named sets of environment variables
//! (values shown and editable, List/Text editor) and a read-only list of the admins'
//! `SharedEnvSet`s. Own sets are stored in the account's agent profiles Secret (`@envsets` entry,
//! see `crate::secrets`) and picked in agent profiles as `user-<name>`; agent profiles get their
//! variables only from the env sets they pick.

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use kube::ResourceExt;
use serde::Deserialize;
use serde_json::{Value, json};

use api::SharedEnvSet;
use api::shared_env_set::{self, UserEnvSet};

use crate::secrets::{
    USER_ENV_SETS_ENTRY, is_profile, load_profiles, lock_profiles_write, parse_vars, save_profiles,
    vars_text,
};
use crate::session::{Session, User};
use crate::{AppError, AppState, page};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/env-sets", get(list).post(save))
        .route("/env-sets/{name}/delete", post(delete))
}

/// Max own env sets per account.
const MAX_SETS: usize = 50;

// ------------------------------------------------------------------ views

/// One of the user's env sets.
#[derive(Clone, Debug, Default)]
pub struct UserView {
    /// Name as stored.
    pub name: String,
    /// `user-<name>`, as agent profiles pick it.
    pub full: String,
    pub description: String,
    pub vars_text: String,
    pub var_names: Vec<String>,
    /// Own agent profiles picking it.
    pub used_by: Vec<String>,
}

/// An admin-managed env set (read-only; secret values never).
#[derive(Clone, Debug, PartialEq)]
pub struct SystemView {
    pub name: String,
    pub description: String,
    pub groups: Vec<String>,
    pub vars: Vec<(String, String)>,
    pub secret_vars: Vec<String>,
    /// The viewer's groups allow it, and it is valid.
    pub available: bool,
    pub valid: Result<(), String>,
}

/// Env sets to show: users only the valid ones their groups allow; admins all with their status.
pub fn system_views(all: &[SharedEnvSet], groups: &[String], admin: bool) -> Vec<SystemView> {
    let mut out: Vec<_> = all
        .iter()
        .filter_map(|s| {
            let name = s.name_any();
            let valid = shared_env_set::validate(&name, &s.spec);
            let available = shared_env_set::allowed(&s.spec, groups) && valid.is_ok();
            (admin || available).then(|| SystemView {
                description: s.spec.description.clone(),
                groups: s.spec.groups.clone(),
                vars: s.spec.vars.clone().into_iter().collect(),
                secret_vars: s.spec.secret_vars.keys().cloned().collect(),
                available,
                valid,
                name,
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The user's env sets, with the own agent profiles that pick them.
pub fn user_views(stored: &BTreeMap<String, Value>) -> Vec<UserView> {
    crate::shared_agent_profiles::user_env_sets(stored)
        .into_iter()
        .map(|(name, s)| {
            let full = shared_env_set::user_name(&name);
            UserView {
                used_by: stored
                    .iter()
                    .filter(|(n, p)| is_profile(n) && shared_env_set::picks_of(p).contains(&full))
                    .map(|(n, _)| n.clone())
                    .collect(),
                vars_text: vars_text(&s.vars),
                var_names: s.vars.keys().cloned().collect(),
                description: s.description,
                full,
                name,
            }
        })
        .collect()
}

/// Names (as profiles pick them) of the env sets a user may pick: own sets as `user-<name>`, then
/// the shared sets the groups allow.
pub fn pickable(
    stored: &BTreeMap<String, Value>,
    all: &[SharedEnvSet],
    groups: &[String],
) -> Vec<String> {
    let mut names: Vec<String> = crate::shared_agent_profiles::user_env_sets(stored)
        .keys()
        .map(|n| shared_env_set::user_name(n))
        .collect();
    names.extend(
        shared_env_set::allowed_sets(all, groups)
            .iter()
            .map(|s| s.name_any()),
    );
    names
}

fn encode(sets: &BTreeMap<String, UserEnvSet>) -> Value {
    json!(sets)
}

#[derive(Template)]
#[template(path = "env_sets.html")]
struct EnvSetsPage {
    csrf: Option<String>,
    user: Session,
    machine_usage: Option<crate::machines::NavUsage>,
    sets: Vec<UserView>,
    system: Vec<SystemView>,
    /// The form to show again after an error (its dialog opens on load).
    form: UserView,
    editing: bool,
    error: Option<String>,
}

async fn render(
    st: &AppState,
    user: Session,
    acc: &str,
    form: UserView,
    editing: bool,
    error: Option<String>,
) -> Result<Response, AppError> {
    let status = if error.is_some() {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::OK
    };
    let stored = load_profiles(st, acc).await?;
    let shared = crate::shared_agent_profiles::all(st).await?;
    let system = system_views(&shared.env_sets, &user.groups, user.admin);
    let machine_usage = crate::machines::nav_usage(st, &user).await?;
    Ok((
        status,
        page(EnvSetsPage {
            csrf: Some(user.csrf.clone()),
            user: user.clone(),
            machine_usage,
            sets: user_views(&stored),
            system,
            form,
            editing,
            error,
        })?,
    )
        .into_response())
}

async fn account_name(st: &AppState, user: &Session) -> Result<Result<String, Response>, AppError> {
    Ok(st
        .0
        .account_of(user)
        .await?
        .map(|a| a.name_any())
        .ok_or_else(|| Redirect::to("/account").into_response()))
}

async fn list(State(st): State<AppState>, User(user): User) -> Result<Response, AppError> {
    let acc = match account_name(&st, &user).await? {
        Ok(a) => a,
        Err(r) => return Ok(r),
    };
    render(&st, user, &acc, UserView::default(), false, None).await
}

// ------------------------------------------------------------------ handlers

#[derive(Deserialize)]
struct SaveForm {
    csrf: String,
    name: String,
    /// Set when an existing env set is edited (its name cannot change).
    #[serde(default)]
    editing: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    vars: String,
}

async fn save(
    State(st): State<AppState>,
    User(user): User,
    Form(f): Form<SaveForm>,
) -> Result<Response, AppError> {
    crate::secrets::csrf_check(&user, &f.csrf)?;
    let acc = match account_name(&st, &user).await? {
        Ok(a) => a,
        Err(r) => return Ok(r),
    };
    let name = f.name.trim().to_string();
    let editing = !f.editing.is_empty();
    let _guard = lock_profiles_write().await;
    let mut stored = load_profiles(&st, &acc).await?;
    let mut sets = crate::shared_agent_profiles::user_env_sets(&stored);
    let result = parse_vars(&f.vars).and_then(|vars| {
        let s = UserEnvSet {
            description: f.description.trim().chars().take(200).collect(),
            vars,
        };
        shared_env_set::validate_user(&name, &s)?;
        if editing && !sets.contains_key(&name) {
            Err(format!(
                "The env set {name} no longer exists; reload the page."
            ))
        } else if !editing && sets.contains_key(&name) {
            Err(format!(
                "An env set named {name} exists already; edit it instead."
            ))
        } else if !editing && sets.len() >= MAX_SETS {
            Err(format!("At most {MAX_SETS} env sets."))
        } else {
            Ok(s)
        }
    });
    let s = match result {
        Ok(s) => s,
        Err(e) => {
            let form = UserView {
                name: f.name.clone(),
                description: f.description.clone(),
                vars_text: f.vars.clone(),
                ..Default::default()
            };
            return render(&st, user, &acc, form, editing, Some(e)).await;
        }
    };
    let names: Vec<String> = s.vars.keys().cloned().collect();
    sets.insert(name.clone(), s);
    stored.insert(USER_ENV_SETS_ENTRY.into(), encode(&sets));
    save_profiles(&st, &acc, &stored).await?;
    st.0.audit
        .record(crate::audit::Audit::event(
            &user,
            "env-set.save",
            &format!("{acc}/{name}"),
            format!("vars {}", names.join(",")),
        ))
        .await;
    Ok(Redirect::to("/env-sets").into_response())
}

#[derive(Deserialize)]
struct CsrfOnly {
    csrf: String,
}

async fn delete(
    State(st): State<AppState>,
    User(user): User,
    Path(name): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Result<Response, AppError> {
    crate::secrets::csrf_check(&user, &f.csrf)?;
    let acc = match account_name(&st, &user).await? {
        Ok(a) => a,
        Err(r) => return Ok(r),
    };
    let _guard = lock_profiles_write().await;
    let mut stored = load_profiles(&st, &acc).await?;
    let mut sets = crate::shared_agent_profiles::user_env_sets(&stored);
    if sets.remove(&name).is_some() {
        if sets.is_empty() {
            stored.remove(USER_ENV_SETS_ENTRY);
        } else {
            stored.insert(USER_ENV_SETS_ENTRY.into(), encode(&sets));
        }
        // agent profiles stop picking the deleted set
        let full = shared_env_set::user_name(&name);
        for (_, p) in stored.iter_mut().filter(|(n, _)| is_profile(n)) {
            if let Some(a) = p["envSets"].as_array_mut() {
                a.retain(|v| v.as_str() != Some(full.as_str()));
            }
        }
        save_profiles(&st, &acc, &stored).await?;
        st.0.audit
            .record(crate::audit::Audit::event(
                &user,
                "env-set.delete",
                &format!("{acc}/{name}"),
                "",
            ))
            .await;
    }
    Ok(Redirect::to("/env-sets").into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn views_and_pickable_names() {
        let all = [
            SharedEnvSet::new(
                "team",
                serde_yaml::from_str("vars: {A: '1'}\nsecretVars: {T: {name: s, key: k}}").unwrap(),
            ),
            SharedEnvSet::new("dev", serde_yaml::from_str("groups: [dev]").unwrap()),
            SharedEnvSet::new("user-bad", serde_yaml::from_str("{}").unwrap()),
        ];
        let names = |v: Vec<SystemView>| v.into_iter().map(|v| v.name).collect::<Vec<_>>();
        assert_eq!(names(system_views(&all, &[], false)), ["team"]);
        let admin = system_views(&all, &[], true);
        assert_eq!(names(admin.clone()), ["dev", "team", "user-bad"]);
        assert!(!admin[0].available && admin[2].valid.is_err());
        assert_eq!(admin[1].vars, [("A".into(), "1".into())]);
        assert_eq!(admin[1].secret_vars, ["T"]);
        let stored = BTreeMap::from([
            (
                USER_ENV_SETS_ENTRY.to_string(),
                json!({"ops": {"description": "Ops", "vars": {"B": "2"}}}),
            ),
            ("p".to_string(), json!({"envSets": ["user-ops", "team"]})),
            ("q".to_string(), json!({"envSets": ["team"]})),
        ]);
        let mine = user_views(&stored);
        assert_eq!(mine.len(), 1);
        assert_eq!(
            (mine[0].full.as_str(), mine[0].vars_text.as_str()),
            ("user-ops", "B=2")
        );
        assert_eq!(mine[0].used_by, ["p"]);
        assert_eq!(
            pickable(&stored, &all, &["dev".into()]),
            ["user-ops", "dev", "team"]
        );
    }
}
