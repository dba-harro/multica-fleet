//! Reopen a done issue while a run works on it (HOME-131).
//!
//! A comment on a `done` issue starts a run of its assignee, but the board keeps showing `done`
//! unless the agent remembers to move the issue. Multica's brief must not force it either: a turn
//! that only answers a question must not touch the status. Unless `REOPEN_ON_COMMENT=off` (also
//! `0`/`false`/`no`; agent profile or `MachineProfile` env) turns it off, the `fleet-agent handoff`
//! hooks of `agent-sandbox` do it around every task (on by default):
//!
//! - **Start** (before the CLI runs): the task has an issue, the issue is in the `done` category
//!   and the task's agent is its assignee → `multica issue status <id> in_progress --no-start`
//!   with the real CLI and the task's environment. The previous status, whether it is a sub-issue
//!   and its sub-issue count go to the run record (`reopen`).
//! - **Exit** (after the CLI exits, whatever its exit code): the issue is still `in_progress` and
//!   the run created no sub-issues (the agent only answered, it never moved the issue) → back to
//!   the previous status. A sub-issue goes to `in_review` instead: `done` would wake the parent
//!   agent again. Any other status means the agent (or a person) decided; it is left alone.
//!
//! Not reopened: chat runs (no issue), issues assigned to someone else (the agent was only
//! mentioned), every status outside the `done` category (`cancelled` included). A second run on
//! the same issue sees `in_progress` and does nothing; only the run that reopened it restores. A
//! run that dies before its exit hook leaves `in_progress`, as a failed run does without the hook.
//! Errors never fail the task; they go to the handoff `errors.jsonl`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

/// Agent profile / machine env variable that turns the hook off (`off`/`0`/`false`/`no`); on by
/// default.
pub const SWITCH: &str = "REOPEN_ON_COMMENT";
const CLI_TIMEOUT: Duration = Duration::from_secs(20);

pub fn enabled(env: &BTreeMap<String, String>) -> bool {
    !matches!(
        env.get(SWITCH)
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("off" | "0" | "false" | "no")
    )
}

/// Runs one `multica` command and returns its stdout.
pub trait Cli {
    fn run(&self, args: &[&str]) -> Result<String, String>;
}

/// The real `multica` CLI (never the task shim), in this process's (the task's) environment.
pub struct RealCli(pub PathBuf);

impl RealCli {
    pub fn find() -> Result<Self, String> {
        crate::git_grant::real_cli().map(RealCli)
    }
}

impl Cli for RealCli {
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let mut child = Command::new(&self.0)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", self.0.display()))?;
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let out = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(o) = stdout.as_mut() {
                let _ = o.read_to_string(&mut s);
            }
            s
        });
        let err = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(e) = stderr.as_mut() {
                let _ = e.read_to_string(&mut s);
            }
            s
        });
        let deadline = Instant::now() + CLI_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("multica {}: timed out", args.join(" ")));
                }
                Err(e) => return Err(e.to_string()),
            }
        };
        let out = out.join().unwrap_or_default();
        let err = err.join().unwrap_or_default();
        if status.success() {
            Ok(out)
        } else {
            Err(format!(
                "multica {}: {status}: {}",
                args.join(" "),
                err.trim().chars().take(500).collect::<String>()
            ))
        }
    }
}

fn json_of(cli: &dyn Cli, args: &[&str]) -> Result<Map<String, Value>, String> {
    let out = cli.run(args)?;
    match serde_json::from_str::<Value>(&out) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(format!("multica {}: no JSON object", args.join(" "))),
    }
}

fn str_of<'a>(m: &'a Map<String, Value>, key: &str) -> &'a str {
    m.get(key).and_then(Value::as_str).unwrap_or("")
}

fn issue(cli: &dyn Cli, id: &str) -> Result<Map<String, Value>, String> {
    json_of(
        cli,
        &[
            "issue",
            "get",
            id,
            "--fields",
            "id,status,status_category,assignee_type,assignee_id,parent_issue_id",
            "--output",
            "json",
        ],
    )
}

fn children(cli: &dyn Cli, id: &str) -> Result<u64, String> {
    let m = json_of(cli, &["issue", "children", id, "--output", "json"])?;
    Ok(m.get("total").and_then(Value::as_u64).unwrap_or(0))
}

fn set_status(cli: &dyn Cli, id: &str, status: &str) -> Result<(), String> {
    cli.run(&["issue", "status", id, status, "--no-start"])
        .map(|_| ())
}

/// Task start: reopen `issue` if it is done and assigned to `agent`. `Ok(Some(state))` is the
/// `reopen` object for the run record; `Ok(None)` means nothing was changed.
pub fn start(cli: &dyn Cli, issue_id: &str, agent: &str) -> Result<Option<Value>, String> {
    let i = issue(cli, issue_id)?;
    if str_of(&i, "assignee_type") != "agent" || str_of(&i, "assignee_id") != agent {
        return Ok(None);
    }
    if str_of(&i, "status_category") != "done" {
        return Ok(None);
    }
    let previous = str_of(&i, "status").to_string();
    if previous.is_empty() {
        return Ok(None);
    }
    let sub_issue = !str_of(&i, "parent_issue_id").is_empty();
    let before = children(cli, issue_id)?;
    set_status(cli, issue_id, "in_progress")?;
    Ok(Some(json!({
        "issue": issue_id,
        "previous_status": previous,
        "sub_issue": sub_issue,
        "children": before,
        "set_at": crate::clock::utc_z(crate::clock::now()),
    })))
}

/// Task exit: put the status back if the run left the issue as the start hook set it. Returns the
/// outcome (`restored:<status>`, `kept:<reason>`) for the run record.
pub fn finish(cli: &dyn Cli, state: &Map<String, Value>) -> Result<String, String> {
    let issue_id = str_of(state, "issue");
    let previous = str_of(state, "previous_status");
    if issue_id.is_empty() || previous.is_empty() {
        return Err("reopen state without issue/previous_status".into());
    }
    let i = issue(cli, issue_id)?;
    let now = str_of(&i, "status");
    if now != "in_progress" {
        return Ok(format!("kept:{now}"));
    }
    let before = state.get("children").and_then(Value::as_u64).unwrap_or(0);
    if children(cli, issue_id)? > before {
        return Ok("kept:sub-issues".into());
    }
    let sub_issue = state
        .get("sub_issue")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let target = if sub_issue { "in_review" } else { previous };
    set_status(cli, issue_id, target)?;
    Ok(format!("restored:{target}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        issue: RefCell<Map<String, Value>>,
        children: RefCell<u64>,
        calls: RefCell<Vec<String>>,
    }

    fn fake(status: &str, category: &str, assignee: &str, parent: Option<&str>) -> Fake {
        let mut m = Map::new();
        m.insert("id".into(), json!("i1"));
        m.insert("status".into(), json!(status));
        m.insert("status_category".into(), json!(category));
        m.insert("assignee_type".into(), json!("agent"));
        m.insert("assignee_id".into(), json!(assignee));
        m.insert("parent_issue_id".into(), json!(parent));
        Fake {
            issue: RefCell::new(m),
            children: RefCell::new(0),
            calls: RefCell::new(Vec::new()),
        }
    }

    impl Fake {
        fn set(&self, status: &str) {
            let mut i = self.issue.borrow_mut();
            i.insert("status".into(), json!(status));
            i.insert("status_category".into(), json!(status));
        }
        fn writes(&self) -> Vec<String> {
            self.calls
                .borrow()
                .iter()
                .filter(|c| c.starts_with("issue status"))
                .cloned()
                .collect()
        }
    }

    impl Cli for Fake {
        fn run(&self, args: &[&str]) -> Result<String, String> {
            self.calls.borrow_mut().push(args.join(" "));
            match args {
                ["issue", "get", "i1", ..] => {
                    Ok(Value::Object(self.issue.borrow().clone()).to_string())
                }
                ["issue", "children", "i1", ..] => {
                    Ok(json!({"total": *self.children.borrow()}).to_string())
                }
                ["issue", "status", "i1", status, "--no-start"] => {
                    self.set(status);
                    Ok(String::new())
                }
                _ => Err(format!("unexpected {args:?}")),
            }
        }
    }

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn switch_is_on_by_default() {
        let mut env = BTreeMap::new();
        assert!(enabled(&env));
        env.insert(SWITCH.to_string(), "on".to_string());
        assert!(enabled(&env));
        for off in [" Off ", "0", "false", "no"] {
            env.insert(SWITCH.to_string(), off.to_string());
            assert!(!enabled(&env), "{off}");
        }
    }

    #[test]
    fn question_only_run_restores_done() {
        let f = fake("done", "done", "a1", None);
        let state = start(&f, "i1", "a1").unwrap().unwrap();
        assert_eq!(str_of(&f.issue.borrow(), "status"), "in_progress");
        assert_eq!(state["previous_status"], "done");
        assert_eq!(finish(&f, &obj(state)).unwrap(), "restored:done");
        assert_eq!(str_of(&f.issue.borrow(), "status"), "done");
        assert_eq!(
            f.writes(),
            [
                "issue status i1 in_progress --no-start",
                "issue status i1 done --no-start"
            ]
        );
    }

    #[test]
    fn agent_status_change_is_kept() {
        let f = fake("done", "done", "a1", None);
        let state = start(&f, "i1", "a1").unwrap().unwrap();
        f.set("in_review");
        assert_eq!(finish(&f, &obj(state)).unwrap(), "kept:in_review");
        assert_eq!(f.writes().len(), 1);
    }

    #[test]
    fn dispatched_sub_issues_keep_in_progress() {
        let f = fake("done", "done", "a1", None);
        let state = start(&f, "i1", "a1").unwrap().unwrap();
        *f.children.borrow_mut() = 2;
        assert_eq!(finish(&f, &obj(state)).unwrap(), "kept:sub-issues");
        assert_eq!(str_of(&f.issue.borrow(), "status"), "in_progress");
    }

    #[test]
    fn sub_issue_goes_back_to_in_review() {
        let f = fake("done", "done", "a1", Some("p1"));
        let state = start(&f, "i1", "a1").unwrap().unwrap();
        assert_eq!(finish(&f, &obj(state)).unwrap(), "restored:in_review");
        assert_eq!(str_of(&f.issue.borrow(), "status"), "in_review");
    }

    #[test]
    fn custom_done_status_is_restored_by_key() {
        let f = fake("shipped", "done", "a1", None);
        let state = start(&f, "i1", "a1").unwrap().unwrap();
        assert_eq!(finish(&f, &obj(state)).unwrap(), "restored:shipped");
    }

    #[test]
    fn not_reopened_when_other_assignee_or_not_done() {
        for f in [
            fake("done", "done", "someone-else", None),
            fake("in_review", "in_review", "a1", None),
            fake("in_progress", "in_progress", "a1", None),
            fake("cancelled", "cancelled", "a1", None),
        ] {
            assert!(start(&f, "i1", "a1").unwrap().is_none());
            assert!(f.writes().is_empty());
        }
        let mut f = fake("done", "done", "a1", None);
        f.issue
            .get_mut()
            .insert("assignee_type".into(), json!("member"));
        assert!(start(&f, "i1", "a1").unwrap().is_none());
    }
}
