//! Consumer management entry point. The installed APQE owns the one durable
//! signed 0107 operation. Neither NOP05 acceptance nor a successful command
//! exit is a finalized validator registration.
mod host;
mod journal;
mod wire;
use crate::{
    community_release::{self, Selected},
    node_controller::{Request, Target},
};
use host::{Host, Probe};
use journal::{Journal, Plan};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use wire::{reply, Owner, Progress, Review, MISMATCH};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerTarget {
    kind: String,
    pub(crate) host: Option<String>,
    port: Option<u16>,
    root: String,
    #[serde(default)]
    guest: Option<crate::managed_guest::GuestBinding>,
    #[serde(default, rename = "roleAccount")]
    role_account: Option<String>,
}
impl From<Target> for ControllerTarget {
    fn from(t: Target) -> Self {
        Self {
            kind: t.kind,
            host: t.host,
            port: t.port,
            root: t.root,
            guest: t.guest,
            role_account: None,
        }
    }
}
impl ControllerTarget {
    pub(crate) fn legacy(self) -> Result<Target, String> {
        if self.role_account.is_some() {
            return Err("Use the selected role login with the installation workflow.".into());
        }
        Ok(Target {
            kind: self.kind,
            host: self.host,
            port: self.port,
            root: self.root,
            guest: self.guest,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    chain_id: String,
    role: String,
    owner_wallet: Option<Owner>,
    review_sha256: String,
    request_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    request_id: Option<String>,
    owner_wallet: Option<Owner>,
}
struct Approval {
    original: String,
    envelope: Value,
}
enum Action {
    Inspect(Status),
    Start(Start),
    Deliver(Approval),
}

// A native dialog grants this invocation only; no renderer-supplied grant
// and no persistent permission to install on a later request.
struct InstallApproval;

fn install_review_matches(before: &Probe, after: &Probe, selected: &Selected, current: &Selected) -> bool {
    !before.ready && before == after && selected == current && after.matches(current)
}

struct Session {
    host: Host,
    probe: Probe,
    selected: Selected,
    journal: Journal,
}
fn preview(probe: Option<&Probe>, selected: Option<&Selected>, code: &str) -> Value {
    let mut v = json!({"active":false,"preflight_available":code=="READY","condition_code":code});
    if let Some(p) = probe {
        v["platform"] = json!(p.platform);
        v["arch"] = json!(p.arch);
        v["role_root"] = json!(p.role_root);
        v["installed"] = json!(p.installed.is_some());
    }
    if let Some(s) = selected {
        v["release_id"] = json!(s.release_id)
    }
    reply(v)
}
// A verified software receipt can identify a release that predates community
// registration. An unsupported release must not create a local intent pointer.
fn capability(
    probe: &Probe,
    selected: &Selected,
    action: &Action,
) -> Result<Option<Value>, String> {
    if selected.registration_enabled {
        return Ok(None);
    }
    const CODE: &str = "REGISTRATION_UNAVAILABLE";
    if matches!(action, Action::Inspect(_)) {
        Ok(Some(preview(Some(probe), Some(selected), CODE)))
    } else {
        Err(CODE.into())
    }
}

fn pending(plan: &Plan, stage: &str, condition: &str) -> Value {
    // Only attest the retained local request at this point. An uncertain
    // delivery has no remote generation, validator, or on-chain evidence yet.
    let mut result = json!({"active":true,"request_id":plan.request_id,"status":"OUTCOME_UNKNOWN","stage":stage,
        "condition_code":condition,"chain_id":"9969","evidence_refs":[]});
    if let Some(owner) = &plan.owner_wallet {
        result["selected_owner"] = json!(owner)
    }
    reply(result)
}

// Only the installed APQE can establish identity and registration. A
// detached install retaining this request's lock is still running, even
// after the bounded NOP05 reply window. Never offer a second start then.
fn local_progress(plan: &Plan, installed: bool, running: bool) -> Value {
    let stage = if installed { "identity" } else { "installation" };
    if running {
        let mut result = pending(plan, stage, "PROVISIONING");
        result["result"]["status"] = json!("RUNNING");
        return result;
    }
    let mut result = pending(plan, stage, "RECONCILE_REQUEST");
    result["result"]["review_sha256"] = json!(plan.review_sha256);
    result
}

impl Session {
    fn review(&self, owner: Option<&Owner>) -> String {
        let signed = &self.selected;
        let subject = json!({
            "version":1, "operation":"provision.start", "role":"validator", "owner_wallet":owner,
            "target":self.host.key(&self.probe), "root":self.probe.role_root,
            "platform":self.probe.platform,"arch":self.probe.arch,
            "chain_id":"9969","nic_hex":signed.nic_hex,"genesis_digest":signed.genesis_digest,
            "profile_set":signed.profile_set,"release_id":signed.release_id,
            "publisher":signed.publisher_manifest_sha256,"manifest":signed.manifest_sha256,
            "apqe":signed.apqe_sha256,"provider":signed.apqe_report_sha256
        });
        format!("{:x}", Sha256::digest(subject.to_string().as_bytes()))
    }
    fn id(&self, id: String, owner_wallet: Option<Owner>) -> Plan {
        Plan {
            request_id: id,
            review_sha256: self.review(owner_wallet.as_ref()),
            owner_wallet,
            nic_hex: self.selected.nic_hex.clone(),
            genesis_digest: self.selected.genesis_digest.clone(),
        }
    }
    fn current(&self) -> Result<Option<Plan>, String> {
        let record = self.journal.current()?;
        if record.as_ref().is_some_and(|r| {
            r.nic_hex != self.selected.nic_hex || r.genesis_digest != self.selected.genesis_digest
        }) {
            return Err(
                "This registration belongs to a different authenticated chain incarnation.".into(),
            );
        }
        Ok(record)
    }
    async fn status(
        &self,
        id: Option<&str>,
        owner: Option<&Owner>,
    ) -> Result<Option<Box<Progress>>, String> {
        if !self.probe.ready {
            return Ok(None);
        }
        self.host
            .exchange(
                &self.probe,
                &self.selected,
                "provision.status",
                id.map(|id| json!({"request_id":id}))
                    .unwrap_or_else(|| json!({})),
                id,
                owner,
            )
            .await
    }
    fn retain(&self, p: &Progress) -> Result<Value, String> {
        let plan = self.id(
            p.request_id.clone(),
            p.owner_wallet
                .as_ref()
                .map(|resolved| resolved.owner())
                .or_else(|| p.selected_owner.clone()),
        );
        if let Some(retained) = self.current()? {
            if retained.request_id != plan.request_id
                || (plan.owner_wallet.is_some()
                    && retained.owner_wallet.is_some()
                    && retained.owner_wallet != plan.owner_wallet)
            {
                return Err(MISMATCH.into());
            }
            if retained.owner_wallet.is_none() && plan.owner_wallet.is_some() {
                self.journal.ensure(&plan)?;
            }
        } else {
            self.journal.ensure(&plan)?;
        }
        self.journal.reconcile(p)?;
        Ok(reply(p))
    }
    async fn inspect(mut self, status: Status) -> Result<Value, String> {
        let requested = status.request_id;
        let local = self.current()?;
        if requested
            .as_ref()
            .is_some_and(|r| local.as_ref().is_some_and(|p| p.request_id != *r))
        {
            return Err(MISMATCH.into());
        }
        if let (Some(plan), Some(selected)) = (&local, &status.owner_wallet) {
            if plan
                .owner_wallet
                .as_ref()
                .is_some_and(|bound| bound != selected)
            {
                return Err(MISMATCH.into());
            }
        }
        // The role probe preceded the journal lookup. A detached writer
        // may have completed during that probe. Recheck a negative probe
        // after lock release before offering recovery for this exact plan.
        let running = local.is_some() && self.journal.writer_active()?;
        if local.is_some() && !self.probe.ready && !running {
            let mut fresh = self.host.probe().await?;
            fresh.apply_history(&self.selected);
            if fresh.scope != self.probe.scope
                || fresh.role_root != self.probe.role_root
                || fresh.platform != self.probe.platform
                || fresh.arch != self.probe.arch
                || !fresh.matches(&self.selected)
            {
                return Err(host::DIFFERENT.into());
            }
            self.probe = fresh;
        }
        let id = requested
            .as_deref()
            .or_else(|| local.as_ref().map(|p| p.request_id.as_str()));
        if let Some(active) = self
            .status(
                id,
                local
                    .as_ref()
                    .and_then(|p| p.owner_wallet.as_ref())
                    .or(status.owner_wallet.as_ref()),
            )
            .await?
        {
            let mut result = self.retain(&active)?;
            if active.condition_code == "OWNER_WALLET_REQUIRED" {
                let chosen = status
                    .owner_wallet
                    .as_ref()
                    .or_else(|| local.as_ref().and_then(|p| p.owner_wallet.as_ref()));
                if let Some(owner) = chosen {
                    result["result"]["review_sha256"] = json!(self.review(Some(owner)));
                }
            }
            return Ok(result);
        }
        if let Some(plan) = local {
            if self.current()?.as_ref() != Some(&plan) {
                return Err(wire::UNCERTAIN.into());
            }
            return Ok(local_progress(
                &plan,
                self.probe.ready,
                running || self.journal.writer_active()?,
            ));
        }
        if requested.is_some() {
            return Err("The selected role has no retained operation for this request.".into());
        }
        let code = if self.probe.ready || self.host.can_install(&self.probe) {
            "READY"
        } else {
            host::NEEDS_NATIVE
        };
        let mut result = preview(Some(&self.probe), Some(&self.selected), code);
        if code == "READY" {
            result["result"]["review_sha256"] = json!(self.review(status.owner_wallet.as_ref()))
        }
        Ok(result)
    }

    // The role writer is held by the calling Start path. Check the same
    // authenticated state on both sides of native approval; a previous
    // writer may have completed after the initial preflight probe.
    async fn recheck_install(
        &self, app: &tauri::AppHandle, plan: &Plan, deadline: tokio::time::Instant,
    ) -> Result<(), String> {
        let mut current = tokio::time::timeout_at(deadline, self.host.probe()).await
            .map_err(|_| host::ACCESS)??;
        let selected = tokio::time::timeout_at(deadline, community_release::resolve(
            app, &current.platform, &current.arch, current.installed.as_ref(),
        )).await.map_err(|_| host::UNAVAILABLE)??;
        current.apply_history(&selected);
        if !install_review_matches(&self.probe, &current, &self.selected, &selected)
            || plan.review_sha256 != self.review(plan.owner_wallet.as_ref()) {
            return Err("PREFLIGHT_STALE".into());
        }
        Ok(())
    }

    async fn confirm_install(
        &self, window: tauri::WebviewWindow, app: &tauri::AppHandle, plan: &Plan,
    ) -> Result<(InstallApproval, tokio::time::Instant), String> {
        use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
        if !self.host.can_install(&self.probe) { return Err(host::NEEDS_NATIVE.into()); }
        let s = &self.selected;
        let message = format!(
            "Install or complete the exact authenticated validator software once.\nTarget: {}\nRole: validator · Testnet 9969\nRole root: {}\nPlatform: {} / {}\nRelease: {}\nPublisher manifest SHA-256: {}\nPackage manifest SHA-256: {}\nSource archive SHA-256: {}\nRelease archive SHA-256: {}\nGenesis digest: {}\nReviewed request: {}\nReview SHA-256: {}\n\nThis authorizes software installation only, not Wallet approval, custody, finalized registration or participation. Cancel to leave installation unchanged.",
            self.host.install_target_label(), self.probe.role_root, self.probe.platform, self.probe.arch,
            s.release_id, s.publisher_manifest_sha256, s.manifest_sha256, s.source_sha256,
            s.archive_sha256, s.genesis_digest, plan.request_id, plan.review_sha256,
        );
        let confirmed = tauri::async_runtime::spawn_blocking(move || window.dialog().message(message)
            .parent(&window).title("Authorize exact NodeNetwork validator installation")
            .buttons(MessageDialogButtons::OkCancelCustom("Install selected release once".into(), "Cancel".into()))
            .blocking_show()).await.map_err(|_| "Native installation review interrupted")?;
        if !confirmed { return Err("INSTALLATION_NOT_AUTHORIZED".into()); }
        // A human review may outlast the transport timeout. Start a fresh
        // bounded transport window only after approval and recheck the same
        // role identity, observed commissioning and authenticated selection.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        self.recheck_install(app, plan, deadline).await?;
        Ok((InstallApproval, deadline))
    }

    async fn start(mut self, plan: Plan, approval: Option<InstallApproval>) -> Result<Value, String> {
        self.journal.ensure(&plan)?;
        if !self.probe.ready {
            let _one_use = approval.ok_or("INSTALLATION_NOT_AUTHORIZED")?;
            self.host.install(&self.probe, &self.selected).await?;
            let mut current = self.host.probe().await?;
            current.apply_history(&self.selected);
            if !current.ready
                || !current.matches(&self.selected)
                || current.scope != self.probe.scope
            {
                return Err(host::DIFFERENT.into());
            }
            self.probe = current;
        }
        self.dispatch(&plan, None).await
    }

    async fn dispatch(
        &self,
        plan: &Plan,
        approval: Option<(Review, Approval)>,
    ) -> Result<Value, String> {
        let mut parameters =
            json!({"chain_id":"9969","role":"validator","request_id":plan.request_id});
        if let Some(owner) = &plan.owner_wallet {
            parameters["owner_wallet"] = json!(owner);
        }
        if let Some((review, answer)) = approval {
            let digest = review.signed_digest(&answer.envelope)?;
            self.journal.bind_signed(&review.operation_id, &digest)?;
            parameters["operation_id"] = json!(review.operation_id);
            parameters["request_sha256"] =
                json!(format!("{:x}", Sha256::digest(answer.original.as_bytes())));
            parameters["envelope"] = answer.envelope;
        }
        let expected = parameters
            .get("operation_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let response = self
            .host
            .exchange(
                &self.probe,
                &self.selected,
                "provision.start",
                parameters,
                Some(&plan.request_id),
                plan.owner_wallet.as_ref(),
            )
            .await;
        match response {
            Ok(Some(result)) => {
                if expected.is_some()
                    && result.operation_id != expected
                    && (result.submission_started || result.prior_operation_id != expected)
                {
                    return Err(MISMATCH.into());
                }
                self.retain(&result)
            }
            Ok(None) => Err(MISMATCH.into()),
            Err(e) if e == host::SSH || e == host::ACCESS => {
                Ok(pending(plan, "registration", "DELIVERY_UNKNOWN"))
            }
            Err(e) => Err(e),
        }
    }

    async fn operate(
        self,
        action: Action,
        mut deadline: tokio::time::Instant,
        app: &tauri::AppHandle,
        window: Option<tauri::WebviewWindow>,
    ) -> Result<Value, String> {
        let local = self.current()?;
        match action {
            Action::Inspect(requested) => {
                tokio::time::timeout_at(deadline, self.inspect(requested))
                    .await
                    .map_err(|_| wire::UNCERTAIN.to_owned())?
            }
            Action::Start(start) => {
                let owner = start.owner_wallet;
                if start.review_sha256 != self.review(owner.as_ref())
                    || local.as_ref().map(|p| &p.request_id) != start.request_id.as_ref()
                    || local
                        .as_ref()
                        .is_some_and(|p| p.review_sha256 != self.review(p.owner_wallet.as_ref()))
                {
                    return Err("PREFLIGHT_STALE".into());
                }
                if local
                    .as_ref()
                    .is_some_and(|p| p.owner_wallet.is_some() && p.owner_wallet != owner)
                {
                    return Err(MISMATCH.into());
                }
                // Reconcile on the role before assigning an identity or
                // submitting an owner choice. A completed offline identity
                // accepts one owner, with the same operation request ID.
                let existing_identity = if let Some(active) =
                    tokio::time::timeout_at(deadline, self.status(None, owner.as_ref()))
                        .await
                        .map_err(|_| wire::UNCERTAIN)??
                {
                    let retained = self.retain(&active)?;
                    if active.condition_code != "OWNER_WALLET_REQUIRED"
                        || owner.is_none()
                        || start.request_id.as_ref() != Some(&active.request_id)
                    {
                        return Ok(retained);
                    }
                    true
                } else {
                    false
                };
                let plan = self.id(
                    match local.as_ref() {
                        Some(p) => p.request_id.clone(),
                        None => journal::random_id()?,
                    },
                    owner,
                );
                // Serialize the local role before review; no retained intent
                // or installation dispatch is created on a denied dialog.
                let writer = self.journal.writer()?;
                let approval = if !self.probe.ready {
                    if self.current()? != local { return Err("PREFLIGHT_STALE".into()); }
                    // Do not prompt for an install that completed while this
                    // caller was waiting to acquire the role writer. The
                    // refreshed status can reconcile the original request.
                    self.recheck_install(app, &plan, deadline).await?;
                    if self.current()? != local { return Err("PREFLIGHT_STALE".into()); }
                    let (approval, next_deadline) = self.confirm_install(
                        window.ok_or("INSTALLATION_NOT_AUTHORIZED")?, app, &plan,
                    ).await?;
                    if self.current()? != local { return Err("PREFLIGHT_STALE".into()); }
                    deadline = next_deadline;
                    Some(approval)
                } else {
                    // Already-ready exact recovery and owner reconciliation do
                    // not install software and need no installation dialog.
                    None
                };
                // Retain before sending and retain the lock in the detached
                // one-use dispatch even if its response times out.
                self.journal.ensure(&plan)?;
                let wait = local_progress(&plan, self.probe.ready, true);
                let task = tauri::async_runtime::spawn(async move {
                    let _hold = writer;
                    self.start(plan, approval).await
                });
                match tokio::time::timeout_at(deadline, task).await {
                    Ok(Ok(result)) => result,
                    // Do not downgrade previously authenticated APQE
                    // evidence to a local-only observation on owner binding.
                    Err(_) if !existing_identity => Ok(wait),
                    Err(_) | Ok(Err(_)) => Err(wire::UNCERTAIN.into()),
                }
            }
            Action::Deliver(answer) => {
                let _writer = self.journal.writer()?;
                let plan = local.ok_or(MISMATCH)?;
                let reviewed = Review::open(&answer.original, &self.selected)?;
                if reviewed.request_id != plan.request_id
                    || Some(reviewed.owner_wallet.owner()) != plan.owner_wallet
                {
                    return Err(MISMATCH.into());
                }
                let current = tokio::time::timeout_at(
                    deadline,
                    self.status(Some(&plan.request_id), plan.owner_wallet.as_ref()),
                )
                .await
                .map_err(|_| wire::UNCERTAIN)??
                .ok_or(MISMATCH)?;
                self.journal.reconcile(&current)?;
                if current.operation_id.as_ref() != Some(&reviewed.operation_id)
                    || current.owner_wallet.as_ref() != Some(&reviewed.owner_wallet)
                {
                    return Err(MISMATCH.into());
                }
                // Late or duplicate delivery after the host moved forward
                // reconciles its journal without reauthorizing or resubmitting.
                let Some(offer) = &current.wallet_request_json else {
                    if let Some(record) = &current.registration {
                        if reviewed.signed_digest(&answer.envelope)? != record.transaction_digest {
                            return Err(MISMATCH.into());
                        }
                    }
                    return self.retain(&current);
                };
                if offer != &answer.original {
                    return Err(MISMATCH.into());
                }
                // Preserve the last authenticated observation and operation
                // identity when acknowledgement is delayed. No second offer
                // can be inferred from a timeout or a lost SSH reply.
                let mut uncertain = reply(current);
                let view = uncertain["result"].as_object_mut().ok_or(MISMATCH)?;
                view.remove("wallet_request_json");
                view.remove("submission_started");
                view.insert("status".into(), json!("OUTCOME_UNKNOWN"));
                view.insert("condition_code".into(), json!("DELIVERY_UNKNOWN"));
                let task = tauri::async_runtime::spawn(async move {
                    let _hold = _writer;
                    self.dispatch(&plan, Some((reviewed, answer))).await
                });
                match tokio::time::timeout_at(deadline, task).await {
                    Ok(Ok(Ok(v))) if v["result"]["condition_code"] == "DELIVERY_UNKNOWN" => {
                        Ok(uncertain)
                    }
                    Ok(Ok(result)) => result,
                    _ => Ok(uncertain),
                }
            }
        }
    }
}

async fn run(
    app: tauri::AppHandle,
    input: ControllerTarget,
    action: Action,
    window: Option<tauri::WebviewWindow>,
) -> Result<Value, String> {
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(if matches!(&action, Action::Inspect(_)) {
            10
        } else {
            30
        });
    let host = Host::open(&app, input)?;
    let discovery = matches!(
        &action,
        Action::Inspect(Status {
            request_id: None,
            ..
        })
    );
    let mut probe = match tokio::time::timeout_at(deadline, host.probe())
        .await
        .map_err(|_| host::ACCESS)?
    {
        Ok(p) => p,
        Err(e) if discovery => {
            return Ok(preview(
                None,
                None,
                if e == host::SSH {
                    host::SSH
                } else if e == host::DIFFERENT {
                    host::DIFFERENT
                } else {
                    host::ACCESS
                },
            ))
        }
        Err(e) => return Err(e),
    };
    let selected = match tokio::time::timeout_at(
        deadline,
        community_release::resolve(&app, &probe.platform, &probe.arch, probe.installed.as_ref()),
    )
    .await
    .map_err(|_| host::UNAVAILABLE)?
    {
        Ok(s) if probe.matches(&s) => s,
        Ok(_) if discovery => return Ok(preview(Some(&probe), None, host::DIFFERENT)),
        Ok(_) => return Err(host::DIFFERENT.into()),
        Err(e) if discovery => {
            return Ok(preview(
                Some(&probe),
                None,
                if e == "The installed release differs from its authenticated origin." {
                    host::DIFFERENT
                } else {
                    host::UNAVAILABLE
                },
            ))
        }
        Err(e) => return Err(e),
    };
    if let Some(status) = capability(&probe, &selected, &action)? {
        return Ok(status);
    }
    probe.apply_history(&selected);
    let journal = Journal::locate(&app, &host.key(&probe))?;
    Session {
        host,
        probe,
        selected,
        journal,
    }
    .operate(action, deadline, &app, window)
    .await
}

pub(crate) async fn request(
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
    target: ControllerTarget,
    r: Request,
) -> Result<Value, String> {
    if r.version != 1 {
        return Err("Unsupported NodeNetwork operation version.".into());
    }
    match r.operation.as_str() {
        "provision.status" => {
            if r.parameters.get("request_id") == Some(&Value::Null)
                || r.parameters.get("owner_wallet") == Some(&Value::Null)
            {
                return Err(MISMATCH.into());
            }
            let status: Status = serde_json::from_value(r.parameters).map_err(|_| MISMATCH)?;
            if status
                .request_id
                .as_deref()
                .is_some_and(|id| !wire::raw_hex(id, 32))
                || status
                    .owner_wallet
                    .as_ref()
                    .is_some_and(|owner| !owner.valid())
            {
                return Err(MISMATCH.into());
            }
            match tokio::time::timeout(
                Duration::from_secs(10),
                run(app, target, Action::Inspect(status), None),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err("Status timed out. Reconnect to the same registration.".into()),
            }
        }
        "provision.start" => {
            if r.parameters.get("request_id") == Some(&Value::Null)
                || r.parameters.get("owner_wallet") == Some(&Value::Null)
            {
                return Err(MISMATCH.into());
            }
            let start: Start = serde_json::from_value(r.parameters).map_err(|_| MISMATCH)?;
            if start.chain_id != "9969"
                || start.role != "validator"
                || start.owner_wallet.as_ref().is_some_and(|o| !o.valid())
                || !wire::raw_hex(&start.review_sha256, 64)
                || start
                    .request_id
                    .as_deref()
                    .is_some_and(|id| !wire::raw_hex(id, 32))
            {
                return Err(MISMATCH.into());
            }
            run(app, target, Action::Start(start), Some(window)).await
        }
        _ => Err(MISMATCH.into()),
    }
}

pub(crate) async fn submit(
    app: tauri::AppHandle,
    target: ControllerTarget,
    original: String,
    envelope: Value,
) -> Result<Value, String> {
    let action = Action::Deliver(Approval { original, envelope });
    tokio::time::timeout(Duration::from_secs(30), run(app, target, action, None))
        .await
        .map_err(|_| wire::UNCERTAIN)?
}
