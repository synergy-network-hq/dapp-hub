//! Closed request and proof checks for the managed Sentry/RPC workflow.
use crate::gateway_admission::{exact, pin};
use crate::node_controller::{Request, Target};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_SENTRIES: usize = 8;

pub(super) fn handles(operation: &str) -> bool {
    operation.starts_with("sentry_") || operation.starts_with("gateway_route_")
        || operation.starts_with("validator_ingress_")
}

pub(super) fn validate(request: &Request) -> Result<bool, String> {
    let p = &request.parameters;
    let op = request.operation.as_str();
    let check_sha = |field: &str| pin(&p[field]);
    let json_matches = || p["configuration_json"].as_str().is_some_and(|data| {
        !data.is_empty() && data.len() <= 512 * 1024 && check_sha("configuration_sha256")
            && p["configuration_sha256"] == format!("{:x}", Sha256::digest(data.as_bytes()))
            && serde_json::from_str::<Value>(data).is_ok_and(|value| value.is_object())
    });
    match op {
        "sentry_install" | "sentry_install_preflight" => {
            crate::gateway_target::validate(&Request {
                version: request.version,
                operation: if op == "sentry_install" { "gateway_install" } else { "gateway_install_preflight" }.into(),
                parameters: p.clone(),
            })
        }
        "sentry_status" if exact(p, &[]) => Ok(false),
        "sentry_vpn_preflight" if exact(p, &["required_gateway_tcp"])
            && exact(&p["required_gateway_tcp"], &["ip", "port"])
            && p["required_gateway_tcp"]["ip"].as_str().is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok())
            && p["required_gateway_tcp"]["port"].as_u64().is_some_and(|port| (1..=65535).contains(&port)) => Ok(false),
        "sentry_commission" | "sentry_commission_preflight"
            if exact(p, &["configuration_json", "configuration_sha256"]) && json_matches() =>
            Ok(op == "sentry_commission"),
        "gateway_route_update" | "gateway_route_preflight" | "validator_ingress_update" | "validator_ingress_preflight"
            if exact(p, &["configuration_json", "configuration_sha256", "previous_configuration_sha256"])
            && json_matches() && (check_sha("previous_configuration_sha256")
                || op.starts_with("validator_ingress_") && p["previous_configuration_sha256"].is_null()) =>
            Ok(op.ends_with("_update")),
        "gateway_route_status" | "validator_ingress_status" | "validator_ingress_start" | "validator_ingress_stop"
            if exact(p, &["request_sha256"]) && check_sha("request_sha256") =>
            Ok(op.ends_with("_start") || op.ends_with("_stop")),
        _ => Err("Exact managed Sentry or RPC configuration required.".into()),
    }
}

pub(super) fn review_query(request: &Request) -> Option<Request> {
    let operation = match request.operation.as_str() {
        "sentry_install" => "sentry_install_preflight",
        "sentry_commission" => "sentry_commission_preflight",
        "gateway_route_update" => "gateway_route_preflight",
        "validator_ingress_update" => "validator_ingress_preflight",
        "validator_ingress_start" | "validator_ingress_stop" => "validator_ingress_status",
        _ => return None,
    };
    Some(Request { version: 1, operation: operation.into(), parameters: request.parameters.clone() })
}

pub(super) fn reviewed(request: &Request, reply: &Value) -> Result<Value, String> {
    let result = &reply["result"];
    let expected = if request.operation.ends_with("_start") || request.operation.ends_with("_stop") {
        request.parameters["request_sha256"].as_str().unwrap_or("").to_owned()
    } else {
        request.approval_id()
    };
    if !exact(reply, &["version", "ok", "result"]) || reply["version"] != 1 || reply["ok"] != true
        || result["request_sha256"] != expected || result["services_started"] != false
        || result["mutation_performed"] != false || result["automatic_retry"] != false
        || !pin(&result["genesis_sha256"]) || result["network_id"].as_str().is_none()
        || result["chain_id"].as_str().is_none()
    {
        return Err("The target did not verify the exact Sentry or RPC request.".into());
    }
    Ok(result.clone())
}

pub(super) fn remove_sentry_selection(request: &mut Request, target: &Target) -> Result<Vec<Target>, String> {
    if request.operation == "validator_ingress_start" {
        // Older start requests included public target selections. Starting the
        // listener uses its verified installed allowlist, with no remote probe.
        if let Some(parameters) = request.parameters.as_object_mut() {
            parameters.remove("sentry_targets");
        }
        return Ok(Vec::new());
    }
    if !matches!(request.operation.as_str(), "gateway_route_update" | "validator_ingress_update") {
        return Ok(Vec::new());
    }
    let selected = request.parameters.as_object_mut().and_then(|p| p.remove("sentry_targets"))
        .ok_or("Select the commissioned Sentries whose routes are being configured.")?;
    let selected: Vec<Target> = serde_json::from_value(selected).map_err(|_| "Invalid Sentry targets.")?;
    let mut hosts = BTreeSet::new();
    if !(1..=MAX_SENTRIES).contains(&selected.len()) || selected.iter().any(|sentry| sentry.validate().is_err()
        || sentry.kind != "remote" || sentry.guest.is_some() || sentry.root != target.root
        || sentry.host == target.host || !hosts.insert(sentry.host.clone()))
    {
        return Err("Choose distinct independently managed Sentry hosts.".into());
    }
    Ok(selected)
}

pub(super) fn verify_sentries(review: &Value, observed: &[Value]) -> Result<(), String> {
    let mut bindings = Vec::new();
    let mut endpoints = BTreeSet::new();
    let mut peer_ids = BTreeSet::new();
    let mut overlay_ips = BTreeSet::new();
    let mut wireguard_keys = BTreeSet::new();
    for reply in observed {
        let status = &reply["result"];
        if reply["version"] != 1 || reply["ok"] != true || status["schema"] != "nodenetwork-rpc-sentry-v1"
            || status["installed"] != true || status["commissioned"] != true
            || ["chain_id", "network_id", "genesis_sha256"].iter().any(|field| status[*field] != review[*field])
            || !exact(&status["binding"], &["peer_id", "wireguard_public_key", "ip"])
        {
            return Err("A Sentry lacks a current authenticated binding for this network.".into());
        }
        let endpoint = status["public_endpoint"].as_str().ok_or("The Sentry public endpoint could not be verified.")?;
        if !endpoints.insert(endpoint) || !peer_ids.insert(status["binding"]["peer_id"].as_str().ok_or("Sentry peer identity is missing.")?)
            || !overlay_ips.insert(status["binding"]["ip"].as_str().ok_or("Sentry private address is missing.")?)
            || !wireguard_keys.insert(status["binding"]["wireguard_public_key"].as_str().ok_or("Sentry public key is missing.")?)
        {
            return Err("Sentries must have distinct public endpoints and private peers.".into());
        }
        bindings.push(status["binding"].clone());
    }
    if !(1..=MAX_SENTRIES).contains(&observed.len())
        || review["sentry_bindings"].as_array().is_some_and(|wanted| !wanted.is_empty()
            && (wanted.len() != bindings.len() || wanted.iter().any(|binding| !bindings.contains(binding))))
        || review["sentry_endpoints"].as_array().is_some_and(|wanted| !wanted.is_empty()
            && (wanted.len() != endpoints.len() || wanted.iter().any(|endpoint| !endpoint.as_str().is_some_and(|ip| endpoints.contains(ip)))))
    {
        return Err("The reviewed routes differ from the independently verified Sentries.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_review_rejects_a_foreign_or_missing_sentry_binding() {
        let network = "test-rpc-scope";
        let genesis = "a".repeat(64);
        let records: Vec<Value> = (1..=2).map(|index| json!({
            "version":1,"ok":true,"result":{
                "schema":"nodenetwork-rpc-sentry-v1","installed":true,"commissioned":true,
                "chain_id":"90909","network_id":network,"genesis_sha256":genesis,
                "public_endpoint":format!("8.8.8.{index}:8551"),
                "binding":{"peer_id":format!("peer-{index}"),"ip":format!("10.1.1.{index}"),"wireguard_public_key":format!("fixture-{index}")}
            }
        })).collect();
        let review = json!({"chain_id":"90909","network_id":network,"genesis_sha256":genesis,
            "sentry_endpoints":[],"sentry_bindings":records.iter().map(|row|row["result"]["binding"].clone()).collect::<Vec<_>>()});
        assert!(verify_sentries(&review,&records).is_ok());
        let mut wrong = records.clone();
        wrong[1]["result"]["binding"]["ip"] = json!("10.1.1.1");
        assert!(verify_sentries(&review,&wrong).is_err());
        wrong = records.clone();
        wrong[0]["result"]["genesis_sha256"] = json!("b".repeat(64));
        assert!(verify_sentries(&review,&wrong).is_err());
        assert!(verify_sentries(&review,&records[..1]).is_err());
        let mut single = review;
        single["sentry_bindings"] = json!([records[0]["result"]["binding"]]);
        assert!(verify_sentries(&single, &records[..1]).is_ok());
    }

    #[test]
    fn starting_verified_ingress_needs_no_sentry_controller_connection() {
        let validator = Target { kind: "remote".into(), host: Some("validator.example".into()),
            port: Some(22), root: "/opt/synergy".into(), guest: None };
        let mut start = Request { version: 1, operation: "validator_ingress_start".into(),
            parameters: json!({"request_sha256":"a".repeat(64),"sentry_targets":[]}) };
        assert!(remove_sentry_selection(&mut start, &validator).unwrap().is_empty());
        assert!(start.validate().unwrap());
    }
}

pub(super) fn sentry_status_request() -> Request {
    Request { version: 1, operation: "sentry_status".into(), parameters: json!({}) }
}

pub(super) fn acknowledged(request: &Request, reply: Value) -> Result<Value, String> {
    let result = &reply["result"];
    match request.operation.as_str() {
        "sentry_install" => {
            if reply["version"] != 1 || reply["ok"] != true || result["root"] != "/opt/synergy"
                || result["role"] != "sentry" || result["consensus_started"] != false
                || result["package_sha256"] != request.parameters["manifest_sha256"]
                || ["network_id", "chain_id", "node_name"].iter().any(|p| result[*p] != request.parameters[*p])
            {
                return Err("Sentry installation is unverified. Read its original receipt.".into());
            }
        }
        "sentry_commission" | "gateway_route_update" | "validator_ingress_update" => {
            if reply["version"] != 1 || reply["ok"] != true || result["request_sha256"] != request.approval_id()
                || result["services_started"] != false || result["mutation_performed"] != true
                || result["automatic_retry"] != false
                || !if request.operation == "sentry_commission" { result["commissioned"] == true }
                     else { result["applied"] == true }
            {
                return Err("The exact managed RPC change is unverified. Read the original receipt.".into());
            }
        }
        "validator_ingress_start" | "validator_ingress_stop" => {
            let selected = if request.operation.ends_with("_start") { "start" } else { "stop" };
            return crate::node_controller::node_service_reply(selected, &reply).map_err(String::from);
        }
        _ => {}
    }
    Ok(reply)
}

pub(super) fn reconciled(operation: &str, request: &Request, result: &Value) -> Option<(&'static str, String)> {
    let pin_value = result["request_sha256"].as_str().filter(|_| pin(&result["request_sha256"]))?;
    let mutation = match operation {
        "sentry_status" if result["schema"] == "nodenetwork-rpc-sentry-v1" && result["installed"] == true => {
            match result["operation"].as_str()? {
                "sentry_install" if result["commissioned"] == false => "sentry_install",
                "sentry_commission" if result["commissioned"] == true => "sentry_commission",
                _ => return None,
            }
        }
        "gateway_route_status" | "validator_ingress_status"
            if result["applied"] == true && result["request_sha256"] == request.parameters["request_sha256"] => {
            if operation == "gateway_route_status" { "gateway_route_update" } else { "validator_ingress_update" }
        }
        _ => return None,
    };
    (result["mutation_performed"] == false && result["automatic_retry"] == false
        && result["services_started"] == false).then(|| (mutation, pin_value.to_owned()))
}

pub(super) fn sentry_health(reply: &Value) -> Result<Value, &'static str> {
    let status = &reply["result"];
    let vpn = &status["vpn"];
    if !exact(reply, &["version", "ok", "result"]) || reply["version"] != 1 || reply["ok"] != true
        || !exact(status, &["schema", "role", "commissioned", "forwarder", "vpn", "consensus_started", "finality_inferred"])
        || status["schema"] != "nodenetwork-sentry-health-v1" || status["role"] != "sentry"
        || status["consensus_started"] != false || status["finality_inferred"] != false
        || !status["commissioned"].is_boolean() || !exact(&status["forwarder"], &["active", "pid"])
        || !status["forwarder"]["pid"].as_u64().is_some_and(|pid| pid <= u64::from(u32::MAX)
            && status["forwarder"]["active"].as_bool() == Some(pid > 1) && pid != 1)
        || vpn["schema"] != "nodenetwork-vpn-status-v1"
        || !["server_bound", "connected", "retired"].iter().all(|key| vpn[*key].is_boolean())
    {
        return Err("Unsupported Sentry service health evidence.");
    }
    Ok(json!({"version":1,"ok":true,"result":{
        "schema":status["schema"],"role":"sentry","commissioned":status["commissioned"],
        "forwarder":status["forwarder"],
        "vpn":{"server_bound":vpn["server_bound"],"connected":vpn["connected"],"retired":vpn["retired"]},
        "consensus_started":false,"finality_inferred":false
    }}))
}
