//! Transport tests exercise the preimage projection only. The proof owner
//! remains APQE with the original ledger and registered validator keys.
use super::*;

const BODY: &str = "52908400098527886E0F7030069857D2E4169EE7";

fn release() -> Selected {
    Selected {
        registration_enabled: true,
        archive: None,
        archive_sha256: "1".repeat(64),
        apqe_sha256: "2".repeat(64),
        nic_hex: "03".repeat(64),
        genesis_digest: "04".repeat(48),
        profile_set: "05".repeat(64),
        release_id: "fixture".into(),
        manifest_sha256: "6".repeat(64),
        apqe_report_sha256: "7".repeat(64),
        publisher_manifest_sha256: "8".repeat(64),
        source_pins: Default::default(),
        verification: vec![],
        root_policy_sha3_384: "9".repeat(96),
        previous_manifest_sha256: "a".repeat(64),
        previous_sequence: 1,
        minimum_release_sequence: 1,
        verified_at_utc: None,
        source_archive: Default::default(),
        source_sha256: "b".repeat(64),
    }
}
fn bytes(c: &mut Vec<u8>, raw: &[u8]) {
    c.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    c.extend_from_slice(raw)
}
fn offer(s: &Selected, action: u8) -> Value {
    let (wallet, validator) = (format!("synw{BODY}"), format!("synv1{BODY}"));
    let mut tx = vec![0, 1];
    tx.extend_from_slice(&9969u64.to_be_bytes());
    tx.extend_from_slice(&[3; 64]);
    tx.extend_from_slice(&[4; 48]);
    tx.extend_from_slice(&[0, 0]);
    bytes(&mut tx, wallet.as_bytes());
    bytes(&mut tx, &[7; 32]);
    tx.extend_from_slice(&[0; 24]);
    bytes(&mut tx, b"validator_lifecycle");
    tx.extend_from_slice(&[0, 1, action, 0, 3]);
    bytes(&mut tx, validator.as_bytes());
    bytes(&mut tx, &[8; 32]);
    tx.extend_from_slice(&[9; 16]);
    tx.push(1);
    bytes(&mut tx, b"opaque registration bytes");
    tx.extend_from_slice(&[0; 4 + 32 + 1]);
    let operation_id = hex(&Sha256::new()
        .chain_update([9; 16])
        .chain_update(&tx)
        .finalize());
    json!({"chain_id":"9969","nic_hex":s.nic_hex,"genesis_digest":s.genesis_digest,"profile_set":s.profile_set,
           "owner_wallet":{"kind":"0","text":wallet,"full_commitment":"07".repeat(32)},"validator_id":validator,
           "operation_id":operation_id,"request_id":"09".repeat(16),"operation":"validator_lifecycle","intent_bytes":hex(&tx)})
}
fn active() -> Value {
    json!({"version":1,"ok":true,"result":{"active":true,"status":"PENDING_EVIDENCE","request_id":"09".repeat(16),
        "submission_started":false,"observed_generation":"1","evidence_refs":[],"stage":"identity","chain_id":"9969",
        "condition_code":"OWNER_WALLET_REQUIRED","validator_id":format!("synv1{BODY}")}})
}
fn accepted(s: &Selected, v: &Value) -> bool {
    Progress::open(
        &serde_json::to_vec(v).unwrap(),
        s,
        Some(&"09".repeat(16)),
        None,
    )
    .is_ok()
}
#[test]
fn install_consent_rechecks_exact_role_and_release_before_mutation() {
    use super::super::{host::Probe, install_review_matches};
    let s = release();
    let raw = json!({"platform":"linux","arch":"x86_64","installed":null,
        "ready":false,"genesis_pins":{},"history":false,"scope":"ab".repeat(32),"role_root":"/home/test/synergy"});
    let probe = |v: Value| serde_json::from_value::<Probe>(v).unwrap();
    let original = probe(raw.clone());
    assert!(install_review_matches(&original, &probe(raw.clone()), &s, &release()));
    for (key, value) in [("scope",json!("cd".repeat(32))),("role_root",json!("/other/root")),
        ("arch",json!("aarch64")),("history",json!(true)),("ready",json!(true)),
        ("genesis_pins",json!({"another":"pin"}))] {
        let mut altered = raw.clone(); altered[key] = value;
        assert!(!install_review_matches(&original, &probe(altered), &s, &release()));
    }
    let mut changed = release(); changed.source_sha256 = "c".repeat(64);
    assert!(!install_review_matches(&original, &probe(raw.clone()), &s, &changed));
    let mut changed = release(); changed.release_id = "other-release".into();
    assert!(!install_review_matches(&original, &probe(raw), &s, &changed));
}

#[test]
fn install_review_rejects_completed_preflight_without_reauthorizing() {
    use super::super::{host::Probe, install_review_matches};
    let mut selected = release();
    for pin in ["config/genesis/genesis.cbor", "config/genesis/genesis-auth.cbor",
        "network/r1/pinned-bootstrap.json", "network/r1/genesis-construction-input.json",
        "lib/apqe/r1-profile-catalog.cbor"] {
        selected.source_pins.insert(pin.into(), "aa".repeat(32));
    }
    let initial = json!({"platform":"linux","arch":"x86_64","installed":null,
        "ready":false,"genesis_pins":{},"history":false,
        "scope":"ab".repeat(32),"role_root":"/home/test/synergy"});
    let original: Probe = serde_json::from_value(initial.clone()).unwrap();
    let mut completed = initial;
    completed["ready"] = json!(true);
    completed["history"] = json!(true);
    completed["genesis_pins"] = json!(selected.source_pins);
    completed["installed"] = json!({"chain_id":9969,"role":"validator",
        "release_id":selected.release_id,"package_sha256":selected.manifest_sha256,
        "apqe_sha256":selected.apqe_sha256,"apqe_report_sha256":selected.apqe_report_sha256,
        "publisher_manifest_sha256":selected.publisher_manifest_sha256});
    let after: Probe = serde_json::from_value(completed).unwrap();
    assert!(after.matches(&selected));
    assert!(!install_review_matches(&original, &after, &selected, &selected));
    // A second exact ready observation cannot acquire installation consent.
    assert!(!install_review_matches(&after, &after, &selected, &selected));
}
#[test]
fn identity_before_owner_binding_never_reports_registration() {
    let s = release();
    let initial = active();
    assert!(accepted(&s, &initial));
    for (name, value) in [
        ("status", json!("SUCCEEDED")),
        ("request_id", json!("11".repeat(16))),
        ("role_key", json!("private")),
        ("validator_id", json!(format!("synw{BODY}"))),
    ] {
        let mut bad = initial.clone();
        bad["result"][name] = value;
        assert!(!accepted(&s, &bad));
    }
}
#[test]
fn only_register_for_the_bound_incarnation_account_and_request_can_be_offered() {
    let s = release();
    let original = offer(&s, 0);
    let r = Review::open(&original.to_string(), &s).unwrap();
    for action in [1, 2, 3, 4] {
        assert!(Review::open(&offer(&s, action).to_string(), &s).is_err())
    }
    for name in [
        "nic_hex",
        "genesis_digest",
        "profile_set",
        "validator_id",
        "operation_id",
        "request_id",
        "intent_bytes",
    ] {
        let mut bad = original.clone();
        bad[name] = json!("11".repeat(64));
        assert!(Review::open(&bad.to_string(), &s).is_err())
    }
    let mut altered = original.clone();
    altered["owner_wallet"]["full_commitment"] = json!("02".repeat(32));
    assert!(Review::open(&altered.to_string(), &s).is_err());
    let envelope = json!({"intent_bytes":format!("0x{}",r.intent_bytes),"authorization":"0x010203","sponsor_authorization":null});
    assert!(r.signed_digest(&envelope).is_ok());
    let mut changed = envelope.clone();
    changed["sponsor_authorization"] = json!("0x04");
    assert!(r.signed_digest(&changed).is_err());
    changed = envelope;
    changed["intent_bytes"] = json!("0x0001");
    assert!(r.signed_digest(&changed).is_err());
}
#[test]
fn receipt_and_record_are_independent_and_must_both_match() {
    let s = release();
    let review = offer(&s, 0);
    let mut reply = active();
    let p = &mut reply["result"];
    p["stage"] = json!("registration");
    p["condition_code"] = json!("REGISTERED");
    p["status"] = json!("SUCCEEDED");
    p["submission_started"] = json!(true);
    p["owner_wallet"] = review["owner_wallet"].clone();
    p["operation_id"] = review["operation_id"].clone();
    p["registration"] = json!({"transaction_id":format!("syntxn{}",URL_SAFE_NO_PAD.encode([3;48])),
        "transaction_digest":format!("0x{}","03".repeat(48)),"block_digest":format!("0x{}","06".repeat(48)),
        "state_root":format!("0x{}","07".repeat(48)),"finalized_height":"212",
        "owner_wallet":review["owner_wallet"],"validator_id":review["validator_id"],
        "record_verified":true,"receipt_verified":true});
    assert!(accepted(&s, &reply));
    for (name, value) in [
        ("record_verified", json!(false)),
        ("receipt_verified", json!(false)),
        ("transaction_id", json!("syntxn")),
        ("finalized_height", json!("0")),
        (
            "transaction_digest",
            json!(format!("0x{}", "05".repeat(48))),
        ),
    ] {
        let mut bad = reply.clone();
        bad["result"]["registration"][name] = value;
        assert!(!accepted(&s, &bad));
    }
}
#[test]
fn unresolved_owner_and_unsent_replacement_remain_distinct_from_a_submission() {
    let s = release();
    let offer = offer(&s, 0);
    let mut reply = active();
    let p = &mut reply["result"];
    p["stage"] = json!("registration");
    p["condition_code"] = json!("OWNER_PROOF_PENDING");
    p["selected_owner"] = json!({"kind":"0","text":offer["owner_wallet"]["text"]});
    p["prior_operation_id"] = json!("44".repeat(32));
    p["prior_request_sha256"] = json!("55".repeat(32));
    assert!(accepted(&s, &reply));
    let wrong = Owner {
        kind: "0".into(),
        text: format!("synw{}", "1".repeat(40)),
    };
    assert!(Progress::open(&serde_json::to_vec(&reply).unwrap(), &s, None, Some(&wrong)).is_err());
    let mut bad = reply.clone();
    bad["result"]
        .as_object_mut()
        .unwrap()
        .remove("prior_request_sha256");
    assert!(!accepted(&s, &bad));
    let p = &mut reply["result"];
    p.as_object_mut().unwrap().remove("selected_owner");
    p["condition_code"] = json!("WALLET_APPROVAL_REQUIRED");
    p["owner_wallet"] = offer["owner_wallet"].clone();
    p["operation_id"] = offer["operation_id"].clone();
    p["wallet_request_json"] = json!(offer.to_string());
    assert!(accepted(&s, &reply));
    let mut bad = reply.clone();
    bad["result"]["prior_operation_id"] = offer["operation_id"].clone();
    assert!(!accepted(&s, &bad));
    reply["result"]["submission_started"] = json!(true);
    assert!(!accepted(&s, &reply));
}

#[test]
fn legacy_release_reports_unavailable_before_a_plan_or_installation() {
    use crate::community::{capability, Action, Probe, Start, Status};
    let mut selected = release();
    selected.registration_enabled = false;
    let mut probe = Probe {
        genesis_pins: Default::default(),
        platform: "linux".into(),
        arch: "x86_64".into(),
        installed: None,
        ready: false,
        history: false,
        scope: "01".repeat(32),
        role_root: "/home/validator/synergy".into(),
    };
    for installed in [false, true] {
        probe.installed = installed.then(|| json!({}));
        let status = Action::Inspect(Status {
            request_id: None,
            owner_wallet: None,
        });
        let result = capability(&probe, &selected, &status).unwrap().unwrap();
        assert_eq!(
            result["result"]["condition_code"],
            "REGISTRATION_UNAVAILABLE"
        );
        assert_eq!(result["result"]["installed"], installed);
        assert_eq!(result["result"]["preflight_available"], false);
        assert!(result["result"].get("review_sha256").is_none());
        let write = Action::Start(Start {
            chain_id: "9969".into(),
            role: "validator".into(),
            request_id: None,
            review_sha256: "a".repeat(64),
            owner_wallet: None,
        });
        assert!(capability(&probe, &selected, &write).is_err());
    }
}

#[test]
fn same_software_on_a_different_incarnation_is_not_a_reconnect() {
    use crate::community::Probe;
    let mut selected = release();
    let files = [
        "config/genesis/genesis.cbor",
        "config/genesis/genesis-auth.cbor",
        "network/r1/pinned-bootstrap.json",
        "network/r1/genesis-construction-input.json",
        "lib/apqe/r1-profile-catalog.cbor",
    ];
    for path in files {
        selected.source_pins.insert(path.to_owned(), "4".repeat(64));
    }
    let mut probe = Probe {
        scope: "b".repeat(64),
        platform: "linux".into(),
        arch: "x86_64".into(),
        role_root: "/home/validator/synergy".into(),
        ready: true,
        history: false,
        genesis_pins: selected.source_pins.clone(),
        installed: Some(
            json!({"chain_id":9969,"role":"validator","release_id":selected.release_id,
            "package_sha256":selected.manifest_sha256,"apqe_sha256":selected.apqe_sha256,
            "apqe_report_sha256":selected.apqe_report_sha256,"publisher_manifest_sha256":selected.publisher_manifest_sha256}),
        ),
    };
    assert!(probe.matches(&selected));
    let name = files[0];
    probe.genesis_pins.insert(name.to_owned(), "8".repeat(64));
    assert!(!probe.matches(&selected));
    probe.ready = false;
    assert!(!probe.matches(&selected));
    probe.genesis_pins.remove(name);
    assert!(probe.matches(&selected));
    probe.ready = true;
    assert!(!probe.matches(&selected));
}
