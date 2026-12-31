//! The browser gets a typed, public view of APQE's operation. Keep the exact
//! owner review bytes and signed envelope separate; never mint an approval
//! from a projection. The installed verifier owns proofs and finality.
use super::Selected;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::{Keccak256, Sha3_384};

pub(super) const CONTROL_LIMIT: usize = 4 * 1024 * 1024;
pub(super) const MISMATCH: &str = "The protected registration response differs from the selected account, request, or authenticated installation.";
pub(super) const UNCERTAIN: &str =
    "Registration delivery is uncertain. Reconnecting to the same operation.";
pub(super) fn hex(raw: &[u8]) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(raw.len() * 2);
    for byte in raw {
        write!(value, "{byte:02x}").unwrap();
    }
    value
}
pub(super) fn raw_hex(text: &str, width: usize) -> bool {
    text.len() == width
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty()
        || text.len() > CONTROL_LIMIT
        || text.len() % 2 != 0
        || !raw_hex(text, text.len())
    {
        return None;
    }
    fn value(n: u8) -> u8 {
        if n.is_ascii_digit() {
            n - b'0'
        } else {
            n - b'a' + 10
        }
    }
    Some(
        text.as_bytes()
            .chunks_exact(2)
            .map(|n| (value(n[0]) << 4) | value(n[1]))
            .collect(),
    )
}
fn digest(text: &str) -> Option<Vec<u8>> {
    let text = text.strip_prefix("0x")?;
    raw_hex(text, 96).then(|| decode(text))?
}
pub(super) fn address(text: &str, prefix: &str) -> bool {
    let Some(body) = text.strip_prefix(prefix) else {
        return false;
    };
    if body.len() != 40 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let hash = Keccak256::digest(body.to_ascii_lowercase().as_bytes());
    body.bytes().enumerate().all(|(i, c)| {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 15
        };
        c.is_ascii_digit() || c.is_ascii_uppercase() == (nibble >= 8)
    })
}
fn decimal(text: &str) -> bool {
    text.parse::<u64>().is_ok_and(|n| n.to_string() == text)
}
fn code(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Owner {
    pub kind: String,
    pub text: String,
}
impl Owner {
    pub fn valid(&self) -> bool {
        self.kind == "0" && address(&self.text, "synw")
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Resolved {
    pub kind: String,
    pub text: String,
    pub full_commitment: String,
}
impl Resolved {
    pub fn owner(&self) -> Owner {
        Owner {
            kind: self.kind.clone(),
            text: self.text.clone(),
        }
    }
    fn valid(&self) -> bool {
        self.owner().valid() && raw_hex(&self.full_commitment, 64)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    chain_id: String,
    nic_hex: String,
    genesis_digest: String,
    profile_set: String,
    pub owner_wallet: Resolved,
    validator_id: String,
    pub operation_id: String,
    pub request_id: String,
    operation: String,
    intent_bytes: String,
}

// Read only the fields which bind the public offer to the exact D14
// validator_lifecycle REGISTER preimage. APQE and Wallet independently
// authenticate Payload0107, possession, authority and the applicable fees.
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn number(&mut self) -> Option<usize> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn blob(&mut self) -> Option<&'a [u8]> {
        let n = self.number()?;
        self.take(n)
    }
}
impl Review {
    fn binds(&self, selected: &Selected) -> Option<bool> {
        if self.chain_id != "9969"
            || self.nic_hex != selected.nic_hex
            || self.genesis_digest != selected.genesis_digest
            || self.profile_set != selected.profile_set
            || self.operation != "validator_lifecycle"
            || !self.owner_wallet.valid()
            || !address(&self.validator_id, "synv1")
            || !raw_hex(&self.request_id, 32)
        {
            return None;
        }
        let intent = decode(&self.intent_bytes)?;
        let id = decode(&self.request_id)?;
        let commitment = Sha256::new()
            .chain_update(&id)
            .chain_update(&intent)
            .finalize();
        if self.operation_id != hex(&commitment) {
            return None;
        }
        let mut c = Cursor(&intent);
        if c.take(2)? != 1u16.to_be_bytes()
            || c.take(8)? != 9969u64.to_be_bytes()
            || hex(c.take(64)?) != self.nic_hex
            || hex(c.take(48)?) != self.genesis_digest
            || c.take(2)? != [0, 0]
            || c.blob()? != self.owner_wallet.text.as_bytes()
            || hex(c.blob()?) != self.owner_wallet.full_commitment
        {
            return None;
        }
        c.take(3 * 8)?; // owner's nonce and valid height range
        if c.blob()? != b"validator_lifecycle"
            || c.take(3)? != [0, 1, 0]
            || c.take(2)? != [0, 3]
            || c.blob()? != self.validator_id.as_bytes()
            || c.blob()?.len() != 32
            || c.take(16)? != id.as_slice()
            || c.take(1)? != [1]
            || c.blob()?.is_empty()
        {
            return None;
        }
        let evidence = c.number()?.checked_mul(48)?;
        let mut prior: Option<&[u8]> = None;
        for item in c.take(evidence)?.chunks_exact(48) {
            if prior.is_some_and(|p| p >= item) {
                return None;
            }
            prior = Some(item);
        }
        c.take(8 + 8 + 16)?;
        Some(c.take(1)? == [0] && c.0.is_empty())
    }
    pub fn open(original: &str, selected: &Selected) -> Result<Self, String> {
        if original.len() > CONTROL_LIMIT {
            return Err(MISMATCH.into());
        }
        let review: Self = serde_json::from_str(original).map_err(|_| MISMATCH)?;
        if review.binds(selected) != Some(true) {
            return Err(MISMATCH.into());
        }
        Ok(review)
    }
    pub fn signed_digest(&self, envelope: &Value) -> Result<String, String> {
        let object = envelope.as_object().ok_or(MISMATCH)?;
        if object.len() != 3
            || object.get("sponsor_authorization") != Some(&Value::Null)
            || object
                .get("intent_bytes")
                .and_then(Value::as_str)
                .and_then(|v| v.strip_prefix("0x"))
                != Some(self.intent_bytes.as_str())
        {
            return Err(MISMATCH.into());
        }
        let auth = object
            .get("authorization")
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix("0x"))
            .and_then(decode)
            .ok_or(MISMATCH)?;
        let intent = decode(&self.intent_bytes).ok_or(MISMATCH)?;
        let domain = b"SYNERGY/TX/ENVELOPE/1";
        let digest = Sha3_384::new()
            .chain_update(2u16.to_be_bytes())
            .chain_update((domain.len() as u32).to_be_bytes())
            .chain_update(domain)
            .chain_update((intent.len() as u32).to_be_bytes())
            .chain_update(&intent)
            .chain_update((auth.len() as u32).to_be_bytes())
            .chain_update(&auth)
            .chain_update([0])
            .finalize();
        Ok(format!("0x{}", hex(&digest)))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    transaction_id: String,
    pub transaction_digest: String,
    finalized_height: String,
    block_digest: String,
    state_root: String,
    validator_id: String,
    owner_wallet: Resolved,
    record_verified: bool,
    receipt_verified: bool,
}
impl Registration {
    fn valid(&self, answer: &Progress) -> bool {
        let Some(raw) = digest(&self.transaction_digest) else {
            return false;
        };
        self.record_verified
            && self.receipt_verified
            && Some(&self.owner_wallet) == answer.owner_wallet.as_ref()
            && Some(&self.validator_id) == answer.validator_id.as_ref()
            && self.transaction_id == format!("syntxn{}", URL_SAFE_NO_PAD.encode(raw))
            && decimal(&self.finalized_height)
            && self.finalized_height != "0"
            && digest(&self.block_digest).is_some()
            && digest(&self.state_root).is_some()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Progress {
    active: bool,
    pub status: String,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub submission_started: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_request_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_owner: Option<Owner>,
    observed_generation: String,
    evidence_refs: Vec<String>,
    pub stage: String,
    pub condition_code: String,
    chain_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_wallet: Option<Resolved>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validator_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wallet_request_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration: Option<Registration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inactive {
    active: bool,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Status {
    Active(Box<Progress>),
    Absent(Inactive),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    version: u8,
    ok: bool,
    result: Status,
}

impl Progress {
    pub fn open(
        bytes: &[u8],
        selected: &Selected,
        requested: Option<&str>,
        owner: Option<&Owner>,
    ) -> Result<Option<Box<Self>>, String> {
        if bytes.len() > CONTROL_LIMIT {
            return Err(MISMATCH.into());
        }
        let response: Response = serde_json::from_slice(bytes).map_err(|_| MISMATCH)?;
        if !response.ok || response.version != 1 {
            return Err(MISMATCH.into());
        }
        let p = match response.result {
            Status::Absent(Inactive { active: false }) => return Ok(None),
            Status::Absent(_) => return Err(MISMATCH.into()),
            Status::Active(p) => p,
        };
        if !p.active
            || !raw_hex(&p.request_id, 32)
            || requested.is_some_and(|r| r != p.request_id)
            || p.selected_owner.as_ref().is_some_and(|pending| {
                !pending.valid()
                    || p.owner_wallet.is_some()
                    || p.stage != "registration"
                    || owner.is_some_and(|o| o != pending)
            })
            || p.prior_operation_id.is_some() != p.prior_request_sha256.is_some()
            || p.prior_operation_id.as_ref().is_some_and(|prior| {
                !raw_hex(prior, 64)
                    || p.operation_id.as_ref() == Some(prior)
                    || (p.operation_id.is_none() && p.selected_owner.is_none())
            })
            || p.prior_request_sha256
                .as_ref()
                .is_some_and(|sha| !raw_hex(sha, 64))
            || (p.submission_started
                && (p.operation_id.is_none() || p.wallet_request_json.is_some()))
            || (p.registration.is_some() && !p.submission_started)
            || p.owner_wallet.as_ref().is_some_and(|resolved| {
                !resolved.valid() || owner.is_some_and(|o| o != &resolved.owner())
            })
            || !matches!(
                p.status.as_str(),
                "ACCEPTED"
                    | "RUNNING"
                    | "PENDING_EVIDENCE"
                    | "SUCCEEDED"
                    | "REJECTED"
                    | "CANCELLED"
                    | "OUTCOME_UNKNOWN"
            )
            || !decimal(&p.observed_generation)
            || !code(&p.condition_code)
            || p.chain_id != "9969"
            || !matches!(p.stage.as_str(), "registration" | "identity")
            || p.validator_id
                .as_deref()
                .is_some_and(|id| !address(id, "synv1"))
            || (p.condition_code == "OWNER_WALLET_REQUIRED"
                && (p.stage != "identity"
                    || p.status != "PENDING_EVIDENCE"
                    || p.validator_id.is_none()
                    || p.owner_wallet.is_some()))
            || (p.operation_id.is_some()
                && (p.owner_wallet.is_none()
                    || p.validator_id.is_none()
                    || p.stage != "registration"))
            || p.operation_id.as_ref().is_some_and(|v| !raw_hex(v, 64))
            || p.evidence_refs.len() > 256
            || !p.evidence_refs.iter().all(|v| raw_hex(v, 64))
        {
            return Err(MISMATCH.into());
        }
        if let Some(original) = &p.wallet_request_json {
            let r = Review::open(original, selected)?;
            if r.request_id != p.request_id
                || p.operation_id.as_ref() != Some(&r.operation_id)
                || p.validator_id.as_ref() != Some(&r.validator_id)
                || p.owner_wallet.as_ref() != Some(&r.owner_wallet)
                || matches!(p.status.as_str(), "SUCCEEDED" | "CANCELLED" | "REJECTED")
            {
                return Err(MISMATCH.into());
            }
        }
        if (p.status == "SUCCEEDED") != p.registration.is_some()
            || p.registration
                .as_ref()
                .is_some_and(|r| p.operation_id.is_none() || !r.valid(&p))
        {
            return Err(MISMATCH.into());
        }
        Ok(Some(p))
    }
}
pub(super) fn reply(value: impl Serialize) -> Value {
    json!({"version":1,"ok":true,"result":value})
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
