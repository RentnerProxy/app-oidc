mod broker;

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

pub use broker::{
    Binding, Broker, BrokerUnavailable, Invocation, RedeemedIdentity, Transaction, TransactionKey,
    VerifiedIdentity,
};

const MAX_GROUPS: usize = 64;
const MAX_INPUT_GROUPS: usize = 128;
const MAX_VALUE_LENGTH: usize = 255;

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String")]
pub struct RecordId(String);

impl TryFrom<String> for RecordId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        if (1..=64).contains(&value.len())
            && value.bytes().next().is_some_and(alphanumeric)
            && value
                .bytes()
                .all(|byte| alphanumeric(byte) || matches!(byte, b'-' | b'_'))
        {
            Ok(Self(value))
        } else {
            Err("invalid record ID")
        }
    }
}

impl RecordId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub transaction_id: RecordId,
}

#[derive(Serialize)]
pub struct IdentityProposal {
    pub subject: String,
    pub groups: Vec<String>,
}

#[derive(Serialize)]
#[serde(
    tag = "outcome",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Response {
    Verified {
        transaction_id: RecordId,
        identity: IdentityProposal,
    },
    Invalid {
        transaction_id: RecordId,
    },
    Unavailable {
        transaction_id: RecordId,
    },
}

/// Resolve a v1 OIDC payload with context authenticated by the Platform, using trusted Unix
/// time in milliseconds. Errors contain only the transaction ID. An uncertain redemption
/// returns unavailable, so only the broker may decide whether the transaction was consumed.
pub fn resolve(
    request: Request,
    invocation: Invocation<'_>,
    now_ms: u64,
    broker: &mut impl Broker,
) -> Response {
    let transaction_id = request.transaction_id;
    let key = invocation.transaction;
    if !invocation.active || !invocation.provider_granted || key.id != transaction_id {
        return Response::Invalid { transaction_id };
    }

    let evidence = match broker.redeem(key, now_ms) {
        Ok(Some(evidence)) => evidence,
        Ok(None) => return Response::Invalid { transaction_id },
        Err(BrokerUnavailable) => return Response::Unavailable { transaction_id },
    };
    match evidence.into_bound_claims(key, now_ms).and_then(project) {
        Some(identity) => Response::Verified {
            transaction_id,
            identity,
        },
        None => Response::Invalid { transaction_id },
    }
}

fn project((subject, groups): (String, Vec<String>)) -> Option<IdentityProposal> {
    if !(1..=MAX_VALUE_LENGTH).contains(&subject.len())
        || !subject.bytes().all(|byte| (b'!'..=b'~').contains(&byte))
        || groups.len() > MAX_INPUT_GROUPS
    {
        return None;
    }

    let mut seen = HashSet::new();
    let mut accepted = Vec::new();
    for group in &groups {
        if group.is_empty()
            || group.len() > MAX_VALUE_LENGTH * 3
            || group.encode_utf16().count() > MAX_VALUE_LENGTH
            || group.chars().any(char::is_control)
        {
            return None;
        }
        if seen.insert(group.as_str()) {
            if accepted.len() == MAX_GROUPS {
                return None;
            }
            accepted.push(group.clone());
        }
    }
    Some(IdentityProposal {
        subject,
        groups: accepted,
    })
}
