use std::num::NonZeroU64;

use crate::RecordId;

const MAX_TRANSACTION_MS: u64 = 5 * 60 * 1_000;
const MAX_SAFE_TIMESTAMP_MS: u64 = 9_007_199_254_740_991;

#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    pub installation_id: RecordId,
    pub generation: NonZeroU64,
    pub provider_id: RecordId,
    issuer: String,
}

impl Binding {
    /// Build a binding from the trusted provider registration and configured issuer.
    ///
    /// # Errors
    /// Rejects an empty, oversized issuer or an issuer with whitespace or control characters.
    pub fn new(
        installation_id: RecordId,
        generation: NonZeroU64,
        provider_id: RecordId,
        issuer: String,
    ) -> Result<Self, &'static str> {
        if !(1..=2_048).contains(&issuer.len())
            || issuer
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err("invalid configured issuer");
        }
        Ok(Self {
            installation_id,
            generation,
            provider_id,
            issuer,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// Authenticated Platform state for this invocation. Never deserialize from the request body.
pub struct Invocation<'a> {
    pub transaction: &'a TransactionKey,
    pub active: bool,
    pub provider_granted: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TransactionKey {
    pub id: RecordId,
    pub binding: Binding,
}

pub struct VerifiedIdentity {
    key: TransactionKey,
    issuer: String,
    expires_at_ms: u64,
    subject: String,
    groups: Vec<String>,
}

impl VerifiedIdentity {
    /// Only a trusted verifier can supply this evidence. It must already have verified the
    /// signature, issuer, audience and the transaction's binding (including nonce).
    pub fn from_verified_claims(
        key: TransactionKey,
        issuer: String,
        expires_at_ms: u64,
        subject: String,
        groups: Vec<String>,
    ) -> Self {
        Self {
            key,
            issuer,
            expires_at_ms,
            subject,
            groups,
        }
    }

    fn is_bound_to(&self, key: &TransactionKey, now_ms: u64) -> bool {
        self.key == *key
            && self.issuer == key.binding.issuer()
            && now_ms < self.expires_at_ms
            && self.expires_at_ms <= MAX_SAFE_TIMESTAMP_MS
    }
}

/// The broker stores one such binding and evidence for each transaction. This value is neither
/// cloneable nor deserializable from the app request.
pub struct Transaction {
    key: TransactionKey,
    opened_at_ms: u64,
    expires_at_ms: u64,
    evidence: Option<VerifiedIdentity>,
}

impl Transaction {
    pub fn new(
        key: TransactionKey,
        opened_at_ms: u64,
        expires_at_ms: u64,
        evidence: VerifiedIdentity,
    ) -> Self {
        Self {
            key,
            opened_at_ms,
            expires_at_ms,
            evidence: Some(evidence),
        }
    }

    /// Take the evidence once, after matching the requested key and its validity window.
    /// A broker using persistent storage must commit that consumption before returning it.
    pub fn redeem(&mut self, key: &TransactionKey, now_ms: u64) -> Option<RedeemedIdentity> {
        if self.key != *key
            || self.opened_at_ms > now_ms
            || now_ms >= self.expires_at_ms
            || self.expires_at_ms - self.opened_at_ms > MAX_TRANSACTION_MS
            || self.expires_at_ms > MAX_SAFE_TIMESTAMP_MS
        {
            return None;
        }
        let evidence = self.evidence.take()?;
        evidence
            .is_bound_to(key, now_ms)
            .then_some(RedeemedIdentity {
                evidence,
                opened_at_ms: self.opened_at_ms,
                expires_at_ms: self.expires_at_ms,
            })
    }
}

pub struct RedeemedIdentity {
    evidence: VerifiedIdentity,
    opened_at_ms: u64,
    expires_at_ms: u64,
}

impl RedeemedIdentity {
    pub(crate) fn into_bound_claims(
        self,
        key: &TransactionKey,
        now_ms: u64,
    ) -> Option<(String, Vec<String>)> {
        (self.opened_at_ms <= now_ms
            && now_ms < self.expires_at_ms
            && self.evidence.is_bound_to(key, now_ms))
        .then_some((self.evidence.subject, self.evidence.groups))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BrokerUnavailable;

/// Trusted storage boundary for an app installation. The broker must enforce the current active
/// generation and exact provider grant when it atomically compares and consumes the transaction.
/// Consumption must survive restart and be serialized against concurrent redeems and revocation.
pub trait Broker {
    /// Return no evidence on a mismatch, expiry, revoked grant or replay. If an atomic
    /// redemption's result is uncertain, return unavailable without repeating the redemption.
    fn redeem(
        &mut self,
        key: &TransactionKey,
        now_ms: u64,
    ) -> Result<Option<RedeemedIdentity>, BrokerUnavailable>;
}
