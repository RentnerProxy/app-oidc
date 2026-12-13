use std::num::NonZeroU64;

use rentnerproxy_app_oidc::{
    Binding, Broker, BrokerUnavailable, Invocation, RecordId, RedeemedIdentity, Request,
    Transaction, TransactionKey, VerifiedIdentity, resolve,
};
use serde_json::{Value, json};

const NOW: u64 = 10_000;
const ISSUER: &str = "https://issuer.example.test";

fn id(value: &str) -> RecordId {
    value.to_owned().try_into().unwrap()
}

fn key() -> TransactionKey {
    TransactionKey {
        id: id("transaction-1"),
        binding: binding("installation-1", 2, "provider-1", ISSUER),
    }
}

fn binding(installation: &str, generation: u64, provider: &str, issuer: &str) -> Binding {
    Binding::new(
        id(installation),
        NonZeroU64::new(generation).unwrap(),
        id(provider),
        issuer.into(),
    )
    .unwrap()
}

fn verified(
    key: TransactionKey,
    issuer: &str,
    expires_at_ms: u64,
    subject: &str,
    groups: Vec<String>,
) -> VerifiedIdentity {
    VerifiedIdentity::from_verified_claims(
        key,
        issuer.into(),
        expires_at_ms,
        subject.into(),
        groups,
    )
}

fn transaction(key: TransactionKey, subject: &str, groups: Vec<String>) -> Transaction {
    let identity = verified(key.clone(), ISSUER, NOW + 100, subject, groups);
    Transaction::new(key, NOW - 100, NOW + 100, identity)
}

#[derive(Default)]
struct FixtureBroker {
    transaction: Option<Transaction>,
    calls: usize,
    revoked: bool,
    unavailable: bool,
    lose_reply: bool,
}

impl Broker for FixtureBroker {
    fn redeem(
        &mut self,
        key: &TransactionKey,
        now_ms: u64,
    ) -> Result<Option<RedeemedIdentity>, BrokerUnavailable> {
        self.calls += 1;
        if self.unavailable {
            return Err(BrokerUnavailable);
        }
        if self.revoked {
            return Ok(None);
        }
        let evidence = self
            .transaction
            .as_mut()
            .and_then(|transaction| transaction.redeem(key, now_ms));
        if self.lose_reply {
            return Err(BrokerUnavailable);
        }
        Ok(evidence)
    }
}

fn invoke(key: &TransactionKey, broker: &mut impl Broker) -> Value {
    invoke_with(key, true, true, NOW, broker)
}

fn invoke_with(
    key: &TransactionKey,
    active: bool,
    provider_granted: bool,
    now_ms: u64,
    broker: &mut impl Broker,
) -> Value {
    serde_json::to_value(resolve(
        Request {
            transaction_id: key.id.clone(),
        },
        Invocation {
            transaction: key,
            active,
            provider_granted,
        },
        now_ms,
        broker,
    ))
    .unwrap()
}

#[test]
fn accepts_only_the_sdk_v1_request_payload() {
    assert!(serde_json::from_str::<Request>(r#"{"transactionId":"transaction-1"}"#).is_ok());
    for request in [
        r#"{}"#,
        r#"{"transactionId":"Transaction-1"}"#,
        r#"{"transactionId":"transaction-1","transactionId":"transaction-2"}"#,
        r#"{"transactionId":"transaction-1","groups":["owner"]}"#,
        r#"{"transactionId":"transaction-1","generation":2}"#,
    ] {
        assert!(serde_json::from_str::<Request>(request).is_err());
    }
}

#[test]
fn matches_the_sdk_v1_oidc_protocol_fixture() {
    let key = TransactionKey {
        id: id("login-1"),
        ..key()
    };
    let mut broker = FixtureBroker {
        transaction: Some(transaction(key.clone(), "22e2", vec!["engineering".into()])),
        ..FixtureBroker::default()
    };
    let request = serde_json::from_value(json!({"transactionId":"login-1"})).unwrap();
    let response = resolve(
        request,
        Invocation {
            transaction: &key,
            active: true,
            provider_granted: true,
        },
        NOW,
        &mut broker,
    );
    assert_eq!(
        serde_json::to_value(response).unwrap(),
        json!({
            "outcome": "verified",
            "transactionId": "login-1",
            "identity": {"subject": "22e2", "groups": ["engineering"]}
        })
    );
}

#[test]
fn emits_only_the_bounded_identity_once() {
    let key = key();
    let mut broker = FixtureBroker {
        transaction: Some(transaction(
            key.clone(),
            "fixture-subject",
            ["Entwicklung", "München", "開発", "👩‍💻", "München"]
                .map(String::from)
                .into(),
        )),
        ..FixtureBroker::default()
    };
    assert_eq!(
        invoke(&key, &mut broker),
        json!({
            "outcome": "verified",
            "transactionId": "transaction-1",
            "identity": {
                "subject": "fixture-subject",
                "groups": ["Entwicklung", "München", "開発", "👩‍💻"]
            }
        })
    );
    assert_eq!(
        invoke(&key, &mut broker),
        json!({"outcome": "invalid", "transactionId": "transaction-1"})
    );
}

#[test]
fn denies_inactive_or_ungranted_invocations_before_redemption() {
    let key = key();
    let mut broker = FixtureBroker {
        transaction: Some(transaction(key.clone(), "subject", Vec::new())),
        ..FixtureBroker::default()
    };
    for (active, granted) in [(false, true), (true, false)] {
        assert_eq!(
            invoke_with(&key, active, granted, NOW, &mut broker)["outcome"],
            "invalid"
        );
    }
    assert_eq!(broker.calls, 0);
    broker.revoked = true;
    assert_eq!(invoke(&key, &mut broker)["outcome"], "invalid");
}

#[test]
fn denies_transaction_and_scope_substitutions_without_consuming_the_valid_transaction() {
    let key = key();
    let mut broker = FixtureBroker {
        transaction: Some(transaction(key.clone(), "subject", Vec::new())),
        ..FixtureBroker::default()
    };
    let other_id = TransactionKey {
        id: id("transaction-2"),
        binding: key.binding.clone(),
    };
    assert_eq!(invoke(&other_id, &mut broker)["outcome"], "invalid");
    for other in [
        binding("installation-2", 2, "provider-1", ISSUER),
        binding("installation-1", 3, "provider-1", ISSUER),
        binding("installation-1", 2, "provider-2", ISSUER),
        binding(
            "installation-1",
            2,
            "provider-1",
            "https://other.example.test",
        ),
    ] {
        let other = TransactionKey {
            binding: other,
            ..key.clone()
        };
        assert_eq!(invoke(&other, &mut broker)["outcome"], "invalid");
    }
    assert_eq!(invoke(&key, &mut broker)["outcome"], "verified");
}

#[test]
fn denies_mismatched_evidence_and_expired_or_future_windows() {
    let key = key();
    let other_key = TransactionKey {
        id: id("transaction-2"),
        ..key.clone()
    };
    for identity in [
        verified(other_key, ISSUER, NOW + 100, "subject", Vec::new()),
        verified(
            key.clone(),
            "https://other.example.test",
            NOW + 100,
            "subject",
            Vec::new(),
        ),
        verified(key.clone(), ISSUER, NOW, "subject", Vec::new()),
        verified(key.clone(), ISSUER, u64::MAX, "subject", Vec::new()),
    ] {
        let mut broker = FixtureBroker {
            transaction: Some(Transaction::new(key.clone(), NOW, NOW + 1, identity)),
            ..FixtureBroker::default()
        };
        assert_eq!(invoke(&key, &mut broker)["outcome"], "invalid");
    }

    for (opened, expires) in [(NOW - 100, NOW), (NOW + 1, NOW + 100), (NOW, NOW + 300_001)] {
        let evidence = verified(key.clone(), ISSUER, NOW + 100, "subject", Vec::new());
        let mut broker = FixtureBroker {
            transaction: Some(Transaction::new(key.clone(), opened, expires, evidence)),
            ..FixtureBroker::default()
        };
        assert_eq!(invoke(&key, &mut broker)["outcome"], "invalid");
    }
}

#[test]
fn rejects_another_transactions_redeemed_evidence_at_the_proposal_boundary() {
    struct FaultyBroker(Option<RedeemedIdentity>);
    impl Broker for FaultyBroker {
        fn redeem(
            &mut self,
            _: &TransactionKey,
            _: u64,
        ) -> Result<Option<RedeemedIdentity>, BrokerUnavailable> {
            Ok(self.0.take())
        }
    }

    let key = key();
    let other_key = TransactionKey {
        id: id("transaction-2"),
        ..key.clone()
    };
    let mut source = transaction(other_key.clone(), "subject", Vec::new());
    let mut faulty = FaultyBroker(source.redeem(&other_key, NOW));
    assert_eq!(invoke(&key, &mut faulty)["outcome"], "invalid");

    let evidence = verified(key.clone(), ISSUER, NOW + 100, "subject", Vec::new());
    let mut source = Transaction::new(key.clone(), NOW - 1, NOW + 1, evidence);
    let mut faulty = FaultyBroker(source.redeem(&key, NOW));
    assert_eq!(
        invoke_with(&key, true, true, NOW + 1, &mut faulty)["outcome"],
        "invalid"
    );
}

#[test]
fn rejects_invalid_claims_and_group_overflow_without_returning_partial_identity() {
    let key = key();
    for (subject, groups) in [
        ("", Vec::new()),
        ("subject with spaces", Vec::new()),
        ("ü", Vec::new()),
        ("subject", vec!["a\u{85}b".into()]),
        ("subject", vec!["a\u{1f}b".into()]),
        ("subject", vec![String::new()]),
        ("subject", vec!["界".repeat(256)]),
        ("subject", vec!["😀".repeat(128)]),
        ("subject", vec!["repeat".into(); 129]),
        (
            "subject",
            (0..65).map(|index| format!("group-{index}")).collect(),
        ),
    ] {
        let mut broker = FixtureBroker {
            transaction: Some(transaction(key.clone(), subject, groups)),
            ..FixtureBroker::default()
        };
        assert_eq!(
            invoke(&key, &mut broker),
            json!({"outcome": "invalid", "transactionId": "transaction-1"})
        );
    }
}

#[test]
fn unavailable_calls_never_return_claims_or_resurrect_consumed_evidence() {
    let key = key();
    let mut broker = FixtureBroker {
        transaction: Some(transaction(key.clone(), "subject", Vec::new())),
        unavailable: true,
        ..FixtureBroker::default()
    };
    let unavailable = json!({"outcome": "unavailable", "transactionId": "transaction-1"});
    assert_eq!(invoke(&key, &mut broker), unavailable);

    broker.unavailable = false;
    broker.lose_reply = true;
    assert_eq!(invoke(&key, &mut broker), unavailable);

    broker.lose_reply = false;
    assert_eq!(invoke(&key, &mut broker)["outcome"], "invalid");
}

#[test]
fn the_payload_cannot_choose_another_valid_login_at_the_same_provider() {
    let approved = key();
    let other = TransactionKey {
        id: id("different-login"),
        binding: approved.binding.clone(),
    };
    let mut broker = FixtureBroker {
        transaction: Some(transaction(other.clone(), "another-user", vec![])),
        ..FixtureBroker::default()
    };
    let response = resolve(
        Request {
            transaction_id: other.id.clone(),
        },
        Invocation {
            transaction: &approved,
            active: true,
            provider_granted: true,
        },
        NOW,
        &mut broker,
    );
    assert_eq!(
        serde_json::to_value(response).unwrap(),
        json!({"outcome":"invalid","transactionId":"different-login"})
    );
    assert_eq!(broker.calls, 0);
    assert_eq!(invoke(&other, &mut broker)["outcome"], "verified");
}
