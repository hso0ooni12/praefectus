//! A host signs one scroll against an in-memory list. No desktop or device is used.
use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use praefectus::semantic::SemanticTargetRef;
use praefectus::{
    AckState, Action, ActionCapability, ActionRequest, AuthorityGrant, BackgroundSupport,
    CancellationToken, Capabilities, DeliveryRoute, Direction, DispatchError, DispatchReceipt,
    Ed25519AuthorityVerifier, Effect, EffectKnowledge, Engine, Evidence, Executor, FailureCode,
    InteractionMode, Observation, PROTOCOL_VERSION, ProtocolError, ResolvedTarget, SafetyClass,
    SessionIsolation, SignedAuthority, TargetRef, Terminal, VerificationPolicy,
    canonical_authority_bytes, check_protocol_boundary, normalized_action_hash, now_ms,
};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Demo only: a real host keeps its signing key and approval policy outside the agent.
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| "key generation failed")?;
    let key = SigningKey::from_bytes(&seed);
    let grant = AuthorityGrant {
        protocol_version: PROTOCOL_VERSION,
        issuer: "demo-host".into(),
        key_id: "ephemeral".into(),
        policy_generation: "demo-v1".into(),
        operation_id: "scroll-1".into(),
        subject: "demo-user".into(),
        session_id: "demo-session".into(),
        risk: SafetyClass::Reversible,
        expires_at_ms: now_ms() + 30_000,
        action_hash: String::new(),
    };
    let verifier = Ed25519AuthorityVerifier::new([(
        grant.issuer.clone(),
        grant.key_id.clone(),
        grant.policy_generation.clone(),
        key.verifying_key(),
    )])?;
    let mut request = ActionRequest {
        protocol_version: PROTOCOL_VERSION,
        action_version: PROTOCOL_VERSION,
        target_version: PROTOCOL_VERSION,
        verification_version: PROTOCOL_VERSION,
        operation_id: grant.operation_id.clone(),
        subject: grant.subject.clone(),
        session_id: grant.session_id.clone(),
        safety: grant.risk,
        deadline_at_ms: grant.expires_at_ms,
        authority: SignedAuthority {
            grant,
            signature: String::new(),
        },
        interaction_mode: InteractionMode::Interactive,
        action: Action::Scroll {
            direction: Direction::Down,
            amount: 1,
        },
        target: TargetRef::Element {
            target: SemanticTargetRef {
                observation_id: "0".repeat(64),
                generation: 1,
                provenance_hash: "1".repeat(64),
                element_id: "2".repeat(64),
                fingerprint_hash: "3".repeat(64),
            },
        },
        verification: VerificationPolicy::TargetState {
            expected: json!({"row": 1}),
        },
    };
    request.authority.grant.action_hash = normalized_action_hash(&request)?;
    request.authority.signature = hex::encode(
        key.sign(&canonical_authority_bytes(&request.authority.grant)?)
            .to_bytes(),
    );

    let directory = tempfile::tempdir()?;
    let engine = Engine::new(
        FakeList::default(),
        directory.path().join("state").join("ledger.jsonl"),
        verifier,
    );
    let report = engine.execute(&request, &CancellationToken::default())?;
    check_outcome(report.terminal())?;

    // If the reply was lost, look up the same operation instead of dispatching again.
    let status = engine
        .status(&request.operation_id)?
        .filter(|ack| ack.action_hash == request.authority.grant.action_hash)
        .ok_or("no matching claim; stop and reconcile")?;
    check_outcome(match &status.state {
        AckState::Terminal { terminal } => Some(terminal),
        _ => None,
    })?;
    println!("{}: verified, confirmed by status", request.operation_id);
    Ok(())
}

fn check_outcome(outcome: Option<&Terminal>) -> Result<(), &'static str> {
    match outcome {
        Some(Terminal::Succeeded { receipt }) if receipt.effect == Effect::Verified => Ok(()),
        Some(Terminal::OutcomeUnknown { .. }) | None => Err("stop and reconcile; do not replay"),
        _ => Err("no verified effect; stop"),
    }
}

#[derive(Default)]
struct FakeList(AtomicUsize);

impl Executor for FakeList {
    fn session_isolation(&self) -> SessionIsolation {
        SessionIsolation::HostIsolated
    }

    fn capabilities(&self) -> Result<Capabilities, ProtocolError> {
        Ok(Capabilities {
            platform: "demo".into(),
            backend: "fake-list".into(),
            session_isolation: self.session_isolation(),
            supported_actions: vec!["scroll".into()],
            action_capabilities: vec![ActionCapability {
                action: "scroll".into(),
                delivery_route: DeliveryRoute::TargetAddressed,
                background_support: BackgroundSupport::Guarded,
            }],
            permissions: Default::default(),
            display_geometry_hash: "list".into(),
        })
    }

    fn observe(&self, _: &TargetRef) -> Result<Observation, ProtocolError> {
        let row = self.0.load(Ordering::Relaxed);
        Ok(Observation {
            evidence: Evidence {
                observation_hash: format!("row-{row}"),
                target_fingerprint_hash: Some("3".repeat(64)),
                display_geometry_hash: "list".into(),
                observed_at_ms: now_ms(),
            },
            element: None,
            state: json!({"row": row}),
        })
    }

    fn resolve(&self, _: &TargetRef) -> Result<ResolvedTarget, ProtocolError> {
        Ok(ResolvedTarget::None)
    }

    fn dispatch(
        &self,
        action: &Action,
        _: &ResolvedTarget,
        _: &VerificationPolicy,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<DispatchReceipt, DispatchError> {
        if !matches!(
            action,
            Action::Scroll {
                direction: Direction::Down,
                amount: 1
            }
        ) {
            return Err(DispatchError {
                message: "this example only scrolls down one row".into(),
                effect: EffectKnowledge::NoEffect,
                code: FailureCode::Unsupported,
            });
        }
        check_protocol_boundary(cancellation, deadline).map_err(|_| DispatchError {
            message: "cancelled or expired before scrolling".into(),
            effect: EffectKnowledge::NoEffect,
            code: FailureCode::DispatchFailed,
        })?;
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(DispatchReceipt {
            backend: "fake-list".into(),
            fallback_chain: vec![],
        })
    }
}
