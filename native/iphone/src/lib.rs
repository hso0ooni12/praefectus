//! Reference phone host bridge. The Swift host owns approval and the signing key.
uniffi_macros::setup_scaffolding!();
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use praefectus::{
    Action, ActionRequest, AuthorityGrant, CancellationToken, Ed25519AuthorityVerifier, Engine,
    Executor, InteractionMode, PROTOCOL_VERSION, SafetyClass, SignedAuthority, TargetRef,
    VerificationPolicy, canonical_authority_bytes, normalized_action_hash,
};
use praefectus_phone::{
    DeveloperImage, IphoneConfig, IphoneExecutor, IphonePairing, PairingUpdate,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

struct Host {
    executor: IphoneExecutor,
    engine: Engine<IphoneExecutor>,
    screenshot: PathBuf,
    session_id: String,
}
static HOST: Mutex<Option<Host>> = Mutex::new(None);
static PAIRING: Mutex<Option<IphonePairing>> = Mutex::new(None);
static IMAGE: Mutex<Option<(Uuid, DeveloperImage)>> = Mutex::new(None);
static CANCELLATION: OnceLock<Mutex<CancellationToken>> = OnceLock::new();
static STAGE: AtomicU8 = AtomicU8::new(0);

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    ValidatePairing {
        pairing_plist: String,
    },
    PrepareImage {
        port: u16,
        pairing_plist: String,
        restore: Option<PathBuf>,
    },
    InstallImage {
        identifier: String,
        ticket: String,
    },
    StartPairing,
    StartLocalPairing {
        port: u16,
    },
    SubmitLocalPairingPin {
        identifier: String,
        pin: String,
    },
    PollPairing {
        identifier: String,
    },
    CancelPairing {
        identifier: String,
    },
    Connect {
        port: u16,
        pairing_plist: String,
        public_key: String,
        directory: PathBuf,
        #[serde(default)]
        allow_dynamic_input: bool,
    },
    Disconnect,
    Displays,
    Observe {
        display: Option<(String, i64)>,
        live_video: Option<bool>,
    },
    Discover,
    LaunchCatalog,
    Prepare {
        action: Action,
        target: TargetRef,
        not_after_ms: i64,
    },
    Execute {
        request: Box<ActionRequest>,
    },
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn prepare(
    action: Action,
    target: TargetRef,
    session_id: &str,
    not_after_ms: i64,
) -> Result<Value, ()> {
    let deadline = (now() + 15_000).min(not_after_ms);
    if deadline <= now() {
        return Err(());
    }
    let operation_id = Uuid::new_v4().to_string();
    let mut request = ActionRequest {
        protocol_version: PROTOCOL_VERSION,
        action_version: PROTOCOL_VERSION,
        target_version: PROTOCOL_VERSION,
        verification_version: PROTOCOL_VERSION,
        operation_id: operation_id.clone(),
        subject: "phone-owner".into(),
        session_id: session_id.into(),
        authority: SignedAuthority {
            grant: AuthorityGrant {
                protocol_version: PROTOCOL_VERSION,
                issuer: "phone-host".into(),
                key_id: "owner".into(),
                operation_id,
                subject: "phone-owner".into(),
                session_id: session_id.into(),
                risk: SafetyClass::External,
                expires_at_ms: deadline,
                policy_generation: "1".into(),
                action_hash: String::new(),
            },
            signature: String::new(),
        },
        action,
        target,
        interaction_mode: InteractionMode::Interactive,
        deadline_at_ms: deadline,
        verification: VerificationPolicy::None,
        safety: SafetyClass::External,
    };
    request.authority.grant.action_hash = normalized_action_hash(&request).map_err(|_| ())?;
    let bytes = canonical_authority_bytes(&request.authority.grant).map_err(|_| ())?;
    Ok(json!({ "request": request, "signing_bytes": hex::encode(bytes) }))
}

fn call(command: Command) -> Result<Value, ()> {
    // Validation must not acquire operation locks, reset cancellation or contact a device.
    if let Command::ValidatePairing { pairing_plist } = &command {
        IphoneConfig::on_phone(49152, pairing_plist.as_bytes()).map_err(|_| ())?;
        return Ok(json!({}));
    }
    let mut host = HOST.lock().map_err(|_| ())?;
    let token = CANCELLATION
        .get_or_init(Mutex::default)
        .lock()
        .map_err(|_| ())?
        .clone();
    match command {
        Command::ValidatePairing { .. } => {
            unreachable!("validation returns before operation locks")
        }
        Command::PrepareImage {
            port,
            pairing_plist,
            restore,
        } => {
            let mut slot = IMAGE.lock().map_err(|_| ())?;
            if host.is_some()
                || slot.is_some()
                || token.is_cancelled()
                || restore.as_ref().is_some_and(|path| !path.is_absolute())
                || PAIRING.lock().map_err(|_| ())?.is_some()
            {
                return Err(());
            }
            let config = IphoneConfig::on_phone(port, pairing_plist.as_bytes()).map_err(|_| ())?;
            let Some(restore) = restore else {
                let installed = DeveloperImage::is_installed(config, &token).map_err(|_| ())?;
                return Ok(json!({"installed":installed}));
            };
            let Some((image, xml)) =
                DeveloperImage::prepare(config, &restore, &token).map_err(|_| ())?
            else {
                return Ok(json!({"installed":true}));
            };
            let identifier = Uuid::new_v4();
            *slot = Some((identifier, image));
            Ok(json!({"identifier":identifier.to_string(),"request":hex::encode(xml)}))
        }
        Command::InstallImage { identifier, ticket } => {
            let id = Uuid::parse_str(&identifier).map_err(|_| ())?;
            let (_, image) = IMAGE
                .lock()
                .map_err(|_| ())?
                .take_if(|(pending, _)| *pending == id)
                .ok_or(())?;
            let ticket = hex::decode(ticket).map_err(|_| ())?;
            if ticket.is_empty() || ticket.len() > 65536 {
                return Err(());
            }
            image.install(ticket, &token).map_err(|_| ())?;
            Ok(json!({"installed":true}))
        }
        Command::StartPairing => {
            let mut slot = PAIRING.lock().map_err(|_| ())?;
            if host.is_some() || slot.is_some() || IMAGE.lock().map_err(|_| ())?.is_some() {
                return Err(());
            }
            let pairing = IphonePairing::start().map_err(|_| ())?;
            let txt: std::collections::BTreeMap<_, _> =
                pairing.txt.iter().map(|(k, v)| (k, v)).collect();
            let data = json!({"identifier":pairing.identifier,"port":pairing.port,"txt":txt});
            *slot = Some(pairing);
            Ok(data)
        }
        Command::StartLocalPairing { port } => {
            let mut slot = PAIRING.lock().map_err(|_| ())?;
            if host.is_some() || slot.is_some() || IMAGE.lock().map_err(|_| ())?.is_some() {
                return Err(());
            }
            let pairing = IphonePairing::start_local(port).map_err(|_| ())?;
            let data = json!({"identifier":pairing.identifier,"port":pairing.port});
            *slot = Some(pairing);
            Ok(data)
        }
        Command::SubmitLocalPairingPin { identifier, pin } => {
            let mut slot = PAIRING.lock().map_err(|_| ())?;
            slot.as_mut()
                .filter(|attempt| attempt.identifier == identifier)
                .ok_or(())?
                .submit_pin(pin)
                .map_err(|_| ())?;
            Ok(json!({}))
        }
        Command::CancelPairing { identifier } => {
            let mut slot = PAIRING.lock().map_err(|_| ())?;
            if slot
                .as_ref()
                .is_some_and(|attempt| attempt.identifier == identifier)
            {
                *slot = None;
            }
            Ok(json!({}))
        }
        Command::PollPairing { identifier } => {
            let mut slot = PAIRING.lock().map_err(|_| ())?;
            let attempt = slot
                .as_ref()
                .filter(|attempt| attempt.identifier == identifier)
                .ok_or(())?;
            match attempt.poll() {
                Ok(None) => Ok(json!({})),
                Ok(Some(PairingUpdate::Connected)) => Ok(json!({"connected":true})),
                Ok(Some(PairingUpdate::HandshakeAccepted)) => Ok(json!({"handshake":true})),
                Ok(Some(PairingUpdate::Code(pin))) => Ok(json!({"pin":pin})),
                Ok(Some(PairingUpdate::PinRequired)) => Ok(json!({"pin_required":true})),
                Ok(Some(PairingUpdate::TimedOut)) => {
                    *slot = None;
                    Ok(json!({"expired":true}))
                }
                Ok(Some(PairingUpdate::Rejected(rejection))) => {
                    *slot = None;
                    Ok(json!({"rejection":rejection}))
                }
                Ok(Some(PairingUpdate::Failed { stage, reason })) => {
                    *slot = None;
                    Ok(json!({"failure":{"stage":stage,"reason":reason}}))
                }
                Ok(Some(PairingUpdate::Paired(bytes))) => {
                    *slot = None;
                    Ok(json!({"record":hex::encode(bytes)}))
                }
                Err(_) => {
                    *slot = None;
                    Err(())
                }
            }
        }
        Command::Connect {
            port,
            pairing_plist,
            public_key,
            directory,
            allow_dynamic_input,
        } => {
            // A reconnect discards all old observations and the previous session.
            *IMAGE.lock().map_err(|_| ())? = None;
            *PAIRING.lock().map_err(|_| ())? = None;
            *host = None;
            if !directory.is_absolute() || !directory.is_dir() {
                return Err(());
            }
            let key: [u8; 32] = hex::decode(public_key)
                .map_err(|_| ())?
                .try_into()
                .map_err(|_| ())?;
            let key = VerifyingKey::from_bytes(&key).map_err(|_| ())?;
            let verifier = Ed25519AuthorityVerifier::new([(
                "phone-host".into(),
                "owner".into(),
                "1".into(),
                key,
            )])
            .map_err(|_| ())?;
            let mut config =
                IphoneConfig::on_phone(port, pairing_plist.as_bytes()).map_err(|_| ())?;
            if allow_dynamic_input {
                config = config.allow_dynamic_input();
            }
            let executor = IphoneExecutor::connect_cancellable(config, &token, |stage| {
                STAGE.store(stage as u8, Ordering::Relaxed);
            })
            .map_err(|_| ())?;
            let session = serde_json::to_value(executor.session()).map_err(|_| ())?;
            let engine = Engine::new(
                executor.clone(),
                directory.join("operations.jsonl"),
                verifier,
            );
            *host = Some(Host {
                executor,
                engine,
                screenshot: directory.join("screen.png"),
                session_id: Uuid::new_v4().to_string(),
            });
            STAGE.store(7, Ordering::Relaxed);
            Ok(session)
        }
        Command::Disconnect => {
            *IMAGE.lock().map_err(|_| ())? = None;
            *host = None;
            STAGE.store(0, Ordering::Relaxed);
            Ok(json!({}))
        }
        command => {
            let host = host.as_ref().ok_or(())?;
            if token.is_cancelled() && !matches!(command, Command::Execute { .. }) {
                return Err(());
            }
            match command {
                Command::Displays => Ok(
                    json!({"displays":host.executor.integrated_displays(&token, now() + 1500).map_err(|_| ())?}),
                ),
                Command::Observe {
                    display,
                    live_video,
                } => {
                    let (bytes, mut result) = if let Some(video) = live_video {
                        let frame = host
                            .executor
                            .observe_live_with_status(display, video, &token, now() + 15_000)
                            .map_err(|_| ())?;
                        let mut result = serde_json::to_value(frame.coordinates).map_err(|_| ())?;
                        result["controls"] = frame.controls;
                        result["ax_status"] = json!(frame.ax_status);
                        (frame.bytes, result)
                    } else {
                        let screen = host
                            .executor
                            .observe_display(display, &token, now() + 15_000)
                            .map_err(|_| ())?;
                        (
                            screen.png().to_vec(),
                            serde_json::to_value(screen.coordinates()).map_err(|_| ())?,
                        )
                    };
                    let mut options = std::fs::OpenOptions::new();
                    options.write(true).create(true).truncate(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    // The directory is app-private and not a model parameter.
                    let mut file = options.open(&host.screenshot).map_err(|_| ())?;
                    file.write_all(&bytes).map_err(|_| ())?;
                    if live_video.is_some() {
                        result["video"] = json!(bytes.starts_with(&[0xff, 0xd8]));
                    }
                    Ok(result)
                }
                Command::Discover => Ok(json!({ "session": host.executor.session(),
                    "capabilities": host.executor.capabilities().map_err(|_| ())?,
                    "applications": host.executor.applications(&token, now() + 15_000).map_err(|_| ())? })),
                Command::LaunchCatalog => Ok(json!({
                    "applications": host.executor.launch_catalog(&token, now() + 5_000).map_err(|_| ())?
                })),
                Command::Prepare {
                    action,
                    target,
                    not_after_ms,
                } => prepare(action, target, &host.session_id, not_after_ms),
                Command::Execute { request } => {
                    if request.session_id != host.session_id {
                        return Err(());
                    }
                    serde_json::to_value(host.engine.execute(&request, &token).map_err(|_| ())?)
                        .map_err(|_| ())
                }
                _ => Err(()),
            }
        }
    }
}

#[uniffi_macros::export]
pub fn phone_call(input: Vec<u8>) -> Vec<u8> {
    let result = std::panic::catch_unwind(|| {
        if input.len() > 256 * 1024 {
            return Err(());
        }
        let command = serde_json::from_slice(&input).map_err(|_| ())?;
        // Both tunnel setup and screen capture overflow the iOS dispatch worker's stack.
        std::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || call(command))
            .map_err(|_| ())?
            .join()
            .map_err(|_| ())?
    });
    let envelope = match result {
        Ok(Ok(data)) => json!({"ok":true,"data":data}),
        _ => {
            json!({"ok":false,"error":"iPhone operation unavailable; reconnect after transport failure"})
        }
    };
    envelope.to_string().into_bytes()
}

#[uniffi_macros::export]
pub fn phone_cancel() {
    if let Ok(token) = CANCELLATION.get_or_init(Mutex::default).lock() {
        token.cancel();
    }
}

/// Start a new host operation only after the previous operation has returned.
#[uniffi_macros::export]
pub fn phone_begin() {
    STAGE.store(0, Ordering::Relaxed);
    if let Ok(mut token) = CANCELLATION.get_or_init(Mutex::default).lock() {
        *token = CancellationToken::default();
    }
}

/// Progress only; polling must not wait on the host lock held during connect.
#[uniffi_macros::export]
pub fn phone_stage() -> u8 {
    STAGE.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Serialize tests that inspect or mutate process-global operation state.
    static OPERATION_STATE: Mutex<()> = Mutex::new(());

    fn pairing_fixture() -> String {
        use praefectus_phone::iphone_transport::{PeerIdentity, RpPairingFile};
        let mut record = RpPairingFile::generate("config-test");
        record.peer_identity = Some(PeerIdentity {
            identifier: b"usb-pinned-device".to_vec(),
            public_key: SigningKey::from_bytes(&[31; 32]).verifying_key(),
        });
        String::from_utf8(record.to_bytes()).unwrap()
    }

    fn replace_pairing_field(xml: &str, key: &str, value: &str) -> String {
        let key_end =
            xml.find(&format!("<key>{key}</key>")).unwrap() + format!("<key>{key}</key>").len();
        let start = key_end + xml[key_end..].find('<').unwrap();
        let end = start + xml[start..].find("</data>").unwrap() + "</data>".len();
        format!("{}{value}{}", &xml[..start], &xml[end..])
    }

    fn validate_pairing(xml: &str) -> Value {
        serde_json::from_slice(&phone_call(
            json!({"command":"validate_pairing", "pairing_plist":xml})
                .to_string()
                .into_bytes(),
        ))
        .unwrap()
    }

    #[test]
    fn pairing_validation_accepts_fixture_without_host_or_device_effects() {
        let _state = OPERATION_STATE.lock().unwrap();
        // Holding every operation lock proves validation cannot enter any host/device path.
        let host = HOST.lock().unwrap();
        let pairing = PAIRING.lock().unwrap();
        let image = IMAGE.lock().unwrap();
        let token = CANCELLATION.get_or_init(Mutex::default).lock().unwrap();
        let cancelled = token.is_cancelled();
        let stage = phone_stage();
        let response = validate_pairing(&pairing_fixture());
        assert_eq!(response, json!({"ok":true,"data":{}}));
        assert_eq!(validate_pairing("not a plist")["ok"], false);
        assert!(host.is_none() && pairing.is_none() && image.is_none());
        assert_eq!(token.is_cancelled(), cancelled);
        assert_eq!(phone_stage(), stage);
    }

    #[test]
    fn pairing_validation_rejects_malformed_weak_and_mismatched_keys() {
        let fixture = pairing_fixture();
        for (key, value) in [
            ("peer_identifier", "<integer>1</integer>"),
            ("peer_public_key", "<true/>"),
            ("peer_public_key", "<data>AA==</data>"),
            (
                "peer_public_key",
                "<data>AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</data>",
            ),
            (
                "public_key",
                "<data>AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</data>",
            ),
        ] {
            assert_eq!(
                validate_pairing(&replace_pairing_field(&fixture, key, value))["ok"],
                false
            );
        }
        assert_eq!(validate_pairing("not a plist")["ok"], false);
        let record =
            praefectus_phone::iphone_transport::RpPairingFile::from_bytes(fixture.as_bytes())
                .unwrap();
        let mut mismatched = record.clone();
        mismatched.e_public_key = SigningKey::from_bytes(&[42; 32]).verifying_key();
        let mut self_peer = record.clone();
        self_peer.peer_identity.as_mut().unwrap().public_key = record.e_public_key;
        let mut missing_peer = record;
        missing_peer.peer_identity = None;
        for invalid in [mismatched, self_peer, missing_peer] {
            assert_eq!(
                validate_pairing(&String::from_utf8(invalid.to_bytes()).unwrap())["ok"],
                false
            );
        }
    }

    #[test]
    fn pairing_validation_checks_exact_final_xml_size() {
        let fixture = pairing_fixture();
        let at_limit = format!("{}{}", fixture, " ".repeat(65536 - fixture.len()));
        assert_eq!(validate_pairing(&at_limit)["ok"], true);
        assert_eq!(validate_pairing(&(at_limit + " "))["ok"], false);
    }

    #[test]
    fn stop_cancels_in_flight_work_without_reviving_it_on_restart() {
        let _state = OPERATION_STATE.lock().unwrap();
        phone_begin();
        let token = CANCELLATION.get().unwrap().lock().unwrap().clone();
        assert!(!token.is_cancelled());
        phone_cancel();
        assert!(token.is_cancelled());
        phone_begin();
        assert!(token.is_cancelled());
        assert!(!CANCELLATION.get().unwrap().lock().unwrap().is_cancelled());
        assert_eq!(phone_stage(), 0);
    }

    #[test]
    fn local_pairing_commands_cannot_select_a_network_address() {
        assert!(
            serde_json::from_value::<Command>(json!({
                "command":"start_local_pairing", "port":49152
            }))
            .is_ok()
        );
        for field in ["host", "address", "endpoint", "pairing_plist"] {
            let mut command = json!({"command":"start_local_pairing", "port":49152});
            command[field] = json!("192.0.2.1");
            assert!(serde_json::from_value::<Command>(command).is_err());
        }
        assert!(
            serde_json::from_value::<Command>(json!({
                "command":"submit_local_pairing_pin", "identifier":"attempt", "pin":"012345"
            }))
            .is_ok()
        );
        assert!(
            serde_json::from_value::<Command>(json!({
                "command":"submit_local_pairing_pin", "identifier":"attempt", "pin":123456
            }))
            .is_err()
        );
    }

    #[test]
    fn pairing_cancellation_only_applies_to_the_originating_attempt() {
        let _state = OPERATION_STATE.lock().unwrap();
        let first = call(Command::StartPairing).unwrap();
        let identifier = first["identifier"].as_str().unwrap().to_owned();
        assert!(call(Command::StartPairing).is_err());
        assert!(call(Command::StartLocalPairing { port: 49152 }).is_err());
        assert!(
            call(Command::SubmitLocalPairingPin {
                identifier: "stale-attempt".into(),
                pin: "123456".into(),
            })
            .is_err()
        );
        assert!(
            call(Command::SubmitLocalPairingPin {
                identifier: identifier.clone(),
                pin: "123456".into(),
            })
            .is_err()
        );
        call(Command::CancelPairing {
            identifier: identifier.clone(),
        })
        .unwrap();
        let second = call(Command::StartPairing).unwrap();
        call(Command::CancelPairing {
            identifier: identifier.clone(),
        })
        .unwrap();
        assert!(call(Command::PollPairing { identifier }).is_err());
        let identifier = second["identifier"].as_str().unwrap().to_owned();
        assert_eq!(
            call(Command::PollPairing {
                identifier: identifier.clone()
            })
            .unwrap(),
            json!({})
        );
        call(Command::CancelPairing { identifier }).unwrap();
    }
    use ed25519_dalek::{Signer, SigningKey};
    use praefectus::AuthorityVerifier;

    #[test]
    fn existing_hosts_keep_strict_input_and_default_display() {
        let connect = json!({"command":"connect", "port":49152, "pairing_plist":"", "public_key":"", "directory":"/"});
        assert!(matches!(
            serde_json::from_value(connect),
            Ok(Command::Connect {
                allow_dynamic_input: false,
                ..
            })
        ));
        assert!(matches!(
            serde_json::from_str(r#"{"command":"observe"}"#),
            Ok(Command::Observe {
                display: None,
                live_video: None
            })
        ));
        assert!(matches!(
            serde_json::from_str(r#"{"command":"launch_catalog"}"#),
            Ok(Command::LaunchCatalog)
        ));
    }

    #[test]
    fn phone_host_signs_exact_proposal_without_giving_rust_a_private_key() {
        let prepared = prepare(
            Action::Press {
                key: "home".into(),
                count: 1,
                delay_ms: None,
            },
            TargetRef::Coordinates {
                x: 75,
                y: 450,
                display_id: "iphone-primary".into(),
                display_geometry_hash: "a".repeat(64),
                snapshot_id: "b".repeat(64),
                snapshot_content_hash: "c".repeat(64),
            },
            "test-session",
            now() + 60_000,
        )
        .unwrap();
        let mut request: ActionRequest =
            serde_json::from_value(prepared["request"].clone()).unwrap();
        let key = SigningKey::from_bytes(&[42; 32]);
        let bytes = hex::decode(prepared["signing_bytes"].as_str().unwrap()).unwrap();
        request.authority.signature = hex::encode(key.sign(&bytes).to_bytes());
        let verifier = Ed25519AuthorityVerifier::new([(
            "phone-host".into(),
            "owner".into(),
            "1".into(),
            key.verifying_key(),
        )])
        .unwrap();
        assert!(
            verifier
                .verify(&request, &normalized_action_hash(&request).unwrap())
                .is_ok()
        );
        request.action = Action::Press {
            key: "return".into(),
            count: 1,
            delay_ms: None,
        };
        assert!(
            verifier
                .verify(&request, &normalized_action_hash(&request).unwrap())
                .is_err()
        );
    }

    #[test]
    fn session_lease_bounds_every_signed_grant_and_refuses_expired_leases() {
        let action = Action::Application {
            operation: praefectus::ApplicationOperation::Launch,
            name: "com.example.app".into(),
        };
        let lease = now() + 5_000;
        let prepared = prepare(action.clone(), TargetRef::None, "current-session", lease).unwrap();
        let request: ActionRequest = serde_json::from_value(prepared["request"].clone()).unwrap();
        assert_eq!(request.deadline_at_ms, lease);
        assert_eq!(request.authority.grant.expires_at_ms, lease);
        assert_eq!(request.session_id, "current-session");
        assert_eq!(request.authority.grant.session_id, "current-session");
        assert!(prepare(action, TargetRef::None, "current-session", now() - 1).is_err());
    }

    #[test]
    fn command_schema_refuses_model_supplied_authority_configuration() {
        let mut command = json!({"command":"prepare", "action":{"kind":"invoke"},
            "target":{"kind":"none"}, "not_after_ms": now() + 60_000});
        assert!(serde_json::from_value::<Command>(command.clone()).is_ok());
        command["public_key"] = json!("attacker");
        assert!(serde_json::from_value::<Command>(command).is_err());
        for input in [vec![], vec![0; 256 * 1024 + 1], b"{}\0".to_vec()] {
            let value: Value = serde_json::from_slice(&phone_call(input)).unwrap();
            assert_eq!(value["ok"], false);
        }
    }
}
