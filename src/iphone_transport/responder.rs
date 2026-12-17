//! iOS 27 device-initiated Pair-Setup. Adapted from jkcoxson/idevice
//! idevice/src/remote_pairing/responder.rs at 49e95846aede47a819177fcd51fcfbf92f1087a1.
//! Copyright 2026 Jackson Coxson, MIT (see LICENSE.txt).

use super::{
    RpPairingFile, RpPairingSocket, RpPairingSocketProvider, compute_auth_tag,
    errors::RemotePairingError,
    opack, peer_device,
    tlv::{self, PairingDataComponentType as T, TLV8Entry},
    verify,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use idevice::IdeviceError;
use idevice_srp::{client::SrpClient, groups::G_3072, server::SrpServer};
use plist_macro::plist;
use rand::RngExt as _;
use serde_json::{Value, json};
use sha2::Sha512;
use tokio::net::TcpStream;

const USERNAME: &[u8] = b"Pair-Setup";
const VERSION: u8 = 26;
type Socket = RpPairingSocket<TcpStream>;

#[derive(Clone)]
pub(crate) struct PairableHostInfo {
    name: String,
    model: String,
    alt_irk: [u8; 16],
}

impl PairableHostInfo {
    pub(crate) fn generate(name: String, model: String) -> Self {
        Self {
            name,
            model,
            alt_irk: rand::random(),
        }
    }

    pub(crate) fn mdns_txt_records(&self, identifier: &str) -> Vec<(String, String)> {
        vec![
            ("name".into(), self.name.clone()),
            ("identifier".into(), identifier.into()),
            (
                "authTag".into(),
                B64.encode(compute_auth_tag(&self.alt_irk, identifier)),
            ),
            ("model".into(), self.model.clone()),
            ("flags".into(), "1".into()),
            ("ver".into(), VERSION.to_string()),
            ("minVer".into(), "17".into()),
        ]
    }
}

fn rejected() -> IdeviceError {
    RemotePairingError::SrpAuthFailed.into()
}

fn entry(tlv_type: T, data: impl Into<Vec<u8>>) -> TLV8Entry {
    TLV8Entry {
        tlv_type,
        data: data.into(),
    }
}

async fn receive(socket: &mut Socket, sequence: usize) -> Result<Value, IdeviceError> {
    let mut frame = socket.recv_frame().await?;
    if frame["originatedBy"] != "host" || frame["sequenceNumber"] != sequence {
        return Err(rejected());
    }
    frame
        .pointer_mut("/message/plain/_0")
        .map(Value::take)
        .ok_or_else(rejected)
}

async fn handshake(socket: &mut Socket, info: &PairableHostInfo) -> Result<(), IdeviceError> {
    let request = receive(socket, 0).await?;
    let hello = &request["request"]["_0"]["handshake"]["_0"];
    if !hello.is_object()
        || hello.get("hostOptions").is_some_and(|options| {
            !options.is_object() || options.get("attemptPairVerify").is_some_and(|v| v != false)
        })
        || hello
            .get("wireProtocolVersion")
            .is_some_and(|v| !matches!(v.as_u64(), Some(17..=255)))
    {
        return Err(rejected());
    }
    socket.send_plain(json!({"response": {"forRequestIdentifier": 0, "_1": {"handshake": {"_0": {
        "wireProtocolVersion": VERSION, "minimumSupportedWireProtocolVersion": 8,
        "deviceOptions": {
            "allowsPairSetup": true, "allowsPinlessPairing": false,
            "allowsIncomingTunnelConnections": false, "allowsUpgradeOfLockdownPairings": false,
            "allowsSharingSensitiveInfo": false
        },
        "peerDeviceInfo": {"udid": "", "identifier": "", "deviceKVSIncludesSensitiveInfo": false,
                           "name": info.name, "model": info.model}
    }}}}}), 0).await
}

// Only a full-sized fragment may be continued. The existing initiator also
// splits at 254 bytes, one byte below the TLV8 limit.
fn decode(bytes: &[u8]) -> Result<Vec<TLV8Entry>, IdeviceError> {
    let entries = tlv::deserialize_tlv8(bytes)?;
    let mut seen = [false; 256];
    let mut continuation = None;
    for field in &entries {
        let kind = field.tlv_type;
        if field.data.is_empty()
            || matches!(kind, T::ErrorResponse | T::Separator)
            || (seen[kind as usize] && continuation != Some(kind))
        {
            return Err(rejected());
        }
        seen[kind as usize] = true;
        continuation = (field.data.len() >= 254
            && matches!(kind, T::PublicKey | T::EncryptedData | T::Info))
        .then_some(kind);
    }
    Ok(entries)
}

async fn receive_setup(socket: &mut Socket, state: u8) -> Result<Vec<TLV8Entry>, IdeviceError> {
    let message = receive(socket, usize::from(state.div_ceil(2))).await?;
    let event = &message["event"]["_0"];
    let setup = &event["pairingData"]["_0"];
    if event.get("pairingRejectedWithError").is_some()
        || setup["kind"] != "setupManualPairing"
        || setup
            .get("startNewSession")
            .is_some_and(|reset| !reset.is_boolean() || (state != 1 && reset == true))
    {
        return Err(rejected());
    }
    let data = B64
        .decode(setup["data"].as_str().ok_or_else(rejected)?)
        .map_err(|_| rejected())?;
    let fields = decode(&data)?;
    verify::require_state(&fields, state)?;
    Ok(fields)
}

async fn send_setup(
    socket: &mut Socket,
    sequence: usize,
    fields: &[TLV8Entry],
) -> Result<(), IdeviceError> {
    socket
        .send_plain(
            json!({"event": {"_0": {"pairingData": {"_0": {
                "data": B64.encode(tlv::serialize_tlv8(fields)),
                "kind": "setupManualPairing", "startNewSession": false
            }}}}}),
            sequence,
        )
        .await
}

fn derive(session: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], IdeviceError> {
    let mut key = [0; 32];
    Hkdf::<Sha512>::new(Some(salt), session)
        .expand(info, &mut key)
        .map_err(|_| rejected())?;
    Ok(key)
}

/// Accept one manual setup on a fresh host record. The iPhone plays the
/// controller ("host") and the computer plays the accessory ("device").
pub(crate) async fn accept_pairing(
    stream: TcpStream,
    info: PairableHostInfo,
    record: &mut RpPairingFile,
    handshake_accepted: impl FnOnce() + Send,
    show_pin: impl FnOnce(String) + Send,
) -> Result<(), IdeviceError> {
    if record.peer_identity.is_some()
        || record.alt_irk.is_some()
        || record.identifier.is_empty()
        || record.e_private_key.verifying_key() != record.e_public_key
    {
        return Err(rejected());
    }
    let mut socket = Socket::new_device(stream);
    handshake(&mut socket, &info).await?;
    handshake_accepted();
    let m1 = receive_setup(&mut socket, 1).await?;
    if tlv::collect_component_data(&m1, T::Method) != [0] {
        return Err(rejected());
    }

    let salt: [u8; 16] = rand::random();
    let pin = format!("{:06}", rand::rng().random_range(1..1_000_000));
    let verifier =
        SrpClient::<Sha512>::new(&G_3072).compute_verifier(USERNAME, pin.as_bytes(), &salt);
    let server = SrpServer::<Sha512>::new(&G_3072);
    let (secret, public) = loop {
        let secret: [u8; 32] = rand::random();
        let public = server.compute_public_ephemeral(&secret, &verifier);
        if public.len() == 384 {
            break (secret, public);
        }
    };
    show_pin(pin);
    send_setup(
        &mut socket,
        1,
        &[
            entry(T::State, [2]),
            entry(T::Salt, salt),
            entry(T::PublicKey, public),
        ],
    )
    .await?;

    let m3 = receive_setup(&mut socket, 3).await?;
    let a = tlv::collect_component_data(&m3, T::PublicKey);
    let proof = tlv::collect_component_data(&m3, T::Proof);
    // idevice-srp pads A into a 384-byte buffer; bound it before process_reply.
    if a.len() != 384 || a >= G_3072.n.to_bytes_be() || proof.len() != 64 {
        return Err(rejected());
    }
    let session = server
        .process_reply(&secret, &verifier, &a, USERNAME, &salt)
        .map_err(|_| rejected())?;
    if session.verify_client(&proof).is_err() {
        send_setup(
            &mut socket,
            2,
            &[entry(T::State, [4]), entry(T::ErrorResponse, [2])],
        )
        .await?;
        return Err(rejected());
    }
    send_setup(
        &mut socket,
        2,
        &[entry(T::State, [4]), entry(T::Proof, session.proof())],
    )
    .await?;

    let key = session.key();
    let cipher = ChaCha20Poly1305::new(
        &derive(key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")?.into(),
    );
    let m5 = receive_setup(&mut socket, 5).await?;
    let encrypted = tlv::collect_component_data(&m5, T::EncryptedData);
    // Bound expansion of repeated OPACK scalar references in device metadata.
    if encrypted.len() > 4096 {
        return Err(rejected());
    }
    let plaintext = cipher
        .decrypt(Nonce::from_slice(b"\0\0\0\0PS-Msg05"), encrypted.as_slice())
        .map_err(|_| rejected())?;
    let fields = decode(&plaintext)?;
    let controller = derive(
        key,
        b"Pair-Setup-Controller-Sign-Salt",
        b"Pair-Setup-Controller-Sign-Info",
    )?;
    let identity = verify::verify_identity(&fields, controller)?;
    let peer = peer_device::parse_peer_device_from_tlv(&fields).map_err(|_| rejected())?;
    if peer.account_id.as_bytes() != identity.identifier
        || peer.account_id.trim().is_empty()
        || peer.account_id.chars().any(char::is_control)
    {
        return Err(rejected());
    }

    // Never release our signed identity before authenticating the controller.
    let accessory = derive(
        key,
        b"Pair-Setup-Accessory-Sign-Salt",
        b"Pair-Setup-Accessory-Sign-Info",
    )?;
    let id = record.identifier.as_bytes();
    let public = record.e_public_key.as_bytes();
    let signature = record
        .e_private_key
        .sign(&[accessory.as_slice(), id, public].concat());
    let metadata = opack::plist_to_opack(&plist!({
        "altIRK": info.alt_irk.to_vec(), "btAddr": "11:22:33:44:55:66",
        "mac": vec![0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66],
        "remotepairing_serial_number": "AAAAAAAAAAAA", "remotepairing_udid": "",
        "accountID": record.identifier.as_str(), "model": info.model.as_str(), "name": info.name.as_str()
    }));
    let response = tlv::serialize_tlv8(&[
        entry(T::Identifier, id),
        entry(T::PublicKey, public.as_slice()),
        entry(T::Signature, signature.to_bytes()),
        entry(T::Info, metadata),
    ]);
    let encrypted = cipher
        .encrypt(Nonce::from_slice(b"\0\0\0\0PS-Msg06"), response.as_slice())
        .map_err(|_| rejected())?;
    send_setup(
        &mut socket,
        3,
        &[entry(T::EncryptedData, encrypted), entry(T::State, [6])],
    )
    .await?;
    record.peer_identity = Some(identity);
    record.alt_irk = Some(peer.alt_irk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{PeerDevice, RemotePairingClient};
    use super::*;
    use tokio::{io::AsyncReadExt, net::TcpListener, sync::oneshot};

    #[derive(Clone, Copy, PartialEq)]
    enum Case {
        Valid,
        WrongSession,
        WrongAccount,
        WrongPin,
        OversizedA,
    }

    #[test]
    fn rejects_ambiguous_identity_fields_and_setup_errors() {
        for fields in [
            vec![
                entry(T::Identifier, b"a".to_vec()),
                entry(T::Identifier, b"b".to_vec()),
            ],
            vec![entry(T::Signature, [0; 32]), entry(T::Signature, [0; 32])],
            vec![entry(T::State, [1]), entry(T::ErrorResponse, [2])],
            vec![entry(T::State, [1]), entry(T::State, [])],
        ] {
            assert!(decode(&tlv::serialize_tlv8(&fields)).is_err());
        }
    }

    #[test]
    fn manual_controller_can_request_a_pin_without_a_version_or_session_reset() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            for (hello, allowed) in [
                (json!({"hostOptions":{"attemptPairVerify":false}}), true),
                (json!({"hostOptions":{},"wireProtocolVersion":26}), true),
                (json!({"hostOptions":{"attemptPairVerify":true}}), false),
                (json!({"hostOptions":{},"wireProtocolVersion":null}), false),
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut client = Socket::new(
                    TcpStream::connect(listener.local_addr().unwrap())
                        .await
                        .unwrap(),
                );
                let mut host = Socket::new_device(listener.accept().await.unwrap().0);
                let info = PairableHostInfo::generate("test".into(), "Mac17,7".into());
                client
                    .send_plain(json!({"request":{"_0":{"handshake":{"_0":hello}}}}), 0)
                    .await
                    .unwrap();
                let result = handshake(&mut host, &info).await;
                if !allowed {
                    assert!(result.is_err());
                    continue;
                }
                result.unwrap();
                let mut setup = json!({"kind":"setupManualPairing", "data":"AAEABgEB"});
                if hello.get("wireProtocolVersion").is_none() {
                    setup["startNewSession"] = json!(false);
                }
                client
                    .send_plain(json!({"event":{"_0":{"pairingData":{"_0":setup}}}}), 1)
                    .await
                    .unwrap();
                let m1 = receive_setup(&mut host, 1).await.unwrap();
                assert_eq!(tlv::collect_component_data(&m1, T::Method), [0]);
            }
        });
    }

    async fn exchange(case: Case) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (host, _) = listener.accept().await.unwrap();
        let mut client = RemotePairingClient::new(Socket::new(stream), "phone");
        let info = PairableHostInfo::generate("test".into(), "Mac17,7".into());
        let mut record = RpPairingFile::generate("host");
        let txt = info.mdns_txt_records(&record.identifier);
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let result = accept_pairing(
                host,
                info,
                &mut record,
                || {},
                |pin| {
                    assert!(tx.send(pin).is_ok());
                },
            )
            .await;
            (result, record)
        });
        let hello = client.handshake(false).await.unwrap();
        assert_eq!(
            hello.as_dictionary().unwrap()["deviceOptions"]
                .as_dictionary()
                .unwrap()["allowsPinlessPairing"]
                .as_boolean(),
            Some(false)
        );
        let pin = std::cell::Cell::new(Some(rx));
        let (salt, b, pin) = client
            .request_pair_consent(|| async { pin.take().unwrap().await.unwrap() }, false)
            .await
            .unwrap();
        assert!(pin.len() == 6 && pin != "000000" && pin.bytes().all(|b| b.is_ascii_digit()));
        let srp = SrpClient::<Sha512>::new(&G_3072);
        let private = [17; 32];
        let mut a = srp.compute_public_ephemeral(&private);
        if case == Case::OversizedA {
            a.resize(385, 1);
        }
        let pin = if case == Case::WrongPin {
            "000000"
        } else {
            &pin
        };
        let session = srp
            .process_reply(&private, USERNAME, pin.as_bytes(), &salt, &b, false)
            .unwrap();
        send_setup(
            &mut client.inner,
            2,
            &[
                entry(T::State, [3]),
                entry(T::PublicKey, a),
                entry(T::Proof, session.proof()),
            ],
        )
        .await
        .unwrap();
        if case != Case::OversizedA {
            let m4 =
                Socket::deserialize_bytes(client.receive_pairing_data().await.unwrap()).unwrap();
            let fields = tlv::deserialize_tlv8(&m4).unwrap();
            if case == Case::WrongPin {
                assert!(tlv::contains_component(&fields, T::ErrorResponse));
            } else {
                verify::require_state(&fields, 4).unwrap();
                session
                    .verify_server(&tlv::collect_component_data(&fields, T::Proof))
                    .unwrap();
            }
        }
        let phone = RpPairingFile::generate("phone");
        if !matches!(case, Case::WrongPin | Case::OversizedA) {
            let key = session.key();
            let signing_session = if case == Case::WrongSession {
                &[0; 64][..]
            } else {
                key
            };
            let x = derive(
                signing_session,
                b"Pair-Setup-Controller-Sign-Salt",
                b"Pair-Setup-Controller-Sign-Info",
            )
            .unwrap();
            let id = phone.identifier.as_bytes();
            let public = phone.e_public_key.as_bytes().as_slice();
            let sig = phone
                .e_private_key
                .sign(&[x.as_slice(), id, public].concat());
            let account = if case == Case::WrongAccount {
                "other"
            } else {
                phone.identifier.as_str()
            };
            let metadata = opack::plist_to_opack(&plist!({
                "accountID": account, "altIRK": vec![7u8; 16], "name": "test",
                "model": "iPhone", "remotepairing_udid": "test-id"
            }));
            let plaintext = tlv::serialize_tlv8(&[
                entry(T::Identifier, id),
                entry(T::PublicKey, public),
                entry(T::Signature, sig.to_bytes()),
                entry(T::Info, metadata),
            ]);
            let cipher = ChaCha20Poly1305::new(
                &derive(key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
                    .unwrap()
                    .into(),
            );
            let ciphertext = cipher
                .encrypt(Nonce::from_slice(b"\0\0\0\0PS-Msg05"), plaintext.as_slice())
                .unwrap();
            send_setup(
                &mut client.inner,
                3,
                &[entry(T::State, [5]), entry(T::EncryptedData, ciphertext)],
            )
            .await
            .unwrap();
            if case == Case::Valid {
                let m6 = Socket::deserialize_bytes(client.receive_pairing_data().await.unwrap())
                    .unwrap();
                let fields = decode(&m6).unwrap();
                verify::require_state(&fields, 6).unwrap();
                let encrypted = tlv::collect_component_data(&fields, T::EncryptedData);
                let plain = cipher
                    .decrypt(Nonce::from_slice(b"\0\0\0\0PS-Msg06"), encrypted.as_slice())
                    .unwrap();
                let fields = decode(&plain).unwrap();
                let accessory = verify::setup_identity(&fields, key).unwrap();
                let host = peer_device::parse_peer_device_from_tlv(&fields).unwrap();
                let tag = &txt.iter().find(|(k, _)| k == "authTag").unwrap().1;
                assert!(PeerDevice::validate_auth_tag(
                    &host.alt_irk,
                    &host.account_id,
                    tag
                ));
                let (result, record) = task.await.unwrap();
                result.unwrap();
                assert!(
                    accessory.public_key == record.e_public_key
                        && accessory.identifier == record.identifier.as_bytes()
                );
                let saved = RpPairingFile::from_bytes(&record.to_bytes()).unwrap();
                let peer = saved.peer_identity.unwrap();
                assert!(peer.public_key == phone.e_public_key && peer.identifier == id);
                assert!(saved.alt_irk == Some(vec![7; 16]));
                return;
            }
        }
        let (result, record) = task.await.unwrap();
        assert!(result.is_err() && record.peer_identity.is_none() && record.alt_irk.is_none());
        assert_eq!(
            client.inner.inner.read(&mut [0]).await.unwrap(),
            0,
            "unexpected identity response"
        );
    }

    #[test]
    fn manual_setup_pins_only_the_srp_authenticated_controller() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            for case in [
                Case::Valid,
                Case::WrongSession,
                Case::WrongAccount,
                Case::WrongPin,
                Case::OversizedA,
            ] {
                tokio::time::timeout(std::time::Duration::from_secs(10), exchange(case))
                    .await
                    .unwrap();
            }
        });
    }
}
