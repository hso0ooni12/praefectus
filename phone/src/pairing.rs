//! Owner-initiated setup on this iPhone. No LAN client may claim the advertised host.
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use super::{ProtocolError, RpPairingFile, service_error};
use crate::iphone_transport::{PairableHostInfo, accept_pairing};

/// Private, one-shot messages. Never persist the code or log either payload.
pub enum PairingUpdate {
    Connected,
    HandshakeAccepted,
    Code(String),
    PinRequired,
    TimedOut,
    Rejected(crate::iphone_transport::PairingRejection),
    Failed {
        stage: crate::iphone_transport::PairingStage,
        reason: PairingFailureReason,
    },
    Paired(Vec<u8>),
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingFailureReason {
    ConnectionClosed,
    TimedOut,
    Transport,
    InvalidResponse,
    Protocol,
}

/// Publish the identifier and TXT records over Bonjour only while this value is alive.
/// Drop to cancel, including during the PIN exchange. A new attempt gets a fresh identity.
pub struct IphonePairing {
    pub identifier: String,
    pub port: u16,
    pub txt: Vec<(String, String)>,
    updates: Receiver<PairingUpdate>,
    pin: Option<tokio::sync::oneshot::Sender<String>>,
    pin_ready: Cell<bool>,
    expires: Instant,
    _runtime: tokio::runtime::Runtime,
}

fn same_device(local: IpAddr, remote: IpAddr) -> bool {
    local == remote || (local.is_loopback() && remote.is_loopback())
}

impl IphonePairing {
    /// Start a single iOS 27 pairing attempt, expiring after 90 seconds.
    pub fn start() -> Result<Self, ProtocolError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| service_error())?;
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)))
            .map_err(|_| service_error())?;
        let port = listener.local_addr().map_err(|_| service_error())?.port();
        let mut record = RpPairingFile::generate(&uuid::Uuid::new_v4().to_string());
        let identifier = record.identifier.clone();
        let name = format!("Praefectus {}", identifier[..4].to_ascii_uppercase());
        let info = PairableHostInfo::generate(name, "Mac17,7".into());
        let txt = info.mdns_txt_records(&identifier);
        let (tx, updates) = mpsc::channel();
        runtime.spawn(async move {
            let attempt = async move {
                let stream = loop {
                    let (stream, peer) = listener.accept().await.ok()?;
                    // A reachability probe can connect and close without starting setup.
                    if same_device(stream.local_addr().ok()?.ip(), peer.ip())
                        && matches!(
                            tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut [0]))
                                .await,
                            Ok(Ok(1))
                        )
                    {
                        break stream;
                    }
                };
                drop(listener);
                tx.send(PairingUpdate::Connected).ok()?;
                accept_pairing(
                    stream,
                    info,
                    &mut record,
                    || {
                        let _ = tx.send(PairingUpdate::HandshakeAccepted);
                    },
                    |pin| {
                        let _ = tx.send(PairingUpdate::Code(pin));
                    },
                )
                .await
                .ok()?;
                record.peer_identity.as_ref()?;
                tx.send(PairingUpdate::Paired(record.to_bytes())).ok()
            };
            let _ = tokio::time::timeout(Duration::from_secs(90), attempt).await;
        });
        Ok(Self {
            identifier,
            port,
            txt,
            updates,
            pin: None,
            pin_ready: Cell::new(false),
            expires: Instant::now() + Duration::from_secs(90),
            _runtime: runtime,
        })
    }

    /// Initiate pairing with this device through the host's packet-reflecting VPN.
    /// The trusted host must run its own non-forwarding tunnel (an address in 10.7.0.0/16 -> 10.7.0.1).
    /// The socket is bound to that tunnel interface; it must never fall back to the LAN.
    /// No caller-selected address, Bonjour publication, or PIN-less consent is allowed.
    pub fn start_local(port: u16) -> Result<Self, ProtocolError> {
        if port == 0 {
            return Err(service_error());
        }
        #[cfg(any(target_os = "ios", target_os = "visionos"))]
        {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .map_err(|_| service_error())?;
            let socket = {
                let _entered = runtime.enter();
                local_socket()?
            };
            Ok(Self::local_attempt(runtime, port, async move {
                socket
                    .connect((Ipv4Addr::new(10, 7, 0, 1), port).into())
                    .await
            }))
        }
        #[cfg(not(any(target_os = "ios", target_os = "visionos")))]
        Err(service_error())
    }

    #[cfg(any(target_os = "ios", target_os = "visionos", test))]
    fn local_attempt(
        runtime: tokio::runtime::Runtime,
        port: u16,
        connect: impl Future<Output = std::io::Result<tokio::net::TcpStream>> + Send + 'static,
    ) -> Self {
        use crate::iphone_transport::{RemotePairingClient, RpPairingSocket};
        let mut record = RpPairingFile::generate(&uuid::Uuid::new_v4().to_string());
        let identifier = record.identifier.clone();
        let (tx, updates) = mpsc::channel();
        let (pin, receiver) = tokio::sync::oneshot::channel::<String>();
        let receiver = std::sync::Mutex::new(Some(receiver));
        let expires = Instant::now() + Duration::from_secs(90);
        runtime.spawn(async move {
            let attempt = async {
                let stream = connect.await.ok()?;
                tx.send(PairingUpdate::Connected).ok()?;
                let mut client =
                    RemotePairingClient::new(RpPairingSocket::new(stream), "Praefectus");
                client.handshake(false).await.ok()?;
                tx.send(PairingUpdate::HandshakeAccepted).ok()?;
                let result = client
                    .pair_local(&mut record, || {
                        let receiver = receiver.lock().ok().and_then(|mut slot| slot.take());
                        let _ = tx.send(PairingUpdate::PinRequired);
                        async move {
                            match receiver {
                                Some(receiver) => receiver.await.unwrap_or_default(),
                                None => String::new(),
                            }
                        }
                    })
                    .await;
                if let Err(error) = result {
                    if let Some(rejection) = client.pairing_rejection() {
                        let _ = tx.send(PairingUpdate::Rejected(rejection));
                    } else {
                        use idevice::IdeviceError;
                        use std::io::ErrorKind;
                        let reason = match error {
                            IdeviceError::Socket(error) => match error.kind() {
                                ErrorKind::UnexpectedEof
                                | ErrorKind::ConnectionReset
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::BrokenPipe => PairingFailureReason::ConnectionClosed,
                                ErrorKind::TimedOut => PairingFailureReason::TimedOut,
                                _ => PairingFailureReason::Transport,
                            },
                            IdeviceError::Timeout => PairingFailureReason::TimedOut,
                            IdeviceError::UnexpectedResponse(_)
                            | IdeviceError::Plist(_)
                            | IdeviceError::Json(_) => PairingFailureReason::InvalidResponse,
                            _ => PairingFailureReason::Protocol,
                        };
                        let _ = tx.send(PairingUpdate::Failed {
                            stage: client.pairing_stage(),
                            reason,
                        });
                    }
                    return None;
                }
                record.peer_identity.as_ref()?;
                tx.send(PairingUpdate::Paired(record.to_bytes())).ok()
            };
            let _ = tokio::time::timeout_at(expires.into(), attempt).await;
        });
        Self {
            identifier,
            port,
            txt: Vec::new(),
            updates,
            pin: Some(pin),
            pin_ready: Cell::new(false),
            expires,
            _runtime: runtime,
        }
    }

    /// Submit once, only after polling PinRequired. Never persist or log this value.
    pub fn submit_pin(&mut self, pin: String) -> Result<(), ProtocolError> {
        if Instant::now() >= self.expires
            || !self.pin_ready.get()
            || pin.len() != 6
            || !pin.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(service_error());
        }
        self.pin
            .take()
            .ok_or_else(service_error)?
            .send(pin)
            .map_err(|_| service_error())?;
        self.pin_ready.set(false);
        Ok(())
    }

    /// Returns `None` while waiting, a terminal update on timeout, or an error on disconnect.
    pub fn poll(&self) -> Result<Option<PairingUpdate>, ProtocolError> {
        if Instant::now() >= self.expires {
            return Ok(Some(PairingUpdate::TimedOut));
        }
        match self.updates.try_recv() {
            Ok(update) => {
                if matches!(update, PairingUpdate::PinRequired) {
                    self.pin_ready.set(true);
                }
                Ok(Some(update))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(service_error()),
        }
    }
}

#[cfg(any(target_os = "ios", target_os = "visionos"))]
fn local_socket() -> Result<tokio::net::TcpSocket, ProtocolError> {
    use std::ffi::CStr;
    use std::os::fd::AsRawFd;
    let mut first = std::ptr::null_mut();
    // Only inspect interfaces, never probe a device or accept a network-selected address.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Err(service_error());
    }
    let mut interface = None;
    let mut cursor = first;
    while !cursor.is_null() {
        // SAFETY: the list is owned until freeifaddrs below; addresses are checked before casting.
        let entry = unsafe { &*cursor };
        if !entry.ifa_addr.is_null()
            && unsafe { (*entry.ifa_addr).sa_family } == libc::AF_INET as u8
            && entry.ifa_flags & (libc::IFF_UP | libc::IFF_POINTOPOINT) as u32
                == (libc::IFF_UP | libc::IFF_POINTOPOINT) as u32
        {
            let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes();
            let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
            // Loopback VPNs give the phone a tunnel address inside 10.7.0.0/16 (for example 10.7.0.0,
            // 10.7.0.2 or LocalDevVPN's 10.7.1.1). 10.7.0.1 is the reflected peer, never our own address.
            let octets = address.sin_addr.s_addr.to_ne_bytes();
            if name.starts_with(b"utun")
                && octets[..2] == [10, 7]
                && octets != [10, 7, 0, 1]
            {
                let index = unsafe { libc::if_nametoindex(entry.ifa_name) };
                let source = Ipv4Addr::from(octets);
                if interface.replace((index, source)).is_some() {
                    unsafe { libc::freeifaddrs(first) };
                    return Err(service_error());
                }
            }
        }
        cursor = entry.ifa_next;
    }
    unsafe { libc::freeifaddrs(first) };
    let (index, source) = interface
        .filter(|(index, _)| *index != 0)
        .ok_or_else(service_error)?;
    let socket = tokio::net::TcpSocket::new_v4().map_err(|_| service_error())?;
    // Binding both the interface and source prevents a stopped VPN from routing setup to a LAN peer.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&index as *const u32).cast(),
            std::mem::size_of_val(&index) as libc::socklen_t,
        )
    } != 0
    {
        return Err(service_error());
    }
    socket
        .bind((source, 0).into())
        .map_err(|_| service_error())?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_fixture() -> (
        IphonePairing,
        Receiver<String>,
        std::thread::JoinHandle<bool>,
    ) {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (pin, receiver) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let mut record = RpPairingFile::generate("synthetic-device");
                tokio::time::timeout(
                    Duration::from_secs(5),
                    accept_pairing(
                        stream,
                        PairableHostInfo::generate("test".into(), "test".into()),
                        &mut record,
                        || {},
                        |code| {
                            pin.send(code).unwrap();
                        },
                    ),
                )
                .await
                .is_ok_and(|result| result.is_ok())
            })
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let attempt = IphonePairing::local_attempt(runtime, address.port(), async move {
            tokio::net::TcpStream::connect(address).await
        });
        (attempt, receiver, server)
    }

    fn wait_for_pin(attempt: &IphonePairing) {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match attempt.poll().unwrap() {
                Some(PairingUpdate::PinRequired) => return,
                _ => assert!(Instant::now() < until),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn local_pairing_requires_one_explicit_ascii_pin_and_pins_the_peer() {
        let (mut attempt, pin, server) = local_fixture();
        assert!(attempt.txt.is_empty());
        assert!(attempt.submit_pin("123456".into()).is_err());
        wait_for_pin(&attempt);
        for invalid in ["", "12345", "1234567", "12 456", "１２３４５６", "12345\n"] {
            assert!(attempt.submit_pin(invalid.into()).is_err());
        }
        attempt
            .submit_pin(pin.recv_timeout(Duration::from_secs(1)).unwrap())
            .unwrap();
        assert!(attempt.submit_pin("123456".into()).is_err());
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(PairingUpdate::Paired(bytes)) = attempt.poll().unwrap() {
                let record = RpPairingFile::from_bytes(&bytes).unwrap();
                assert_eq!(record.identifier, attempt.identifier);
                assert!(record.peer_identity.is_some());
                break;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(server.join().unwrap());
    }

    #[test]
    fn dropping_local_pairing_during_pin_wait_closes_the_connection() {
        let (attempt, _pin, server) = local_fixture();
        wait_for_pin(&attempt);
        let identifier = attempt.identifier.clone();
        drop(attempt);
        assert!(!server.join().unwrap());
        let (attempt, _pin, server) = local_fixture();
        assert_ne!(attempt.identifier, identifier);
        wait_for_pin(&attempt);
        drop(attempt);
        assert!(!server.join().unwrap());
    }

    #[test]
    fn expired_local_pairing_refuses_pin_and_poll() {
        let (mut attempt, _pin, server) = local_fixture();
        wait_for_pin(&attempt);
        attempt.expires = Instant::now();
        assert!(attempt.submit_pin("123456".into()).is_err());
        assert!(matches!(attempt.poll(), Ok(Some(PairingUpdate::TimedOut))));
        drop(attempt);
        assert!(!server.join().unwrap());
        assert!(IphonePairing::start_local(0).is_err());
    }

    #[test]
    fn local_pairing_reports_rejection_without_requesting_a_pin_or_saving_a_peer() {
        use crate::iphone_transport::{RpPairingSocket, RpPairingSocketProvider};
        use plist_macro::plist;
        use serde_json::json;

        for after_consent in [false, true] {
            for (code, reason) in [
                (None, "rejected"),
                (Some(2), "authentication"),
                (Some(3), "backoff"),
                (Some(4), "unknown_peer"),
                (Some(5), "max_peers"),
                (Some(6), "max_tries"),
                (Some(7), "permission"),
                (Some(8), "ownership"),
                (Some(9), "access"),
                (Some(10), "unsupported"),
                (Some(255), "rejected"),
            ] {
                let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                listener.set_nonblocking(true).unwrap();
                let address = listener.local_addr().unwrap();
                let server = std::thread::spawn(move || {
                    tokio::runtime::Runtime::new().unwrap().block_on(async {
                        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                        let (stream, _) = listener.accept().await.unwrap();
                        let mut peer = RpPairingSocket::new_device(stream);
                        peer.recv_plain().await.unwrap();
                        peer.send_plain(plist!({"response":{"_1":{"handshake":{"_0":{}}}}}), 0).await.unwrap();
                        peer.recv_plain().await.unwrap();
                        if after_consent {
                            peer.send_plain(plist!({"event":{"_0":{"awaitingUserConsent":{}}}}), 1).await.unwrap();
                        }
                        let response = if let Some(code) = code {
                            // State 2 with ERROR and a little-endian 8316-second retry delay.
                            let bytes = [7, 1, code, 8, 2, 0x7c, 0x20, 6, 1, 2];
                            plist!({"event":{"_0":{"pairingData":{"_0":{
                                "data":RpPairingSocket::<tokio::net::TcpStream>::serialize_bytes(&bytes)
                            }}}}})
                        } else {
                            plist!({"event":{"_0":{"pairingRejectedWithError":{
                                "description":"synthetic detail must not cross the status boundary"
                            }}}})
                        };
                        peer.send_plain(response, 2).await.unwrap();
                    });
                });
                let runtime = tokio::runtime::Runtime::new().unwrap();
                let attempt = IphonePairing::local_attempt(runtime, address.port(), async move {
                    tokio::net::TcpStream::connect(address).await
                });
                let until = Instant::now() + Duration::from_secs(5);
                loop {
                    match attempt.poll().unwrap() {
                        Some(PairingUpdate::Rejected(rejection)) => {
                            let expected = if code == Some(3) {
                                json!({"reason":reason,"retry_after_seconds":8316})
                            } else {
                                json!({"reason":reason})
                            };
                            assert_eq!(serde_json::to_value(rejection).unwrap(), expected);
                            break;
                        }
                        Some(PairingUpdate::PinRequired | PairingUpdate::Paired(_)) => {
                            panic!("rejection must not request a PIN or return credentials")
                        }
                        _ => assert!(Instant::now() < until),
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn local_pairing_reports_transport_and_format_failures_without_peer_payloads() {
        use crate::iphone_transport::{RpPairingSocket, RpPairingSocketProvider};
        use plist_macro::plist;
        use serde_json::json;

        let data = |value: &str| plist!({"event":{"_0":{"pairingData":{"_0":{"data":value}}}}});
        for (response, stage, reason) in [
            (None, "response", "connection_closed"),
            (
                Some(plist!({"private":"must not escape"})),
                "response_envelope",
                "invalid_response",
            ),
            (
                Some(plist!({"event":{"_0":{"private":"must not escape"}}})),
                "challenge_data",
                "invalid_response",
            ),
            (
                Some(data("invalid base64: must not escape")),
                "challenge_encoding",
                "invalid_response",
            ),
            (Some(data("Bg==")), "challenge_tlv", "invalid_response"),
            (Some(data("YwEA")), "challenge_tlv", "invalid_response"),
            (Some(data("BgEB")), "challenge_state", "invalid_response"),
        ] {
            for after_consent in [false, true] {
                let response = response.clone();
                let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                listener.set_nonblocking(true).unwrap();
                let address = listener.local_addr().unwrap();
                let server = std::thread::spawn(move || {
                    tokio::runtime::Runtime::new().unwrap().block_on(async {
                        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                        let (stream, _) = listener.accept().await.unwrap();
                        let mut peer = RpPairingSocket::new_device(stream);
                        peer.recv_plain().await.unwrap();
                        peer.send_plain(plist!({"response":{"_1":{"handshake":{"_0":{}}}}}), 0)
                            .await
                            .unwrap();
                        peer.recv_plain().await.unwrap();
                        if after_consent {
                            peer.send_plain(plist!({"event":{"_0":{"awaitingUserConsent":{}}}}), 1)
                                .await
                                .unwrap();
                        }
                        if let Some(response) = response {
                            peer.send_plain(response, 2).await.unwrap();
                        }
                    });
                });
                let runtime = tokio::runtime::Runtime::new().unwrap();
                let attempt = IphonePairing::local_attempt(runtime, address.port(), async move {
                    tokio::net::TcpStream::connect(address).await
                });
                let until = Instant::now() + Duration::from_secs(5);
                loop {
                    match attempt
                        .poll()
                        .expect("a failed attempt must deliver a safe terminal status")
                    {
                        Some(PairingUpdate::Failed {
                            stage: actual,
                            reason: actual_reason,
                        }) => {
                            let expected_stage = if after_consent
                                && matches!(
                                    stage,
                                    "response" | "response_envelope" | "challenge_data"
                                ) {
                                "consent"
                            } else {
                                stage
                            };
                            assert_eq!(
                                json!({"stage":actual,"reason":actual_reason}),
                                json!({"stage":expected_stage,"reason":reason})
                            );
                            break;
                        }
                        Some(
                            PairingUpdate::PinRequired
                            | PairingUpdate::Paired(_)
                            | PairingUpdate::Rejected(_),
                        ) => panic!(
                            "a format or transport failure is not consent or an explicit rejection"
                        ),
                        _ => assert!(Instant::now() < until),
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn a_lan_peer_cannot_claim_the_local_pairing_attempt() {
        let local = IpAddr::from([192, 0, 2, 5]);
        assert!(same_device(local, local));
        assert!(!same_device(local, IpAddr::from([192, 0, 2, 6])));
        assert!(!same_device(local, IpAddr::from(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn empty_probe_does_not_consume_the_pairing_attempt() {
        use std::io::{Read, Write};
        let pairing = IphonePairing::start().unwrap();
        let addr = (Ipv4Addr::LOCALHOST, pairing.port);
        drop(std::net::TcpStream::connect(addr).unwrap());
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let hello = br#"{"originatedBy":"host","sequenceNumber":0,"message":{"plain":{"_0":{"request":{"_0":{"handshake":{"_0":{"hostOptions":{"attemptPairVerify":false}}}}}}}}}"#;
        client.write_all(b"RPPairing").unwrap();
        client
            .write_all(&(hello.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(hello).unwrap();
        let mut magic = [0; 9];
        client.read_exact(&mut magic).unwrap();
        assert_eq!(&magic, b"RPPairing");
        assert!(matches!(pairing.poll(), Ok(Some(PairingUpdate::Connected))));
        assert!(matches!(
            pairing.updates.recv_timeout(Duration::from_secs(2)),
            Ok(PairingUpdate::HandshakeAccepted)
        ));
    }

    #[test]
    fn dropping_the_attempt_closes_the_listener_and_rotates_the_identity() {
        let pairing = IphonePairing::start().unwrap();
        let id = pairing.identifier.clone();
        let addr = (Ipv4Addr::LOCALHOST, pairing.port);
        assert!(pairing.poll().unwrap().is_none());
        assert!(pairing.txt.contains(&("identifier".into(), id.clone())));
        assert!(pairing.txt.contains(&(
            "name".into(),
            format!("Praefectus {}", id[..4].to_ascii_uppercase())
        )));
        let _pending = std::net::TcpStream::connect(addr).unwrap();
        drop(pairing);
        assert!(std::net::TcpStream::connect(addr).is_err());
        assert_ne!(IphonePairing::start().unwrap().identifier, id);
    }
}
