//! Owner-initiated setup on this iPhone. No LAN client may claim the advertised host.
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use super::{ProtocolError, RpPairingFile, service_error};
use crate::iphone_transport::{PairableHostInfo, accept_pairing};

/// Private, one-shot messages. Never persist the code or log either payload.
pub enum PairingUpdate {
    Code(String),
    Paired(Vec<u8>),
}

/// Publish the identifier and TXT records over Bonjour only while this value is alive.
/// Drop to cancel, including during the PIN exchange. A new attempt gets a fresh identity.
pub struct IphonePairing {
    pub identifier: String,
    pub port: u16,
    pub txt: Vec<(String, String)>,
    updates: Receiver<PairingUpdate>,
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
                    if same_device(stream.local_addr().ok()?.ip(), peer.ip()) {
                        break stream;
                    }
                };
                drop(listener);
                accept_pairing(stream, info, &mut record, |pin| {
                    let _ = tx.send(PairingUpdate::Code(pin));
                })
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
            _runtime: runtime,
        })
    }

    /// Returns `None` while waiting and an error on timeout, rejection or disconnect.
    pub fn poll(&self) -> Result<Option<PairingUpdate>, ProtocolError> {
        match self.updates.try_recv() {
            Ok(update) => Ok(Some(update)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(service_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lan_peer_cannot_claim_the_local_pairing_attempt() {
        let local = IpAddr::from([192, 0, 2, 5]);
        assert!(same_device(local, local));
        assert!(!same_device(local, IpAddr::from([192, 0, 2, 6])));
        assert!(!same_device(local, IpAddr::from(Ipv4Addr::LOCALHOST)));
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
