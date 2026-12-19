#![doc = include_str!("../README.md")]

#[doc(hidden)]
pub mod iphone_transport;

use std::future::Future;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::iphone_transport::{
    RemotePairingClient, RpPairingFile, RpPairingSocket, connect_tls_psk_tunnel_native,
};
use idevice::ReadWrite;
use idevice::core_device::CoreDeviceServiceClient;
use idevice::core_device::{
    AppServiceClient, ButtonState, CallInfoBlob, DigitizerEdge, DigitizerEventType,
    DigitizerTarget, DisplayServiceClient, ImageFormat, IndigoHidClient, KeyboardUsage,
    MainKeyboardService, PasteboardServiceClient, ScreenCaptureServiceClient,
    TOUCHSCREEN_STATE_CONTACT, TOUCHSCREEN_STATE_RELEASE, UniversalHidServiceClient,
    build_screen_audio_offer, build_screen_video_offer, build_start_audio_parameters,
    build_start_video_parameters,
};
use idevice::provider::RsdProvider;
use idevice::rsd::RsdHandshake;
use idevice::tcp::{adapter::Adapter, handle::AdapterHandle};
use serde::Serialize;
use serde_json::json;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use uuid::Uuid;

mod ax;
pub use ax::AxStatus;
mod ddi;
mod displays;
mod pairing;
pub use pairing::{IphonePairing, PairingUpdate};
#[cfg(all(unix, not(any(target_os = "ios", target_os = "visionos"))))]
mod usb;
#[cfg(any(target_os = "ios", target_os = "visionos", test))]
mod video;
#[cfg(all(unix, not(any(target_os = "ios", target_os = "visionos"))))]
pub use usb::observe_iphone_over_usb;

use praefectus::{
    Action, ActionCapability, ApplicationOperation, BackgroundSupport, CancellationToken,
    Capabilities, CoordinateObservation, DeliveryRoute, Direction, DispatchError, DispatchReceipt,
    DisplayGeometry, EffectKnowledge, Evidence, Executor, FailureCode, MouseButton, NativePoint,
    Observation, PROTOCOL_VERSION, ProtocolError, ResolvedTarget, SessionIsolation, TargetRef,
    VerificationPolicy, check_protocol_boundary, global_input_allowed, hash_bytes,
    hash_serializable, now_ms,
};

const BACKEND: &str = "praefectus-iphone-coredevice";
const DISPLAY: &str = "iphone-primary";
const IO_TIMEOUT: Duration = Duration::from_secs(15);
type Wire = Box<dyn ReadWrite>;

/// Host-only connection configuration, never part of an action proposal.
pub struct IphoneConfig {
    endpoint: SocketAddr,
    pairing: RpPairingFile,
    allow_dynamic_input: bool,
}

impl IphoneConfig {
    /// Allow Home, taps, scrolling, Command-L and text entry across pixel changes on the same display.
    /// A moved control or a change of focus can redirect input. Off by default.
    #[must_use]
    pub fn allow_dynamic_input(mut self) -> Self {
        self.allow_dynamic_input = true;
        self
    }

    /// The port is the phone's current RemotePairing port, obtained during setup.
    pub fn on_phone(port: u16, pairing_plist: &[u8]) -> Result<Self, ProtocolError> {
        Self::computer_assisted(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 7, 0, 1)), port),
            pairing_plist,
        )
    }

    /// An explicitly host-selected device address. This mode needs a computer
    /// only when the caller itself runs on one; it does not imply standalone use.
    pub fn computer_assisted(
        endpoint: SocketAddr,
        pairing_plist: &[u8],
    ) -> Result<Self, ProtocolError> {
        if endpoint.port() == 0
            || endpoint.ip().is_unspecified()
            || endpoint.ip().is_multicast()
            || pairing_plist.len() > 64 * 1024
        {
            return Err(ProtocolError::InvalidRequest(
                "invalid iPhone configuration".into(),
            ));
        }
        let pairing = RpPairingFile::from_bytes(pairing_plist).map_err(|_| service_error())?;
        if pairing.peer_identity.is_none() {
            return Err(ProtocolError::InvalidRequest(
                "pairing record lacks a trusted device identity; export over USB first".into(),
            ));
        }
        Ok(Self {
            endpoint,
            pairing,
            allow_dynamic_input: false,
        })
    }
}

/// One-time, explicit trust bootstrap over the local USB mux daemon on macOS/Linux.
/// The caller must own the host and select the physically connected phone's UDID.
/// Requires an existing lockdown trust relationship; never accepts a network mux endpoint.
/// Returns secret plist bytes for protected import into the phone host, not logging.
/// The public iOS setup PIN is not an identity credential: physical USB is the trust anchor.
#[cfg(all(unix, not(any(target_os = "ios", target_os = "visionos"))))]
pub fn pair_iphone_over_usb(udid: &str) -> Result<Vec<u8>, ProtocolError> {
    use idevice::IdeviceService;
    use idevice::lockdown::LockdownClient;
    use idevice::provider::IdeviceProvider;
    use idevice::usbmuxd::{Connection, UsbmuxdAddr};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| service_error())?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(120), async {
            let address = UsbmuxdAddr::UnixSocket("/var/run/usbmuxd".into());
            let mut mux = address.connect(0).await.map_err(|_| service_error())?;
            let device = mux
                .get_devices()
                .await
                .map_err(|_| service_error())?
                .into_iter()
                .find(|device| device.udid == udid && device.connection_type == Connection::Usb)
                .ok_or_else(service_error)?;
            let provider = device.to_provider(address, "praefectus-usb-setup");
            let credentials = provider
                .get_pairing_file()
                .await
                .map_err(|_| service_error())?;
            let mut lockdown = LockdownClient::connect(&provider)
                .await
                .map_err(|_| service_error())?;
            let legacy = lockdown
                .start_session(&credentials)
                .await
                .map_err(|_| service_error())?;
            let (port, ssl) = lockdown
                .start_service("com.apple.dt.remotepairingdeviced.lockdown")
                .await
                .map_err(|_| service_error())?;
            let mut service = provider.connect(port).await.map_err(|_| service_error())?;
            if ssl {
                service
                    .start_session(&credentials, legacy)
                    .await
                    .map_err(|_| service_error())?;
            }
            let stream = service.get_socket().ok_or_else(service_error)?;
            let mut client = RemotePairingClient::new(RpPairingSocket::new(stream), "praefectus");
            client.handshake(false).await.map_err(|_| service_error())?;
            let mut record = RpPairingFile::generate("praefectus");
            client
                .pair(&mut record, || async { "000000".into() })
                .await
                .map_err(|_| service_error())?;
            if client
                .paired_peer_device()
                .map_err(|_| service_error())?
                .remotepairing_udid
                != udid
            {
                return Err(service_error());
            }
            Ok(record.to_bytes())
        })
        .await
        .map_err(|_| service_error())?
    })
}

/// Bounded device discovery through the authenticated Remote Service Discovery handshake.
#[derive(Clone, Debug, Serialize)]
pub struct IphoneSession {
    pub device_id: String,
    pub services: Vec<String>,
    pub native_capture: bool,
    pub native_input: bool,
}

const DISPLAY_SERVICE: &str = "com.apple.coredevice.displayservice";
const UNIVERSAL: &str = "com.apple.coredevice.hid.universalhidservice";
const INDIGO: &str = "com.apple.coredevice.hid.indigo";

impl IphoneSession {
    fn has(&self, service: &str) -> bool {
        self.services.iter().any(|s| s == service)
    }

    fn has_pasteboard(&self) -> bool {
        self.has("com.apple.coredevice.pasteboardservice")
    }

    fn input_actions(&self, display: Option<i64>) -> Vec<String> {
        let stream = self.has(DISPLAY_SERVICE);
        let universal = self.has(UNIVERSAL);
        let indigo = self.has(INDIGO);
        let mut actions = Vec::new();
        let touch = if display.is_some_and(|id| id > 1) {
            indigo
        } else {
            universal
        };
        if stream && touch {
            actions.extend(["click", "drag", "scroll"]);
        }
        if indigo || (stream && universal) {
            actions.push("press");
        }
        if stream && universal && (indigo || self.has_pasteboard()) {
            actions.push("type_text");
        }
        if stream && indigo {
            actions.push("hotkey");
        }
        if stream && universal && self.has_pasteboard() {
            actions.push("paste");
        }
        actions.into_iter().map(str::to_string).collect()
    }

    fn supports_input(&self, action: &Action, display: Option<i64>) -> bool {
        if is_home(action) {
            return self.has(INDIGO);
        }
        if !self.has(DISPLAY_SERVICE) {
            return false;
        }
        if indigo_only(action, contact_display(display, action)) {
            return self.has(INDIGO);
        }
        self.has(UNIVERSAL) && (!direct_text(action) || self.has(INDIGO))
    }
}

/// Screenshot bytes are deliberately not serializable or printable. The host
/// may consume them out of band; they never enter Engine receipts or ledgers.
pub struct IphoneScreen {
    coordinates: CoordinateObservation,
    png: Vec<u8>,
}

impl IphoneScreen {
    pub fn coordinates(&self) -> &CoordinateObservation {
        &self.coordinates
    }

    pub fn png(&self) -> &[u8] {
        &self.png
    }

    /// Coordinates are screenshot pixels, not UIKit points or normalized HID units.
    pub fn target(&self, x: i64, y: i64) -> Result<TargetRef, ProtocolError> {
        let display = &self.coordinates.displays[0];
        if x < 0 || y < 0 || x >= display.width || y >= display.height {
            return Err(ProtocolError::InvalidRequest(
                "point outside iPhone display".into(),
            ));
        }
        Ok(TargetRef::Coordinates {
            x,
            y,
            display_id: DISPLAY.into(),
            display_geometry_hash: self.coordinates.display_geometry_hash.clone(),
            snapshot_id: self.coordinates.snapshot_id.clone(),
            snapshot_content_hash: self.coordinates.snapshot_content_hash.clone(),
        })
    }
}

pub struct IphoneLiveObservation {
    /// JPEG or PNG. Not part of an action receipt or the ledger.
    pub bytes: Vec<u8>,
    pub coordinates: CoordinateObservation,
    pub controls: serde_json::Value,
    pub ax_status: AxStatus,
}

struct Device {
    adapter: AdapterHandle,
    rsd: RsdHandshake,
    live: bool,
    controls: Option<ax::Subscription>,
    changed_at: std::time::Instant,
    capture: ScreenCaptureServiceClient<Wire>,
    display: Option<(String, i64)>,
    allow_dynamic_input: bool,
    last: Option<CoordinateObservation>,
    media: Option<Media>,
    media_failed_at: Option<std::time::Instant>,
    input: Option<IndigoInput>,
    held_touch: Option<HidContact>,
    held_keyboard: Option<HidKeyboard>,
    creating_keyboard: Option<JoinHandle<Result<HidKeyboard, ProtocolError>>>,
    broken: bool,
    _pairing: RemotePairingClient<RpPairingSocket<tokio::net::TcpStream>>,
}

impl Device {
    fn preview(&self) -> Option<(Vec<u8>, CoordinateObservation)> {
        #[cfg(any(target_os = "ios", target_os = "visionos"))]
        if let (Some(media), Some(record)) = (&self.media, &self.last)
            && !media.video.is_finished()
            && let Some(panel) = record.displays.first()
            && let Some(jpeg) =
                media
                    .frames
                    .jpeg(self.changed_at, panel.width as u32, panel.height as u32)
        {
            let mut coordinates = record.clone();
            coordinates.snapshot_id = format!("iphone-{}", Uuid::new_v4());
            coordinates.snapshot_content_hash = hash_bytes(&jpeg);
            coordinates.observed_at_ms = now_ms();
            return Some((jpeg, coordinates));
        }
        None
    }
}

struct Inner {
    runtime: Arc<Runtime>,
    device: Mutex<Device>,
    session: IphoneSession,
}

/// Clone shares one serialized device session and observation fence.
#[derive(Clone)]
pub struct IphoneExecutor(Arc<Inner>);

/// Connection work in progress, numbered for the native phone bridge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IphoneConnectionStage {
    ConnectingTcp = 1,
    Handshake = 2,
    VerifyingPairing = 3,
    OpeningTunnel = 4,
    ServiceDiscovery = 5,
    OpeningCapture = 6,
}

fn service_error() -> ProtocolError {
    ProtocolError::Executor("iPhone service unavailable".into())
}

fn stale() -> ProtocolError {
    ProtocolError::StaleTarget("iPhone observation changed or expired".into())
}

struct DeveloperTunnel {
    adapter: AdapterHandle,
    rsd: RsdHandshake,
    pairing: RemotePairingClient<RpPairingSocket<tokio::net::TcpStream>>,
}

async fn open_tunnel(
    config: IphoneConfig,
    mut progress: impl FnMut(IphoneConnectionStage),
) -> Result<DeveloperTunnel, ProtocolError> {
    progress(IphoneConnectionStage::ConnectingTcp);
    let stream = tokio::net::TcpStream::connect(config.endpoint)
        .await
        .map_err(|_| service_error())?;
    let mut pairing = RemotePairingClient::new(RpPairingSocket::new(stream), "praefectus");
    let mut record = config.pairing;
    progress(IphoneConnectionStage::Handshake);
    pairing.handshake(true).await.map_err(|_| service_error())?;
    progress(IphoneConnectionStage::VerifyingPairing);
    pairing
        .validate_pairing(&mut record)
        .await
        .map_err(|_| service_error())?;
    progress(IphoneConnectionStage::OpeningTunnel);
    let port = pairing
        .create_tcp_listener()
        .await
        .map_err(|_| service_error())?;
    let stream = tokio::net::TcpStream::connect(SocketAddr::new(config.endpoint.ip(), port))
        .await
        .map_err(|_| service_error())?;
    // The tunnel carries inner TCP acknowledgements as small writes.
    stream.set_nodelay(true).map_err(|_| service_error())?;
    let tunnel = connect_tls_psk_tunnel_native(stream, pairing.encryption_key())
        .await
        .map_err(|_| service_error())?;
    let info = tunnel.info.clone();
    let mut adapter = Adapter::new(
        Box::new(tunnel.into_inner()),
        info.client_address.parse().map_err(|_| service_error())?,
        info.server_address.parse().map_err(|_| service_error())?,
    )
    .to_async_handle();
    progress(IphoneConnectionStage::ServiceDiscovery);
    let stream = adapter
        .connect(info.server_rsd_port)
        .await
        .map_err(|_| service_error())?;
    let rsd = RsdHandshake::new(stream)
        .await
        .map_err(|_| service_error())?;
    if rsd.services.len() > 512 {
        return Err(service_error());
    }
    Ok(DeveloperTunnel {
        adapter,
        rsd,
        pairing,
    })
}

/// A single owner-requested installation, bound to the authenticated tunnel and nonce.
pub struct DeveloperImage {
    tunnel: DeveloperTunnel,
    assets: idevice::cryptexd::Cryptex1Assets,
    runtime: Runtime,
}

impl DeveloperImage {
    /// Check before acquiring assets. A failed probe is not evidence of a missing image.
    pub fn is_installed(
        config: IphoneConfig,
        cancellation: &CancellationToken,
    ) -> Result<bool, ProtocolError> {
        let runtime = Runtime::new().map_err(|_| service_error())?;
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            runtime.block_on(bounded(cancellation, i64::MAX, async {
                let mut tunnel = open_tunnel(config, |_| {}).await?;
                idevice::cryptexd::installed_ddi(&mut tunnel.adapter, &mut tunnel.rsd)
                    .await
                    .map(|image| image.is_some())
                    .map_err(|_| service_error())
            }))
        })
    }

    /// Returns None if installed. Otherwise send the private XML request only to Apple over HTTPS.
    pub fn prepare(
        config: IphoneConfig,
        restore: &std::path::Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Self, Vec<u8>)>, ProtocolError> {
        let runtime = Runtime::new().map_err(|_| service_error())?;
        let (tunnel, pending) = tracing::subscriber::with_default(
            tracing::subscriber::NoSubscriber::default(),
            || {
                runtime.block_on(bounded(cancellation, i64::MAX, async {
                    let mut tunnel = open_tunnel(config, |_| {}).await?;
                    let pending =
                        ddi::prepare(&mut tunnel.adapter, &mut tunnel.rsd, restore).await?;
                    Ok((tunnel, pending))
                }))
            },
        )?;
        Ok(pending.map(|(assets, xml)| {
            (
                Self {
                    tunnel,
                    assets,
                    runtime,
                },
                xml,
            )
        }))
    }

    /// Consume the attempt even on timeout. Check installed state before any further installation.
    pub fn install(
        mut self,
        ticket: Vec<u8>,
        cancellation: &CancellationToken,
    ) -> Result<(), ProtocolError> {
        check_protocol_boundary(cancellation, i64::MAX)?;
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            self.runtime.block_on(bounded(
                cancellation,
                i64::MAX,
                ddi::install(
                    &mut self.tunnel.adapter,
                    &mut self.tunnel.rsd,
                    self.assets,
                    ticket,
                ),
            ))
        })
    }
}

impl IphoneExecutor {
    /// Call synchronous methods from a blocking host queue, not a Tokio worker.
    /// Setup only verifies existing pairing: it never silently pairs a new host.
    pub fn connect(config: IphoneConfig) -> Result<Self, ProtocolError> {
        Self::connect_with_progress(config, |_| {})
    }

    /// Like [`Self::connect`], reporting each stage synchronously before it starts.
    pub fn connect_with_progress(
        config: IphoneConfig,
        progress: impl FnMut(IphoneConnectionStage),
    ) -> Result<Self, ProtocolError> {
        Self::connect_cancellable(config, &CancellationToken::default(), progress)
    }

    /// Stop an in-flight connection without waiting for the transport timeout.
    pub fn connect_cancellable(
        config: IphoneConfig,
        cancellation: &CancellationToken,
        mut progress: impl FnMut(IphoneConnectionStage),
    ) -> Result<Self, ProtocolError> {
        let runtime = Runtime::new().map_err(|_| service_error())?;
        let allow_dynamic_input = config.allow_dynamic_input;
        let device = runtime.block_on(async {
            bounded(cancellation, i64::MAX, async {
                let DeveloperTunnel {
                    mut adapter,
                    mut rsd,
                    pairing,
                } = open_tunnel(config, &mut progress).await?;
                progress(IphoneConnectionStage::OpeningCapture);
                let capture = rsd
                    .connect(&mut adapter)
                    .await
                    .map_err(|_| service_error())?;
                Ok(Device {
                    adapter,
                    rsd,
                    live: false,
                    controls: None,
                    changed_at: std::time::Instant::now(),
                    capture,
                    display: None,
                    allow_dynamic_input,
                    last: None,
                    media: None,
                    media_failed_at: None,
                    input: None,
                    held_touch: None,
                    held_keyboard: None,
                    creating_keyboard: None,
                    broken: false,
                    _pairing: pairing,
                })
            })
            .await
        })?;
        let mut services: Vec<_> = device.rsd.services.keys().cloned().collect();
        services.sort();
        let native_input = device.rsd.services.contains_key(INDIGO)
            || (device.rsd.services.contains_key(DISPLAY_SERVICE)
                && device.rsd.services.contains_key(UNIVERSAL));
        let session = IphoneSession {
            device_id: device.rsd.uuid.clone(),
            services,
            native_capture: true,
            native_input,
        };
        Ok(Self(Arc::new(Inner {
            runtime: Arc::new(runtime),
            device: Mutex::new(device),
            session,
        })))
    }

    pub fn session(&self) -> &IphoneSession {
        &self.0.session
    }

    fn run<T>(
        &self,
        cancellation: &CancellationToken,
        deadline: i64,
        operation: impl AsyncFnOnce(&mut Device) -> Result<T, ProtocolError>,
    ) -> Result<T, ProtocolError> {
        check_protocol_boundary(cancellation, deadline)?;
        let mut device = loop {
            match self.0.device.try_lock() {
                Ok(device) => break device,
                Err(std::sync::TryLockError::Poisoned(_)) => return Err(service_error()),
                Err(std::sync::TryLockError::WouldBlock) => {
                    check_protocol_boundary(cancellation, deadline)?;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        };
        if device.broken {
            return Err(service_error());
        }
        let (result, keyboard_cleanup) = self.0.runtime.block_on(async {
            let result = bounded(cancellation, deadline, operation(&mut device)).await;
            // The operation may have been dropped mid-contact or mid-chord.
            HidContact::finish(&mut device.held_touch).await;
            let keyboard_cleanup =
                HidKeyboard::finish_creation(&mut device.creating_keyboard).await;
            HidKeyboard::finish(&mut device.held_keyboard).await;
            IndigoInput::finish(&mut device.input, result.is_ok()).await;
            (result, keyboard_cleanup)
        });
        if matches!(
            result,
            Err(ProtocolError::Executor(_)
                | ProtocolError::ObservationCancelled
                | ProtocolError::ObservationExpired)
        ) {
            device.broken = true;
            device.media = None;
            let mut adapter = device.adapter.clone();
            let owner = self.0.clone();
            let _ = self.0.runtime.block_on(close_after_keyboard_cleanup(
                self.0.runtime.clone(),
                keyboard_cleanup,
                async move {
                    // Keep the authenticated pairing connection alive with its tunnel.
                    let _owner = owner;
                    let _ = adapter.close().await;
                },
            ));
        }
        result
    }

    pub fn observe_screen(
        &self,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<IphoneScreen, ProtocolError> {
        self.observe_display(None, cancellation, deadline)
    }

    /// The host pairs CoreDevice's screenshot and video IDs from the same integrated display.
    pub fn observe_display(
        &self,
        display: Option<(String, i64)>,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<IphoneScreen, ProtocolError> {
        self.observe_frame(display, false, false, cancellation, deadline)
            .map(|frame| IphoneScreen {
                png: frame.bytes,
                coordinates: frame.coordinates,
            })
    }

    /// Opt-in perception for a live host. Bytes may be JPEG; a strict drag needs a PNG observation.
    /// Controls are private screen data, never part of a receipt or the operation ledger.
    pub fn observe_live(
        &self,
        display: Option<(String, i64)>,
        allow_video: bool,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<(Vec<u8>, CoordinateObservation, serde_json::Value), ProtocolError> {
        let frame = self.observe_live_with_status(display, allow_video, cancellation, deadline)?;
        Ok((frame.bytes, frame.coordinates, frame.controls))
    }

    /// As `observe_live`, with a content-free accessibility outcome for this frame.
    pub fn observe_live_with_status(
        &self,
        display: Option<(String, i64)>,
        allow_video: bool,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<IphoneLiveObservation, ProtocolError> {
        self.observe_frame(display, true, allow_video, cancellation, deadline)
    }

    fn observe_frame(
        &self,
        display: Option<(String, i64)>,
        live: bool,
        allow_video: bool,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<IphoneLiveObservation, ProtocolError> {
        self.run(cancellation, deadline, async |device| {
            if device.display != display {
                device.last = None;
                device.media = None;
                device.media_failed_at = None;
                device.input = None;
                device.changed_at = std::time::Instant::now();
                device.display = display;
            }
            device.live |= live;
            let preview = if allow_video && device.allow_dynamic_input {
                device.preview()
            } else {
                None
            };
            let route = device
                .rsd
                .services
                .get("com.apple.accessibility.axAuditDaemon.remoteAXService")
                .filter(|_| live)
                .map(|service| (device.adapter.clone(), service.port));
            let changed = device.changed_at;
            let capture_started = std::time::Instant::now();
            let mut subscription = device.controls.take();
            let screenshot = async {
                if let Some(frame) = preview {
                    return Ok(frame);
                }
                let frame = capture(device).await;
                #[cfg(any(target_os = "ios", target_os = "visionos"))]
                if device.live
                    && device.allow_dynamic_input
                    && let Some(media) = &device.media
                    && let Ok((png, _)) = &frame
                {
                    media.frames.align(changed, png);
                }
                frame
            };
            let (png, coordinates) = if let Some((adapter, port)) = route {
                ax::Subscription::during(
                    &mut subscription,
                    changed,
                    || ax::Subscription::start(adapter.clone(), port),
                    screenshot,
                )
                .await?
            } else {
                screenshot.await?
            };
            // A user can also switch apps without going through this executor.
            // Never reuse a pre-capture push across changed pixels or geometry.
            let since = if device.last.as_ref().is_some_and(|last| {
                last.snapshot_content_hash != coordinates.snapshot_content_hash
                    || last.display_geometry_hash != coordinates.display_geometry_hash
            }) {
                capture_started
            } else {
                changed
            };
            let (controls, ax_status) = match coordinates.displays.first() {
                Some(panel) if live => sample_controls(
                    &mut subscription,
                    since,
                    panel.width as f64 / panel.height as f64,
                ),
                _ => (serde_json::Value::Null, AxStatus::Unavailable),
            };
            if live {
                device.controls = subscription;
            }
            device.last = Some(coordinates.clone());
            Ok(IphoneLiveObservation {
                bytes: png,
                coordinates,
                controls,
                ax_status,
            })
        })
    }

    /// Read-only installed application discovery. No launch or activation occurs.
    pub fn applications(
        &self,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<Vec<String>, ProtocolError> {
        self.run(cancellation, deadline, async |device| {
            let mut client: AppServiceClient<Wire> = device
                .rsd
                .connect(&mut device.adapter)
                .await
                .map_err(|_| service_error())?;
            let apps = client
                .list_apps(true, true, true, false, true)
                .await
                .map_err(|_| service_error())?;
            if apps.len() > 4096 {
                return Err(service_error());
            }
            Ok(apps.into_iter().map(|app| app.bundle_identifier).collect())
        })
    }

    /// Map visible launch candidates from bundle identifiers to display names.
    /// An unavailable, oversized or slow catalog yields an empty map.
    pub fn launch_catalog(
        &self,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<std::collections::BTreeMap<String, String>, ProtocolError> {
        self.run(cancellation, deadline, async |device| {
            // An unavailable catalog must not tear down the capture and input session.
            let listing = async {
                let mut client: AppServiceClient<Wire> =
                    device.rsd.connect(&mut device.adapter).await?;
                client.list_apps(false, true, false, false, true).await
            };
            let Ok(Ok(apps)) = tokio::time::timeout(Duration::from_secs(2), listing).await else {
                return Ok(Default::default());
            };
            Ok(visible_apps(apps))
        })
    }
}

fn sample_controls(
    subscription: &mut Option<ax::Subscription>,
    since: std::time::Instant,
    aspect: f64,
) -> (serde_json::Value, AxStatus) {
    let result = match subscription {
        Some(ax) => ax.sample(since, aspect),
        None => (serde_json::Value::Null, AxStatus::Unavailable),
    };
    // A stale sample stays hidden while the healthy subscription awaits a newer push.
    if result.1 == AxStatus::GeometryMismatch {
        *subscription = None;
    }
    result
}

fn visible_apps(
    apps: Vec<idevice::core_device::AppListEntry>,
) -> std::collections::BTreeMap<String, String> {
    if apps.len() > 4096 {
        return Default::default();
    }
    apps.into_iter()
        .filter(|app| {
            !app.is_hidden
                && !app.is_internal
                && !app.is_app_clip
                && !app.name.trim().is_empty()
                && !app.bundle_identifier.is_empty()
        })
        .map(|app| (app.bundle_identifier, app.name))
        .collect()
}

async fn bounded<T>(
    cancellation: &CancellationToken,
    deadline: i64,
    future: impl Future<Output = Result<T, ProtocolError>>,
) -> Result<T, ProtocolError> {
    let duration =
        Duration::from_millis(deadline.saturating_sub(now_ms()).max(0) as u64).min(IO_TIMEOUT);
    let stop = async {
        loop {
            check_protocol_boundary(cancellation, deadline)?;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        #[allow(unreachable_code)]
        Ok::<(), ProtocolError>(())
    };
    tokio::pin!(stop);
    tokio::select! {
        result = tokio::time::timeout(duration, future) => match result {
            Ok(result) => result,
            Err(_) => {
                check_protocol_boundary(cancellation, deadline)?;
                Err(service_error())
            }
        },
        result = &mut stop => { result?; Err(service_error()) }
    }
}

async fn capture(device: &mut Device) -> Result<(Vec<u8>, CoordinateObservation), ProtocolError> {
    let display = device.display.as_ref().map(|(id, _)| id.as_str());
    let png = device
        .capture
        .take_screenshot(display, ImageFormat::Png)
        .await
        .map_err(|_| service_error())?;
    let screen = screen_from_png(png, &device.rsd.uuid)?;
    bind_display(device, screen)
}

fn bind_display(
    device: &mut Device,
    mut screen: IphoneScreen,
) -> Result<(Vec<u8>, CoordinateObservation), ProtocolError> {
    if let Some(route) = &device.display {
        let geometry = &mut screen.coordinates.display_geometry_hash;
        *geometry = hash_serializable(&(&*geometry, route))?;
    }
    if device
        .last
        .as_ref()
        .is_some_and(|last| last.display_geometry_hash != screen.coordinates.display_geometry_hash)
    {
        device.input = None;
        #[cfg(any(target_os = "ios", target_os = "visionos"))]
        if let Some(media) = &device.media {
            media.frames.invalidate_geometry();
        }
    }
    Ok((screen.png, screen.coordinates))
}

fn screen_from_png(png: Vec<u8>, device_identity: &str) -> Result<IphoneScreen, ProtocolError> {
    let (width, height, content) = image_fence(&png)?;
    screen_with_geometry(png, device_identity, width, height, content)
}

fn screen_with_geometry(
    png: Vec<u8>,
    device_identity: &str,
    width: i64,
    height: i64,
    content: String,
) -> Result<IphoneScreen, ProtocolError> {
    let displays = vec![DisplayGeometry {
        display_id: DISPLAY.into(),
        x: 0,
        y: 0,
        width,
        height,
    }];
    let geometry = hash_serializable(&(device_identity, &displays))?;
    Ok(IphoneScreen {
        png,
        coordinates: CoordinateObservation {
            protocol_version: PROTOCOL_VERSION,
            snapshot_id: format!("iphone-{}", Uuid::new_v4()),
            display_geometry_hash: geometry,
            snapshot_content_hash: content,
            observed_at_ms: now_ms(),
            displays,
        },
    })
}

fn image_fence(bytes: &[u8]) -> Result<(i64, i64, String), ProtocolError> {
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(service_error());
    }
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: 64 * 1024 * 1024,
        },
    );
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = decoder.read_info().map_err(|_| service_error())?;
    let size = reader
        .output_buffer_size()
        .filter(|size| *size <= 64 * 1024 * 1024)
        .ok_or_else(service_error)?;
    let mut pixels = vec![0; size];
    let info = reader
        .next_frame(&mut pixels)
        .map_err(|_| service_error())?;
    if info.width == 0 || info.height == 0 || info.width > 16384 || info.height > 16384 {
        return Err(service_error());
    }
    let hash = hash_serializable(&(
        info.width,
        info.height,
        format!("{:?}{:?}", info.color_type, info.bit_depth),
        hash_bytes(&pixels[..info.buffer_size()]),
    ))?;
    Ok((info.width.into(), info.height.into(), hash))
}

fn validate_fence(
    record: &CoordinateObservation,
    live: &CoordinateObservation,
    target: &TargetRef,
) -> Result<NativePoint, ProtocolError> {
    let TargetRef::Coordinates {
        x,
        y,
        display_id,
        display_geometry_hash,
        snapshot_id,
        snapshot_content_hash,
    } = target
    else {
        return Err(stale());
    };
    let display = record.displays.first().ok_or_else(stale)?;
    if record.observed_at_ms > now_ms()
        || now_ms().saturating_sub(record.observed_at_ms) > 30_000
        || snapshot_id != &record.snapshot_id
        || display_id != DISPLAY
        || display_geometry_hash != &record.display_geometry_hash
        || snapshot_content_hash != &record.snapshot_content_hash
        || live.display_geometry_hash != record.display_geometry_hash
        || *x < 0
        || *y < 0
        || *x >= display.width
        || *y >= display.height
    {
        return Err(stale());
    }
    Ok(NativePoint { x: *x, y: *y })
}

fn is_home(action: &Action) -> bool {
    matches!(action, Action::Press { key, .. } if key == "home")
}

fn address_shortcut(action: &Action) -> bool {
    matches!(action, Action::Hotkey { keys } if keys == &["command", "l"])
}

fn dynamic_input(action: &Action, enabled: bool) -> bool {
    enabled
        && (matches!(
            action,
            Action::Click { .. }
                | Action::Scroll { amount: 1, .. }
                | Action::TypeText { .. }
                | Action::Paste { .. }
        ) || is_home(action)
            || address_shortcut(action)
            || matches!(action, Action::Press { key, .. } if key == "return"))
}

fn validate_action_frame(
    record: &CoordinateObservation,
    live: &CoordinateObservation,
    target: &TargetRef,
    action: &Action,
    allow_dynamic_input: bool,
) -> Result<NativePoint, ProtocolError> {
    if !dynamic_input(action, allow_dynamic_input)
        && live.snapshot_content_hash != record.snapshot_content_hash
    {
        return Err(stale());
    }
    validate_fence(record, live, target)
}

// idevice's launch_application does not expose LaunchOptions.payloadURL.
fn link_request(bundle: &str, url: &str) -> Result<plist::Dictionary, ProtocolError> {
    use plist_macro::{plist, plist_to_xml_bytes};
    plist!({
        "applicationSpecifier": {"bundleIdentifier": {"_0": bundle}},
        "options": {
            "arguments": plist::Value::Array(Vec::new()),
            "environmentVariables": {},
            "standardIOUsesPseudoterminals": true,
            "startStopped": false,
            "terminateExisting": false,
            "activates": true,
            "user": {"active": true},
            "payloadURL": {"relative": url},
            "platformSpecificOptions": plist::Value::Data(plist_to_xml_bytes(&plist::Dictionary::new())),
        },
        "standardIOIdentifiers": {},
    })
    .into_dictionary().ok_or_else(service_error)
}

impl Executor for IphoneExecutor {
    fn capabilities(&self) -> Result<Capabilities, ProtocolError> {
        let allowed = global_input_allowed();
        let device = self.0.device.lock().map_err(|_| service_error())?;
        let mut actions = if allowed {
            self.session()
                .input_actions(device.display.as_ref().map(|(_, id)| *id))
        } else {
            Vec::new()
        };
        if allowed && self.session().has("com.apple.coredevice.appservice") {
            actions.push("application".into());
            actions.push("open".into());
        }
        let geometry = device
            .last
            .as_ref()
            .map(|last| last.display_geometry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        Ok(Capabilities {
            platform: "ios".into(),
            backend: BACKEND.into(),
            session_isolation: SessionIsolation::SharedDesktop,
            action_capabilities: actions
                .iter()
                .map(|action| ActionCapability {
                    action: action.clone(),
                    delivery_route: DeliveryRoute::Pointer,
                    background_support: BackgroundSupport::Unavailable,
                })
                .collect(),
            supported_actions: actions,
            display_geometry_hash: geometry,
            permissions: [
                ("paired_device".into(), true),
                ("native_capture".into(), true),
                ("global_input".into(), allowed),
            ]
            .into(),
        })
    }

    fn observe(&self, target: &TargetRef) -> Result<Observation, ProtocolError> {
        self.observe_with_boundary(target, &CancellationToken::default(), now_ms() + 15_000)
    }

    fn observe_with_boundary(
        &self,
        _target: &TargetRef,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<Observation, ProtocolError> {
        self.run(cancellation, deadline, async |device| {
            let (_, live) = capture(device).await?;
            Ok(Observation {
                evidence: Evidence {
                    observation_hash: live.snapshot_content_hash,
                    target_fingerprint_hash: None,
                    display_geometry_hash: live.display_geometry_hash,
                    observed_at_ms: live.observed_at_ms,
                },
                element: None,
                state: json!({}),
            })
        })
    }

    fn resolve(&self, target: &TargetRef) -> Result<ResolvedTarget, ProtocolError> {
        self.resolve_with_boundary(target, &CancellationToken::default(), now_ms() + 15_000)
    }

    fn resolve_with_boundary(
        &self,
        target: &TargetRef,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<ResolvedTarget, ProtocolError> {
        if matches!(target, TargetRef::None) {
            check_protocol_boundary(cancellation, deadline)?;
            return Ok(ResolvedTarget::None);
        }
        self.run(cancellation, deadline, async |device| {
            let record = device.last.clone().ok_or_else(stale)?;
            validate_fence(&record, &record, target)?;
            if !device.allow_dynamic_input {
                let (_, live) = capture(device).await?;
                if live.snapshot_content_hash != record.snapshot_content_hash
                    || live.display_geometry_hash != record.display_geometry_hash
                {
                    return Err(stale());
                }
            }
            Ok(ResolvedTarget::IphoneCoordinates(target.clone()))
        })
    }

    fn dispatch(
        &self,
        action: &Action,
        target: &ResolvedTarget,
        verification: &VerificationPolicy,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<DispatchReceipt, DispatchError> {
        let fail = |code, effect| DispatchError {
            message: "iPhone action did not complete".into(),
            code,
            effect,
        };
        if !global_input_allowed() {
            return Err(fail(
                FailureCode::PermissionDenied,
                EffectKnowledge::NoEffect,
            ));
        }
        if !matches!(
            verification,
            VerificationPolicy::None | VerificationPolicy::SnapshotChanged
        ) {
            return Err(fail(FailureCode::Unsupported, EffectKnowledge::NoEffect));
        }
        let mut started = false;
        let mut fallback_chain = Vec::new();
        let result = self.run(cancellation, deadline, async |device| {
            validate_action(action, self.session().has_pasteboard())?;
            if let (
                Action::Open {
                    target: url,
                    app: Some(bundle),
                    ..
                },
                ResolvedTarget::None,
            ) = (action, target)
            {
                let service = device
                    .rsd
                    .services
                    .get("com.apple.coredevice.appservice")
                    .ok_or_else(service_error)?;
                let stream = device
                    .adapter
                    .connect_to_service_port(service.port)
                    .await
                    .map_err(|_| service_error())?;
                let mut app = CoreDeviceServiceClient::new(stream)
                    .await
                    .map_err(|_| service_error())?;
                let input = link_request(bundle, url)?;
                check_protocol_boundary(cancellation, deadline)?;
                started = true;
                let reply = app
                    .invoke_with_plist("com.apple.coredevice.feature.launchapplication", input)
                    .await
                    .map_err(|_| service_error())?;
                reply
                    .as_dictionary()
                    .and_then(|d| d.get("processToken"))
                    .and_then(plist::Value::as_dictionary)
                    .ok_or_else(service_error)?;
                device.changed_at = std::time::Instant::now();
                return Ok(());
            }
            if let (Action::Application { name, .. }, ResolvedTarget::None) = (action, target) {
                let mut app: AppServiceClient<Wire> = device
                    .rsd
                    .connect(&mut device.adapter)
                    .await
                    .map_err(|_| service_error())?;
                check_protocol_boundary(cancellation, deadline)?;
                started = true;
                app.launch_application(name, &[], false, false, None, None, None)
                    .await
                    .map_err(|_| service_error())?;
                device.changed_at = std::time::Instant::now();
                return Ok(());
            }
            let ResolvedTarget::IphoneCoordinates(target) = target else {
                return Err(ProtocolError::InvalidRequest(
                    "iPhone action requires a fenced coordinate".into(),
                ));
            };
            if !self
                .session()
                .supports_input(action, device.display.as_ref().map(|(_, id)| *id))
            {
                return Err(ProtocolError::InvalidRequest(
                    "missing iPhone input service".into(),
                ));
            }
            let record = device.last.clone().ok_or_else(stale)?;
            let point = validate_fence(&record, &record, target)?;
            swipe_destination(action, &point, &record)?;
            if !dynamic_input(action, device.allow_dynamic_input) {
                let (_, live) = capture(device).await?;
                validate_action_frame(&record, &live, target, action, device.allow_dynamic_input)?;
            }
            // Stream negotiation itself is an externally visible device effect.
            check_protocol_boundary(cancellation, deadline)?;
            let fallback_allowed =
                is_home(action) || dynamic_input(action, device.allow_dynamic_input);
            if !self.session().has(DISPLAY_SERVICE) {
                fallback_chain.push("iphone_hid_without_stream".into());
            } else if fallback_allowed
                && device
                    .media_failed_at
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(30))
            {
                fallback_chain.push("iphone_media_cooldown".into());
                fallback_chain.push("iphone_hid_without_stream".into());
            } else if device
                .media
                .as_ref()
                .is_none_or(|media| media.video.is_finished())
            {
                started = true;
                // Video can rematch input devices even if the first frame times out.
                device.media = None;
                device.input = None;
                // No input has been sent yet. Some phones still route HID without
                // a display stream. Keep the final capture and fence in perform.
                use tracing::instrument::WithSubscriber;
                match Media::start(device)
                    .with_subscriber(tracing::subscriber::NoSubscriber::default())
                    .await
                {
                    Ok(media) => {
                        device.media_failed_at = None;
                        device.media = Some(media);
                    }
                    Err(stage) if fallback_allowed => {
                        device.media_failed_at = Some(std::time::Instant::now());
                        fallback_chain.push(stage.into());
                        fallback_chain.push("iphone_hid_without_stream".into());
                    }
                    Err(_) => return Err(service_error()),
                }
            }
            check_protocol_boundary(cancellation, deadline)?;
            let result = perform(
                device,
                action,
                target,
                cancellation,
                deadline,
                &mut started,
                &mut fallback_chain,
            )
            .await;
            device.changed_at = std::time::Instant::now();
            result
        });
        match result {
            Ok(()) => Ok(DispatchReceipt {
                backend: BACKEND.into(),
                fallback_chain,
            }),
            Err(error) => {
                let effect = if started {
                    EffectKnowledge::Unknown
                } else {
                    match error {
                        ProtocolError::ObservationCancelled => {
                            EffectKnowledge::CancelledBeforeEffect
                        }
                        ProtocolError::ObservationExpired => EffectKnowledge::ExpiredBeforeEffect,
                        _ => EffectKnowledge::NoEffect,
                    }
                };
                let code = match error {
                    ProtocolError::StaleTarget(_) => FailureCode::StaleTarget,
                    ProtocolError::InvalidRequest(_) => FailureCode::Unsupported,
                    _ => FailureCode::DispatchFailed,
                };
                Err(fail(code, effect))
            }
        }
    }
}

fn direct_text(action: &Action) -> bool {
    matches!(action, Action::TypeText { text, press_return: false, .. }
        if (1..=128).contains(&text.len()) && text.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'.' | b'-' | b'/')))
}

fn valid_bundle(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn click_duration(action: &Action) -> Option<Duration> {
    match action {
        Action::Click {
            button: MouseButton::Left,
            count: 1,
            ..
        } => Some(Duration::from_millis(50)),
        Action::Click {
            button: MouseButton::Right,
            count: 1,
            allow_coordinate_fallback: false,
        } => Some(Duration::from_millis(700)),
        _ => None,
    }
}

fn validate_action(action: &Action, has_pasteboard: bool) -> Result<(), ProtocolError> {
    let valid = match action {
        Action::Click { .. } => click_duration(action).is_some(),
        Action::Drag {
            button: MouseButton::Left,
            ..
        } => true,
        Action::Scroll { amount: 1, .. } => true,
        Action::Hotkey { .. } => address_shortcut(action),
        Action::Press {
            key,
            count: 1,
            delay_ms: None,
        } => ["home", "return", "backspace", "escape"].contains(&key.as_str()),
        Action::Paste { text }
        | Action::TypeText {
            text,
            clear: false,
            delay_ms: None,
            ..
        } => {
            (1..=praefectus::MAX_INPUT_TEXT_BYTES).contains(&text.len())
                && (has_pasteboard || direct_text(action))
        }
        Action::Application {
            operation: ApplicationOperation::Launch,
            name,
        } => valid_bundle(name),
        Action::Open {
            target,
            app: Some(bundle),
            no_focus: false,
        } => {
            valid_bundle(bundle)
                && !target.contains(['\\', '\r', '\n', '\0', ' '])
                && target.split_once("://").is_some_and(|(scheme, rest)| {
                    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                        && scheme
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
                        && !matches!(
                            scheme.to_ascii_lowercase().as_str(),
                            "file" | "javascript" | "data"
                        )
                        && rest
                            .split(['/', '?', '#'])
                            .next()
                            .is_some_and(|host| !host.is_empty() && !host.contains('@'))
                })
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(ProtocolError::InvalidRequest(
            "unsupported iPhone action variant".into(),
        ))
    }
}

struct Media {
    audio: JoinHandle<()>,
    video: JoinHandle<()>,
    #[cfg(any(target_os = "ios", target_os = "visionos"))]
    frames: video::Frames,
    _client: DisplayServiceClient<Wire>,
}

impl Media {
    // Match the Device Hub controller profile in idevice's coredevice_stream tool.
    fn offers(ssrc: u32) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        let info = CallInfoBlob {
            client_version: 1,
            device_type: "Mac17,7".into(),
            framework_version: "2205.3.1".into(),
            os_version: "25F71".into(),
            ..Default::default()
        };
        let call_id = || Uuid::new_v4().to_string().to_ascii_uppercase();
        let audio =
            build_screen_audio_offer(&call_id(), &info).map_err(|_| "iphone_media_audio_offer")?;
        let video = build_screen_video_offer(&call_id(), &info, ssrc)
            .map_err(|_| "iphone_media_video_offer")?;
        Ok((audio, video))
    }

    async fn start(device: &mut Device) -> Result<Self, &'static str> {
        let mut client: DisplayServiceClient<Wire> = device
            .rsd
            .connect(&mut device.adapter)
            .await
            .map_err(|_| "iphone_media_connect")?;
        let audio = device
            .adapter
            .bind_udp(0)
            .await
            .map_err(|_| "iphone_media_audio_bind")?;
        let video = device
            .adapter
            .bind_udp(0)
            .await
            .map_err(|_| "iphone_media_video_bind")?;
        let receiver = device.adapter.host_ip().to_string();
        let sender = device.adapter.peer_ip().to_string();
        let session = Uuid::new_v4();
        let ssrc = Uuid::new_v4().as_u128() as u32;
        let (audio_offer, video_offer) = Self::offers(ssrc)?;
        // Audio establishes the shared session and its screen video rules.
        client
            .start_media_stream(build_start_audio_parameters(
                &receiver,
                audio.local_port(),
                &sender,
                50000,
                audio_offer,
                140,
                session,
            ))
            .await
            .map_err(Self::audio_failure)?;
        client
            .start_media_stream(build_start_video_parameters(
                &receiver,
                video.local_port(),
                &sender,
                50001,
                video_offer,
                140,
                device.display.as_ref().map_or(1, |(_, id)| *id),
                session,
            ))
            .await
            .map_err(|_| "iphone_media_video_start")?;
        // HID accepts writes even if the display stream hasn't started routing input.
        let first = tokio::time::timeout(Duration::from_secs(3), video.recv())
            .await
            .map_err(|_| "iphone_media_video_timeout")?
            .map_err(|_| "iphone_media_video_recv")?;
        #[cfg(any(target_os = "ios", target_os = "visionos"))]
        let frames = video::Frames::default();
        #[cfg(any(target_os = "ios", target_os = "visionos"))]
        let reader = frames.clone();
        #[cfg(any(target_os = "ios", target_os = "visionos"))]
        let decode = device.live && device.allow_dynamic_input;
        let media = Self {
            audio: tokio::spawn(async move { while audio.recv().await.is_ok() {} }),
            video: tokio::spawn(async move {
                #[cfg(any(target_os = "ios", target_os = "visionos"))]
                if decode {
                    return reader.receive(&video, first, ssrc).await;
                }
                drop(first);
                while video.recv().await.is_ok() {}
            }),
            #[cfg(any(target_os = "ios", target_os = "visionos"))]
            frames,
            _client: client,
        };
        // Drain the first keyframe while backboardd rematches input devices.
        tokio::time::sleep(Duration::from_millis(300)).await;
        Ok(media)
    }

    fn audio_failure(error: idevice::IdeviceError) -> &'static str {
        use idevice::core_device::CoreDeviceError;
        match error {
            idevice::IdeviceError::CoreDevice(CoreDeviceError::DeviceError(_)) => {
                "iphone_media_audio_refused"
            }
            idevice::IdeviceError::CoreDevice(
                CoreDeviceError::MissingField(_) | CoreDeviceError::MalformedField(_),
            )
            | idevice::IdeviceError::UnexpectedResponse(_) => "iphone_media_audio_reply",
            idevice::IdeviceError::Socket(_) | idevice::IdeviceError::Timeout => {
                "iphone_media_audio_io"
            }
            _ => "iphone_media_audio_start",
        }
    }
}
impl Drop for Media {
    fn drop(&mut self) {
        self.audio.abort();
        self.video.abort();
    }
}

struct HidContact {
    client: UniversalHidServiceClient<Wire>,
    x: u16,
    y: u16,
}

impl HidContact {
    async fn drag(
        self,
        slot: &mut Option<Self>,
        end: (u16, u16),
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<(), ProtocolError> {
        let (start_x, start_y) = (self.x, self.y);
        let contact = slot.insert(self);
        for i in 0..=20 {
            check_protocol_boundary(cancellation, deadline)?;
            let t = i as f64 / 20.0;
            contact.x = (start_x as f64 + (end.0 as f64 - start_x as f64) * t).round() as u16;
            contact.y = (start_y as f64 + (end.1 as f64 - start_y as f64) * t).round() as u16;
            contact
                .client
                .send_touchscreen(TOUCHSCREEN_STATE_CONTACT, contact.x, contact.y, None)
                .await
                .map_err(|_| service_error())?;
            if i < 20 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        contact.release().await?;
        *slot = None;
        Ok(())
    }

    async fn hold(self, slot: &mut Option<Self>, duration: Duration) -> Result<(), ProtocolError> {
        // Keep the wire outside the cancellable future until lift succeeds.
        let contact = slot.insert(self);
        contact
            .client
            .send_touchscreen(TOUCHSCREEN_STATE_CONTACT, contact.x, contact.y, None)
            .await
            .map_err(|_| service_error())?;
        tokio::time::sleep(duration).await;
        contact.release().await?;
        *slot = None;
        Ok(())
    }

    async fn finish(slot: &mut Option<Self>) {
        if let Some(mut contact) = slot.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), contact.release()).await;
        }
    }

    async fn release(&mut self) -> Result<(), ProtocolError> {
        self.client
            .send_touchscreen(TOUCHSCREEN_STATE_RELEASE, self.x, self.y, None)
            .await
            .map_err(|_| service_error())
    }
}

#[derive(Clone, Copy)]
enum IndigoKey {
    Home,
    Keyboard(u64),
    Contact { display: u64, x: f64, y: f64 },
}

struct IndigoInput {
    client: IndigoHidClient<Wire>,
    held: Vec<IndigoKey>,
}

impl IndigoInput {
    fn new(client: IndigoHidClient<Wire>) -> Self {
        Self {
            client,
            held: Vec::new(),
        }
    }

    async fn finish(slot: &mut Option<Self>, success: bool) {
        if success && slot.as_ref().is_none_or(|input| input.held.is_empty()) {
            return;
        }
        if let Some(mut input) = slot.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), input.release()).await;
        }
    }

    async fn send(&mut self, key: IndigoKey, state: ButtonState) -> Result<(), ProtocolError> {
        match key {
            IndigoKey::Home => self.client.send_button(0x0c, 0x40, state).await,
            IndigoKey::Keyboard(usage) => self.client.send_keyboard(usage, state).await,
            IndigoKey::Contact { display, x, y } => {
                self.client
                    .send_digitizer(
                        (x, y),
                        None,
                        match state {
                            ButtonState::Down => DigitizerEventType::Start,
                            ButtonState::Up => DigitizerEventType::End,
                        },
                        DigitizerEdge::None,
                        DigitizerTarget::Display(display),
                    )
                    .await
            }
        }
        .map_err(|_| service_error())
    }

    async fn press(&mut self, key: IndigoKey) -> Result<(), ProtocolError> {
        // A cancelled write may already have reached the device.
        self.held.push(key);
        self.send(key, ButtonState::Down).await
    }

    async fn hold(&mut self, key: IndigoKey, duration: Duration) -> Result<(), ProtocolError> {
        self.press(key).await?;
        tokio::time::sleep(duration).await;
        self.release().await
    }

    async fn swipe(
        &mut self,
        destination: &NativePoint,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<(), ProtocolError> {
        let Some(IndigoKey::Contact { display, x, y }) = self.held.last_mut() else {
            return Err(service_error());
        };
        let (start_x, start_y) = (*x, *y);
        let (dx, dy) = (
            destination.x as f64 - start_x,
            destination.y as f64 - start_y,
        );
        for i in 1..=20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            check_protocol_boundary(cancellation, deadline)?;
            *x = start_x + dx * f64::from(i) / 20.0;
            *y = start_y + dy * f64::from(i) / 20.0;
            self.client
                .send_digitizer(
                    (*x, *y),
                    None,
                    DigitizerEventType::Position,
                    DigitizerEdge::None,
                    DigitizerTarget::Display(*display),
                )
                .await
                .map_err(|_| service_error())?;
        }
        Ok(())
    }

    async fn release(&mut self) -> Result<(), ProtocolError> {
        while let Some(&key) = self.held.last() {
            self.send(key, ButtonState::Up).await?;
            self.held.pop();
        }
        Ok(())
    }
}

fn swipe_destination(
    action: &Action,
    start: &NativePoint,
    record: &CoordinateObservation,
) -> Result<Option<NativePoint>, ProtocolError> {
    let panel = record.displays.first().ok_or_else(stale)?;
    let mut end = start.clone();
    match action {
        Action::Drag { to, .. } => end = validate_fence(record, record, to)?,
        Action::Scroll { direction, .. } => match direction {
            Direction::Down => end.y -= panel.height / 4,
            Direction::Up => end.y += panel.height / 4,
            Direction::Right => end.x -= panel.width / 4,
            Direction::Left => end.x += panel.width / 4,
        },
        _ => return Ok(None),
    }
    // Clipping at the edge can turn the requested swipe into a tap.
    if !(0..panel.width).contains(&end.x)
        || !(0..panel.height).contains(&end.y)
        || hid_point(start, panel) == hid_point(&end, panel)
    {
        return Err(ProtocolError::InvalidRequest(
            "insufficient swipe travel".into(),
        ));
    }
    Ok(Some(end))
}

// A video stream does not give raw mainTouchscreen reports a display selector.
fn contact_display(display: Option<i64>, action: &Action) -> Option<u64> {
    match (display, action) {
        (Some(id), Action::Click { .. } | Action::Scroll { .. } | Action::Drag { .. })
            if id > 1 =>
        {
            Some(id as u64)
        }
        _ => None,
    }
}

fn indigo_only(action: &Action, contact_display: Option<u64>) -> bool {
    contact_display.is_some()
        || is_home(action)
        || address_shortcut(action)
        || matches!(action, Action::Press { key, .. } if key == "return")
}

async fn perform(
    device: &mut Device,
    action: &Action,
    target: &TargetRef,
    cancellation: &CancellationToken,
    deadline: i64,
    started: &mut bool,
    fallback_chain: &mut Vec<String>,
) -> Result<(), ProtocolError> {
    // Open the required services before the final frame check.
    let contact_display = contact_display(device.display.as_ref().map(|(_, id)| *id), action);
    let indigo_only = indigo_only(action, contact_display);
    let touch: Option<UniversalHidServiceClient<Wire>> = if indigo_only {
        None
    } else {
        Some(
            device
                .rsd
                .connect(&mut device.adapter)
                .await
                .map_err(|_| service_error())?,
        )
    };
    if (indigo_only || direct_text(action)) && device.input.is_none() {
        let client = device
            .rsd
            .connect(&mut device.adapter)
            .await
            .map_err(|_| service_error())?;
        device.input = Some(IndigoInput::new(client));
    }
    let record = device.last.clone().ok_or_else(stale)?;
    // Dynamic actions need fresh geometry, not a second full transfer of the pixels.
    let panel = record.displays.first().ok_or_else(stale)?;
    let dynamic = device.live && dynamic_input(action, device.allow_dynamic_input);
    let point = if dynamic && displays::confirms_geometry(device, panel.width, panel.height).await {
        validate_fence(&record, &record, target)?
    } else {
        if dynamic {
            fallback_chain.push("iphone_geometry_from_png".into());
        }
        let (_, live) = capture(device).await?;
        validate_action_frame(&record, &live, target, action, device.allow_dynamic_input)?
    };
    let destination = swipe_destination(action, &point, &record)?;
    let Some(mut touch) = touch else {
        check_protocol_boundary(cancellation, deadline)?;
        let input = device.input.as_mut().ok_or_else(service_error)?;
        *started = true;
        if let Some(display) = contact_display {
            let key = IndigoKey::Contact {
                display,
                x: point.x as f64,
                y: point.y as f64,
            };
            if let Some(duration) = click_duration(action) {
                return input.hold(key, duration).await;
            }
            let end = destination.as_ref().ok_or_else(stale)?;
            input.press(key).await?;
            input.swipe(end, cancellation, deadline).await?;
            return input.release().await;
        }
        if address_shortcut(action) {
            input.press(IndigoKey::Keyboard(0xe3)).await?;
            check_protocol_boundary(cancellation, deadline)?;
            input.press(IndigoKey::Keyboard(0x0f)).await?;
        } else if is_home(action) {
            input.press(IndigoKey::Home).await?;
        } else {
            input.press(IndigoKey::Keyboard(0x28)).await?;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        input.release().await?;
        tokio::time::sleep(Duration::from_millis(80)).await;
        return Ok(());
    };
    let display = &device.last.as_ref().ok_or_else(stale)?.displays[0];
    let (x, y) = hid_point(&point, display);
    check_protocol_boundary(cancellation, deadline)?;
    *started = true;
    match action {
        Action::Click { .. } => {
            let duration = click_duration(action).ok_or_else(service_error)?;
            HidContact {
                client: touch,
                x,
                y,
            }
            .hold(&mut device.held_touch, duration)
            .await
        }
        Action::Drag { .. } | Action::Scroll { .. } => {
            let end = hid_point(destination.as_ref().ok_or_else(stale)?, display);
            HidContact {
                client: touch,
                x,
                y,
            }
            .drag(&mut device.held_touch, end, cancellation, deadline)
            .await
        }
        Action::Press { key, .. } => {
            let code = match key.as_str() {
                "backspace" => 0x2a,
                _ => 0x29,
            };
            keyboard(device, touch, &[code], cancellation, deadline)
                .await
                .map(drop)
        }
        Action::TypeText { text, .. } if direct_text(action) => {
            let input = device.input.as_mut().ok_or_else(service_error)?;
            for c in text.bytes() {
                check_protocol_boundary(cancellation, deadline)?;
                let usage = match c {
                    b' ' => 0x2c,
                    b'-' => 0x2d,
                    b'.' => 0x37,
                    b'/' => 0x38,
                    b'0' => 0x27,
                    b'1'..=b'9' => c - b'1' + 0x1e,
                    _ => c.to_ascii_lowercase() - b'a' + 4,
                };
                if c.is_ascii_uppercase() {
                    input.press(IndigoKey::Keyboard(0xe1)).await?;
                    check_protocol_boundary(cancellation, deadline)?;
                }
                input.press(IndigoKey::Keyboard(usage.into())).await?;
                input.release().await?;
                tokio::time::sleep(Duration::from_millis(12)).await;
            }
            touch
                .list_connected_services()
                .await
                .map_err(|_| service_error())?;
            Ok(())
        }
        Action::Paste { text } | Action::TypeText { text, .. } => {
            let mut paste: PasteboardServiceClient<Wire> = device
                .rsd
                .connect(&mut device.adapter)
                .await
                .map_err(|_| service_error())?;
            check_protocol_boundary(cancellation, deadline)?;
            paste
                .set_text(text, "com.apple.UIKit.pboard.general")
                .await
                .map_err(|_| service_error())?;
            check_protocol_boundary(cancellation, deadline)?;
            let client = keyboard(device, touch, &[0xe3, 0x19], cancellation, deadline).await?;
            if matches!(
                action,
                Action::TypeText {
                    press_return: true,
                    ..
                }
            ) {
                check_protocol_boundary(cancellation, deadline)?;
                keyboard(device, client, &[0x28], cancellation, deadline).await?;
            }
            Ok(())
        }
        _ => Err(service_error()),
    }
}

fn hid_point(point: &NativePoint, display: &DisplayGeometry) -> (u16, u16) {
    let axis = |pixel: i64, size: i64| {
        let span = (size - 1).max(1);
        ((pixel * i64::from(u16::MAX) + span / 2) / span) as u16
    };
    (axis(point.x, display.width), axis(point.y, display.height))
}

struct HidKeyboard {
    client: UniversalHidServiceClient<Wire>,
    service: MainKeyboardService,
}

impl HidKeyboard {
    async fn create(
        mut client: UniversalHidServiceClient<Wire>,
        pending: &mut Option<JoinHandle<Result<Self, ProtocolError>>>,
        held: &mut Option<Self>,
    ) -> Result<(), ProtocolError> {
        // The constructor owns a remote service before it returns a handle.
        // Keep its task outside the cancellable operation; it never sends keys.
        let creation = pending.insert(tokio::spawn(async move {
            let service = tokio::time::timeout(IO_TIMEOUT, client.create_main_keyboard())
                .await
                .map_err(|_| service_error())?
                .map_err(|_| service_error())?;
            Ok(Self { client, service })
        }));
        let result = creation.await;
        // No suspension between consuming the task result and storing ownership.
        *pending = None;
        *held = Some(result.map_err(|_| service_error())??);
        Ok(())
    }

    async fn finish_creation(
        pending: &mut Option<JoinHandle<Result<Self, ProtocolError>>>,
    ) -> Option<JoinHandle<()>> {
        if let Some(creation) = pending.take() {
            let mut cleanup = tokio::spawn(async move {
                if let Ok(Ok(keyboard)) = creation.await {
                    Self::finish(&mut Some(keyboard)).await;
                }
            });
            // Return late cleanup ownership so transport shutdown can follow it.
            // Runtime shutdown, missing identity, or failed I/O can prevent cleanup.
            if tokio::time::timeout(Duration::from_millis(500), &mut cleanup)
                .await
                .is_err()
            {
                return Some(cleanup);
            }
        }
        None
    }

    async fn finish(slot: &mut Option<Self>) {
        if let Some(mut keyboard) = slot.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), keyboard.release()).await;
        }
    }

    async fn release(&mut self) -> Result<(), ProtocolError> {
        // The dependency resets first and attempts removal even if reset fails.
        self.client
            .remove_main_keyboard(&mut self.service)
            .await
            .map_err(|_| service_error())
    }
}

async fn close_after_keyboard_cleanup(
    runtime: Arc<Runtime>,
    cleanup: Option<JoinHandle<()>>,
    close: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<Option<std::thread::JoinHandle<()>>> {
    close_after_keyboard_cleanup_with_spawn(runtime, cleanup, close, |worker| {
        std::thread::Builder::new()
            .name("iphone-keyboard-cleanup".into())
            .spawn(worker)
    })
    .await
}

async fn close_after_keyboard_cleanup_with_spawn(
    runtime: Arc<Runtime>,
    cleanup: Option<JoinHandle<()>>,
    close: impl Future<Output = ()> + Send + 'static,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
) -> std::io::Result<Option<std::thread::JoinHandle<()>>> {
    if let Some(cleanup) = cleanup {
        // Retain the runtime and adapter through ordinary executor destruction.
        // Creation is bounded by IO_TIMEOUT and removal by 500 ms. The final
        // runtime owner must drop outside Tokio, after block_on has returned.
        let (send, receive) = std::sync::mpsc::sync_channel::<(Arc<Runtime>, JoinHandle<()>, _)>(1);
        let worker = spawn(Box::new(move || {
            if let Ok((runtime, cleanup, close)) = receive.recv() {
                runtime.block_on(async move {
                    let _ = cleanup.await;
                    close.await;
                });
            }
        }));
        // Do not put ownership into a closure that spawn may discard on error.
        let payload = (runtime, cleanup, close);
        let (error, (_runtime, cleanup, close)) = match worker {
            Ok(worker) => match send.send(payload) {
                Ok(()) => return Ok(Some(worker)),
                Err(payload) => (
                    std::io::Error::other("keyboard cleanup worker stopped before handoff"),
                    payload.0,
                ),
            },
            Err(error) => (error, payload),
        };
        // Resource exhaustion costs a bounded foreground wait, not lost cleanup.
        let _ = cleanup.await;
        close.await;
        Err(error)
    } else {
        close.await;
        Ok(None)
    }
}

async fn keyboard(
    device: &mut Device,
    client: UniversalHidServiceClient<Wire>,
    usages: &[u16],
    cancellation: &CancellationToken,
    deadline: i64,
) -> Result<UniversalHidServiceClient<Wire>, ProtocolError> {
    check_protocol_boundary(cancellation, deadline)?;
    HidKeyboard::create(
        client,
        &mut device.creating_keyboard,
        &mut device.held_keyboard,
    )
    .await?;
    let keyboard = device.held_keyboard.as_mut().ok_or_else(service_error)?;
    check_protocol_boundary(cancellation, deadline)?;
    let usages = usages
        .iter()
        .map(|code| KeyboardUsage::new(*code))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| service_error())?;
    keyboard
        .client
        .set_main_keyboard_usages(&mut keyboard.service, usages)
        .await
        .map_err(|_| service_error())?;
    keyboard.release().await?;
    Ok(device
        .held_keyboard
        .take()
        .ok_or_else(service_error)?
        .client)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_failures_never_include_device_details() {
        use idevice::core_device::CoreDeviceError;
        assert_eq!(
            Media::audio_failure(CoreDeviceError::DeviceError("private".into()).into()),
            "iphone_media_audio_refused"
        );
        assert_eq!(
            Media::audio_failure(CoreDeviceError::MissingField("private").into()),
            "iphone_media_audio_reply"
        );
        assert_eq!(
            Media::audio_failure(idevice::IdeviceError::Timeout),
            "iphone_media_audio_io"
        );
    }

    #[test]
    fn screen_offers_use_distinct_calls_and_the_same_controller_profile() {
        let (audio, video) = Media::offers(42).unwrap();
        let parse = |bytes: &[u8], mode| {
            let offer: plist::Dictionary = plist::from_bytes(bytes).unwrap();
            assert_eq!(
                offer["avcMediaStreamNegotiatorMode"].as_signed_integer(),
                Some(mode)
            );
            let id = offer["avcMediaStreamOptionCallID"].as_string().unwrap();
            assert_eq!(
                id,
                Uuid::parse_str(id)
                    .unwrap()
                    .to_string()
                    .to_ascii_uppercase()
            );
            let profile = offer["avcMediaStreamOptionRemoteEndpointInfo"]
                .as_data()
                .unwrap();
            assert_eq!(
                profile,
                b"\x08\x00\x10\x01\x1a\x07Mac17,7\x22\x082205.3.1\x2a\x0525F71"
            );
            id.to_owned()
        };
        assert_ne!(parse(&audio, 6), parse(&video, 5));
    }

    #[test]
    fn links_require_an_app_and_preserve_the_destination() {
        let url = "https://example.org/A?x=1&y=2#part";
        let bundle = "com.apple.mobilesafari";
        let open = |target: &str, app: Option<String>| Action::Open {
            target: target.into(),
            app,
            no_focus: false,
        };
        assert!(validate_action(&open(url, None), false).is_err());
        for invalid in [
            "file:///tmp/a",
            "data://host",
            "javascript://a",
            "https://u:p@example.org",
            "no scheme",
        ] {
            assert!(validate_action(&open(invalid, Some(bundle.into())), false).is_err());
        }
        for link in [url, "maps://search?q=test"] {
            assert!(validate_action(&open(link, Some(bundle.into())), false).is_ok());
            let request = link_request(bundle, link).unwrap();
            let options = request["options"].as_dictionary().unwrap();
            assert_eq!(
                options["payloadURL"].as_dictionary().unwrap()["relative"].as_string(),
                Some(link)
            );
            assert_eq!(options["terminateExisting"].as_boolean(), Some(false));
        }
    }

    #[test]
    fn launch_catalog_excludes_hidden_internal_and_clip_entries() {
        let entry = |id: &str| idevice::core_device::AppListEntry {
            name: "Example".into(),
            bundle_identifier: id.into(),
            path: String::new(),
            is_removable: true,
            is_first_party: false,
            is_developer_app: false,
            bundle_version: None,
            version: None,
            is_hidden: false,
            is_internal: false,
            is_app_clip: false,
        };
        let mut hidden = entry("hidden");
        hidden.is_hidden = true;
        let mut internal = entry("internal");
        internal.is_internal = true;
        let mut clip = entry("clip");
        clip.is_app_clip = true;
        let catalog = visible_apps(vec![entry("visible"), hidden, internal, clip]);
        assert_eq!(catalog, [("visible".into(), "Example".into())].into());
    }

    async fn indigo_wire() -> (IndigoInput, tokio::io::DuplexStream) {
        let (tx, rx) = tokio::io::duplex(8192);
        let xpc = idevice::xpc::RemoteXpcClient::new(Box::new(tx) as Wire)
            .await
            .unwrap();
        (IndigoInput::new(IndigoHidClient::new(xpc)), rx)
    }

    async fn keyboard_peer(peer: tokio::io::DuplexStream) -> Vec<String> {
        keyboard_peer_paused(peer, None).await
    }

    async fn keyboard_peer_paused(
        mut peer: tokio::io::DuplexStream,
        mut confirmation: Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<bool>,
        )>,
    ) -> Vec<String> {
        use idevice::xpc::{XPCMessage, XPCObject};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut magic = [0; 24];
        peer.read_exact(&mut magic).await.unwrap();
        let mut surface = None;
        let mut events = Vec::new();
        loop {
            let mut header = [0; 9];
            if peer.read_exact(&mut header).await.is_err() {
                break;
            }
            let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            let mut bytes = vec![0; length];
            peer.read_exact(&mut bytes).await.unwrap();
            if header[3] == 8 {
                // HTTP/2 WINDOW_UPDATE
                continue;
            }
            assert_eq!(header[3], 0); // HTTP/2 DATA
            let message = XPCMessage::decode(&bytes).unwrap().message.unwrap();
            let payload = message.as_dictionary().unwrap()["payload"]
                .as_dictionary()
                .unwrap();
            let operation = payload.keys().next().unwrap().clone();
            let response = match operation.as_str() {
                "createService" => {
                    let created = payload["createService"].as_dictionary().unwrap()["_0"].clone();
                    let id = created.as_dictionary().unwrap()["_ServiceID"].clone();
                    surface = Some(created);
                    Some(idevice::xpc!({ "serviceID": id }))
                }
                "connectedServices" => {
                    // This request proves creation was acknowledged, but the
                    // dependency cannot return its handle until we reply.
                    if let Some((entered, resume)) = confirmation.take() {
                        entered.send(()).unwrap();
                        if !resume.await.unwrap_or(true) {
                            surface = None;
                        }
                    }
                    Some(idevice::xpc!({
                        "connectedServices": XPCObject::Array(surface.iter().cloned().collect())
                    }))
                }
                "removeService" => {
                    surface = None;
                    None
                }
                "send" | "resetGestureState" => None,
                _ => panic!("unexpected synthetic HID operation"),
            };
            events.push(operation);
            if let Some(response) = response {
                let bytes = XPCMessage::new(None, Some(response), Some(1))
                    .encode(1)
                    .unwrap();
                let mut header = vec![0, 0, 0, 0, 0, 0, 0, 0, 3];
                header[..3].copy_from_slice(&u32::to_be_bytes(bytes.len() as u32)[1..]);
                if peer.write_all(&header).await.is_err() || peer.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        }
        events
    }

    #[test]
    fn keyboard_creation_cleanup_survives_stop_before_handle_return() {
        let runtime = Arc::new(Runtime::new().unwrap());
        runtime.block_on(async {
            for mode in ["cancel", "deadline", "late", "late_deadline", "late_error", "ready", "confirmation_error"] {
                let (tx, peer) = tokio::io::duplex(65536);
                let (entered_tx, entered) = tokio::sync::oneshot::channel();
                let (resume, resume_rx) = tokio::sync::oneshot::channel();
                let mock = tokio::spawn(keyboard_peer_paused(
                    peer,
                    Some((entered_tx, resume_rx)),
                ));
                let xpc = idevice::xpc::RemoteXpcClient::new(Box::new(tx) as Wire)
                    .await
                    .unwrap();
                let mut pending = None;
                let mut held = None;
                let token = CancellationToken::default();
                let expired = matches!(mode, "deadline" | "late_deadline");
                let confirm = !matches!(mode, "confirmation_error" | "late_error");
                {
                    let operation = async {
                        HidKeyboard::create(
                            UniversalHidServiceClient::new(xpc),
                            &mut pending,
                            &mut held,
                        ).await?;
                        check_protocol_boundary(&token, i64::MAX)?;
                        let keyboard = held.as_mut().unwrap();
                        keyboard.client.set_main_keyboard_usages(
                            &mut keyboard.service,
                            [KeyboardUsage::new(0x19).unwrap()],
                        ).await.map_err(|_| service_error())
                    };
                    tokio::pin!(operation);
                    tokio::select! {
                        result = &mut operation => panic!("creation returned before confirmation: {result:?}"),
                        result = tokio::time::timeout(Duration::from_secs(2), entered) => result.unwrap().unwrap(),
                    }
                    if !expired {
                        token.cancel();
                    }
                    // Expire only after the peer proves remote creation reached
                    // confirmation; confirmation stays blocked throughout.
                    let deadline = if expired { now_ms() - 1 } else { i64::MAX };
                    let result = bounded(&token, deadline, &mut operation).await;
                    if expired {
                        assert!(matches!(result, Err(ProtocolError::ObservationExpired)));
                    } else {
                        assert!(matches!(result, Err(ProtocolError::ObservationCancelled)));
                    }
                }
                assert!(held.is_none());
                if matches!(mode, "late" | "late_deadline" | "late_error") {
                    // Do not unblock creation until the bounded foreground
                    // cleanup has returned. The cleanup owner must outlive it.
                    let cleanup = tokio::time::timeout(Duration::from_secs(2), HidKeyboard::finish_creation(&mut pending))
                        .await.unwrap();
                    let completion = cleanup.as_ref().unwrap().abort_handle();
                    let (closed, mut close_seen) = tokio::sync::oneshot::channel();
                    // Exercise the same teardown ordering as run(). This
                    // callback stands for adapter.close(), which kills the wire.
                    let _ = tokio::time::timeout(Duration::from_secs(1), close_after_keyboard_cleanup(
                        runtime.clone(),
                        cleanup,
                        async move {
                            assert!(completion.is_finished(), "transport closed before cleanup finished");
                            closed.send(()).unwrap();
                        },
                    )).await.unwrap().unwrap();
                    assert!(matches!(close_seen.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
                        "adapter closed before late confirmation and keyboard removal");
                    resume.send(confirm).unwrap();
                    tokio::time::timeout(Duration::from_secs(2), close_seen).await.unwrap().unwrap();
                } else {
                    resume.send(confirm).unwrap();
                    if mode == "ready" {
                        tokio::time::timeout(Duration::from_secs(2), async {
                            while !pending.as_ref().unwrap().is_finished() {
                                tokio::task::yield_now().await;
                            }
                        }).await.unwrap();
                    }
                    let _ = HidKeyboard::finish_creation(&mut pending).await;
                }
                HidKeyboard::finish(&mut held).await;
                let events = tokio::time::timeout(Duration::from_secs(2), mock)
                    .await.unwrap().unwrap();
                let expected = if !confirm {
                    vec!["createService", "connectedServices", "removeService"]
                } else {
                    vec!["createService", "connectedServices", "resetGestureState", "removeService", "connectedServices"]
                };
                assert_eq!(events, expected, "mode: {mode}");
                assert!(pending.is_none());
            }
        });
    }

    #[test]
    fn keyboard_cleanup_spawn_failure_still_finishes_and_closes() {
        let runtime = Arc::new(Runtime::new().unwrap());
        runtime.block_on(async {
            for fail_spawn in [true, false] {
                let (release, released) = tokio::sync::oneshot::channel();
                let cleanup = tokio::spawn(async move {
                    released.await.unwrap();
                });
                let completion = cleanup.abort_handle();
                let (closed, mut close_seen) = tokio::sync::oneshot::channel();
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    close_after_keyboard_cleanup_with_spawn(
                        runtime.clone(),
                        Some(cleanup),
                        async move {
                            assert!(
                                completion.is_finished(),
                                "fallback closed before cleanup finished"
                            );
                            closed.send(()).unwrap();
                        },
                        move |worker| {
                            release.send(()).unwrap();
                            drop(worker);
                            if fail_spawn {
                                Err(std::io::Error::other("injected thread spawn failure"))
                            } else {
                                // A worker that exits before accepting the payload.
                                std::thread::Builder::new().spawn(|| {})
                            }
                        },
                    ),
                )
                .await
                .unwrap();
                assert!(result.is_err());
                assert!(
                    close_seen.try_recv().is_ok(),
                    "spawn failure dropped cleanup/close payload"
                );
            }
        });
    }

    #[test]
    fn keyboard_cleanup_survives_disconnecting_runtime_owner() {
        let runtime = Arc::new(Runtime::new().unwrap());
        let weak = Arc::downgrade(&runtime);
        let (closed, close_seen) = std::sync::mpsc::channel();
        let (resume, worker) = runtime.block_on(async {
            let (tx, peer) = tokio::io::duplex(65536);
            let (entered_tx, entered) = tokio::sync::oneshot::channel();
            let (resume, resume_rx) = tokio::sync::oneshot::channel();
            let mock = tokio::spawn(keyboard_peer_paused(peer, Some((entered_tx, resume_rx))));
            let xpc = idevice::xpc::RemoteXpcClient::new(Box::new(tx) as Wire).await.unwrap();
            let mut pending = None;
            let mut held = None;
            let token = CancellationToken::default();
            {
                let operation = bounded(&token, i64::MAX, HidKeyboard::create(
                    UniversalHidServiceClient::new(xpc), &mut pending, &mut held,
                ));
                tokio::pin!(operation);
                tokio::select! {
                    result = &mut operation => panic!("creation returned before confirmation: {result:?}"),
                    result = entered => result.unwrap(),
                }
                token.cancel();
                assert!(matches!(operation.await, Err(ProtocolError::ObservationCancelled)));
            }
            let cleanup = HidKeyboard::finish_creation(&mut pending).await;
            assert!(cleanup.is_some());
            let worker = close_after_keyboard_cleanup(runtime.clone(), cleanup, async move {
                let events = mock.await.unwrap();
                closed.send(events).unwrap();
            }).await.unwrap().unwrap();
            assert!(matches!(close_seen.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)));
            (resume, worker)
        });
        // Disconnect/reconnect drops the caller's last executor/runtime owner.
        drop(runtime);
        assert!(
            weak.upgrade().is_some(),
            "disconnect destroyed runtime before late keyboard cleanup"
        );
        resume.send(true).unwrap();
        let events = close_seen.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            events,
            [
                "createService",
                "connectedServices",
                "resetGestureState",
                "removeService",
                "connectedServices"
            ]
        );
        worker.join().unwrap();
        assert!(
            weak.upgrade().is_none(),
            "cleanup retained the runtime after completion"
        );
    }

    #[test]
    fn keyboard_creation_transfers_ownership_or_clears_failed_task() {
        Runtime::new().unwrap().block_on(async {
            for confirm in [true, false] {
                let (tx, peer) = tokio::io::duplex(65536);
                let (entered_tx, entered) = tokio::sync::oneshot::channel();
                let (resume, resume_rx) = tokio::sync::oneshot::channel();
                let mock = tokio::spawn(keyboard_peer_paused(peer, Some((entered_tx, resume_rx))));
                resume.send(confirm).unwrap();
                let xpc = idevice::xpc::RemoteXpcClient::new(Box::new(tx) as Wire)
                    .await
                    .unwrap();
                let mut pending = None;
                let mut held = None;
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    HidKeyboard::create(
                        UniversalHidServiceClient::new(xpc),
                        &mut pending,
                        &mut held,
                    ),
                )
                .await
                .unwrap();
                entered.await.unwrap();
                assert_eq!(result.is_ok(), confirm);
                assert_eq!(held.is_some(), confirm);
                assert!(pending.is_none());
                // A failed task must not be polled a second time by teardown.
                let _ = HidKeyboard::finish_creation(&mut pending).await;
                HidKeyboard::finish(&mut held).await;
                let events = tokio::time::timeout(Duration::from_secs(2), mock)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(events.iter().filter(|op| *op == "createService").count(), 1);
                assert_eq!(events.iter().filter(|op| *op == "removeService").count(), 1);
                assert!(!events.iter().any(|op| op == "send"));
            }
        });
    }

    #[test]
    fn keyboard_cleanup_resets_and_removes_after_cancellation_deadline_error_or_completion() {
        Runtime::new().unwrap().block_on(async {
            for mode in ["cancel", "deadline", "error", "complete"] {
                let (tx, peer) = tokio::io::duplex(65536);
                let mock = tokio::spawn(keyboard_peer(peer));
                let xpc = idevice::xpc::RemoteXpcClient::new(Box::new(tx) as Wire)
                    .await
                    .unwrap();
                let mut client = UniversalHidServiceClient::new(xpc);
                let service = client.create_main_keyboard().await.unwrap();
                let mut held = Some(HidKeyboard { client, service });
                let token = CancellationToken::default();
                let keyboard = held.as_mut().unwrap();
                keyboard
                    .client
                    .set_main_keyboard_usages(
                        &mut keyboard.service,
                        [
                            KeyboardUsage::new(0xe3).unwrap(),
                            KeyboardUsage::new(0x19).unwrap(),
                        ],
                    )
                    .await
                    .unwrap();
                let result = bounded(&token, i64::MAX, async {
                    match mode {
                        "cancel" => token.cancel(),
                        "deadline" => {
                            return bounded(&token, now_ms() - 1, std::future::pending()).await;
                        }
                        "error" => return Err(service_error()),
                        "complete" => {
                            held.as_mut().unwrap().release().await?;
                            held = None;
                            return Ok(());
                        }
                        _ => {}
                    }
                    std::future::pending().await
                })
                .await;
                match mode {
                    "cancel" => assert!(matches!(result, Err(ProtocolError::ObservationCancelled))),
                    "deadline" => assert!(matches!(result, Err(ProtocolError::ObservationExpired))),
                    "error" => assert!(matches!(result, Err(ProtocolError::Executor(_)))),
                    _ => {
                        result.unwrap();
                        assert!(held.is_none());
                    }
                }
                HidKeyboard::finish(&mut held).await;
                assert!(held.is_none());
                assert_eq!(
                    mock.await.unwrap(),
                    [
                        "createService",
                        "connectedServices",
                        "send",
                        "resetGestureState",
                        "removeService",
                        "connectedServices"
                    ]
                );
            }
        });
    }

    #[test]
    fn drag_cleanup_balances_contact_after_cancellation_deadline_error_or_completion() {
        use tokio::io::AsyncReadExt;
        Runtime::new().unwrap().block_on(async {
            for mode in ["cancel", "deadline", "error", "complete"] {
                let (tx, mut peer) = tokio::io::duplex(65536);
                let xpc = idevice::xpc::RemoteXpcClient::new(Box::new(tx) as Wire)
                    .await
                    .unwrap();
                let touch = HidContact {
                    client: UniversalHidServiceClient::new(xpc),
                    x: 75,
                    y: 450,
                };
                let mut held = None;
                let token = CancellationToken::default();
                let mut bytes = Vec::new();
                let result = {
                    let drag = touch.drag(&mut held, (275, 650), &token, i64::MAX);
                    tokio::pin!(drag);
                    tokio::select! {
                        result = &mut drag => panic!("drag ended before first contact: {result:?}"),
                        _ = async {
                            while !bytes.windows(8).any(|w| w[..4] == [9, 1, 5, TOUCHSCREEN_STATE_CONTACT]) {
                                assert_ne!(peer.read_buf(&mut bytes).await.unwrap(), 0);
                            }
                        } => {}
                    }
                    // Expire only after a contact reaches the mock wire, regardless
                    // of how long the scheduler took to begin the drag.
                    let deadline = if mode == "deadline" { now_ms() - 1 } else { i64::MAX };
                    bounded(&token, deadline, async {
                        tokio::try_join!(&mut drag, async {
                            if mode == "cancel" {
                                token.cancel();
                            }
                            if mode == "error" {
                                return Err(service_error());
                            }
                            Ok(())
                        })?;
                        Ok(())
                    })
                    .await
                };
                match mode {
                    "cancel" => assert!(matches!(result, Err(ProtocolError::ObservationCancelled))),
                    "deadline" => assert!(matches!(result, Err(ProtocolError::ObservationExpired))),
                    "error" => assert!(matches!(result, Err(ProtocolError::Executor(_)))),
                    _ => {
                        result.unwrap();
                        assert!(held.is_none());
                    }
                }
                HidContact::finish(&mut held).await;
                peer.read_to_end(&mut bytes).await.unwrap();
                let reports: Vec<_> = bytes.windows(8).filter(|w| w[..3] == [9, 1, 5]).collect();
                let states: Vec<_> = reports.iter().map(|w| w[3]).collect();
                assert_eq!(states.last(), Some(&TOUCHSCREEN_STATE_RELEASE));
                assert!(
                    states[..states.len() - 1]
                        .iter()
                        .all(|state| *state == TOUCHSCREEN_STATE_CONTACT)
                );
                assert_eq!(
                    &reports[reports.len() - 1][4..],
                    &reports[reports.len() - 2][4..]
                );
                if mode == "complete" {
                    assert_eq!(states.len(), 22);
                    assert_eq!(&reports.last().unwrap()[4..], &[19, 1, 138, 2]);
                } else {
                    assert!(states.len() >= 2 && states.len() < 22);
                }
            }
        });
    }

    #[test]
    fn long_press_requires_one_right_click_without_coordinate_fallback() {
        let click = |count| Action::Click {
            button: MouseButton::Right,
            count,
            allow_coordinate_fallback: false,
        };
        assert!(validate_action(&click(1), false).is_ok());
        assert_eq!(click_duration(&click(1)), Some(Duration::from_millis(700)));
        for count in [0, 2, 3] {
            assert!(validate_action(&click(count), false).is_err());
        }
        assert!(
            validate_action(
                &Action::Click {
                    button: MouseButton::Middle,
                    count: 1,
                    allow_coordinate_fallback: false
                },
                false
            )
            .is_err()
        );
    }

    #[test]
    fn long_press_lifts_once_at_the_same_point_on_completion_or_cancellation() {
        use tokio::io::AsyncReadExt;
        Runtime::new().unwrap().block_on(async {
            let duration = click_duration(&Action::Click {
                button: MouseButton::Right,
                count: 1,
                allow_coordinate_fallback: false,
            })
            .unwrap();
            for cancel in [false, true] {
                let (tx, mut peer) = tokio::io::duplex(8192);
                let xpc = idevice::xpc::RemoteXpcClient::new(Box::new(tx) as Wire)
                    .await
                    .unwrap();
                let contact = HidContact {
                    client: UniversalHidServiceClient::new(xpc),
                    x: 75,
                    y: 450,
                };
                let (input, mut secondary) = indigo_wire().await;
                let key = IndigoKey::Contact {
                    display: 2,
                    x: 75.0,
                    y: 450.0,
                };
                let (mut down, mut down_wire) = indigo_wire().await;
                down.send(key, ButtonState::Down).await.unwrap();
                drop(down);
                let mut expected_down = Vec::new();
                down_wire.read_to_end(&mut expected_down).await.unwrap();
                let mut bytes = Vec::new();
                let mut actual = if cancel {
                    vec![0; expected_down.len()]
                } else {
                    Vec::new()
                };
                let mut hid = None;
                let mut indigo = Some(input);
                let token = CancellationToken::default();
                let start = std::time::Instant::now();
                let hold_duration = if cancel { Duration::MAX } else { duration };
                let result = bounded(&token, i64::MAX, async {
                    tokio::try_join!(
                        contact.hold(&mut hid, hold_duration),
                        indigo.as_mut().unwrap().hold(key, hold_duration),
                        async {
                            if cancel {
                                tokio::time::timeout(Duration::from_secs(2), async {
                                    let mut preface = [0; 24];
                                    peer.read_exact(&mut preface).await?;
                                    bytes.extend_from_slice(&preface);
                                    loop {
                                        let mut header = [0; 9];
                                        peer.read_exact(&mut header).await?;
                                        let length = u32::from_be_bytes([
                                            0, header[0], header[1], header[2],
                                        ])
                                            as usize;
                                        let mut frame = vec![0; length];
                                        peer.read_exact(&mut frame).await?;
                                        bytes.extend_from_slice(&header);
                                        bytes.extend_from_slice(&frame);
                                        if frame.windows(8).any(|w| {
                                            w == [9, 1, 5, TOUCHSCREEN_STATE_CONTACT, 75, 0, 194, 1]
                                        }) {
                                            break;
                                        }
                                    }
                                    secondary.read_exact(&mut actual).await?;
                                    assert_eq!(actual, expected_down);
                                    Ok::<(), std::io::Error>(())
                                })
                                .await
                                .unwrap()
                                .unwrap();
                                token.cancel();
                            }
                            Ok(())
                        }
                    )?;
                    Ok(())
                })
                .await;
                if cancel {
                    assert!(matches!(result, Err(ProtocolError::ObservationCancelled)));
                } else {
                    result.as_ref().unwrap();
                    assert!(start.elapsed() >= duration);
                }
                HidContact::finish(&mut hid).await;
                IndigoInput::finish(&mut indigo, result.is_ok()).await;
                drop(indigo);
                peer.read_to_end(&mut bytes).await.unwrap();
                let states: Vec<_> = bytes
                    .windows(8)
                    .filter(|w| w[..3] == [9, 1, 5] && w[4..] == [75, 0, 194, 1])
                    .map(|w| w[3])
                    .collect();
                assert_eq!(
                    states,
                    [TOUCHSCREEN_STATE_CONTACT, TOUCHSCREEN_STATE_RELEASE]
                );
                let (mut expected, mut reference) = indigo_wire().await;
                expected.send(key, ButtonState::Down).await.unwrap();
                expected.send(key, ButtonState::Up).await.unwrap();
                drop(expected);
                let mut events = Vec::new();
                reference.read_to_end(&mut events).await.unwrap();
                secondary.read_to_end(&mut actual).await.unwrap();
                assert!(actual == events);
            }
        });
    }

    #[test]
    fn secondary_contacts_target_the_selected_display() {
        let click = |button| Action::Click {
            button,
            count: 1,
            allow_coordinate_fallback: false,
        };
        for action in [
            click(MouseButton::Left),
            click(MouseButton::Right),
            Action::Scroll {
                direction: Direction::Down,
                amount: 1,
            },
            Action::Drag {
                to: screen().target(150, 300).unwrap(),
                button: MouseButton::Left,
            },
        ] {
            assert_eq!(contact_display(Some(2), &action), Some(2));
            assert_eq!(contact_display(Some(1), &action), None);
            assert_eq!(contact_display(None, &action), None);
        }
        assert_eq!(
            contact_display(
                Some(2),
                &Action::Press {
                    key: "home".into(),
                    count: 1,
                    delay_ms: None
                }
            ),
            None
        );
    }

    #[test]
    fn scroll_requires_a_full_swipe_before_contact_on_either_backend() {
        let screen = screen();
        let record = screen.coordinates();
        for (direction, x, y, end_x, end_y) in [
            (Direction::Down, 75, 150, 75, 0),
            (Direction::Up, 75, 450, 75, 600),
            (Direction::Right, 75, 150, 0, 150),
            (Direction::Left, 225, 150, 300, 150),
        ] {
            let action = Action::Scroll {
                direction,
                amount: 1,
            };
            let end = swipe_destination(&action, &NativePoint { x, y }, record)
                .unwrap()
                .unwrap();
            assert_eq!((end.x, end.y), (end_x, end_y));
            assert!(swipe_destination(&action, &end, record).is_err());
            let short = NativePoint {
                x: x + (end_x - x).signum(),
                y: y + (end_y - y).signum(),
            };
            assert!(swipe_destination(&action, &short, record).is_err());
        }
    }

    #[test]
    fn secondary_scroll_and_drag_release_at_the_selected_panel_destination() {
        use tokio::io::AsyncReadExt;
        Runtime::new().unwrap().block_on(async {
            let screen = screen();
            for (action, dx, dy) in [
                (
                    Action::Scroll {
                        direction: Direction::Down,
                        amount: 1,
                    },
                    0,
                    -150,
                ),
                (
                    Action::Drag {
                        to: screen.target(300, 0).unwrap(),
                        button: MouseButton::Left,
                    },
                    225,
                    -450,
                ),
                (
                    Action::Drag {
                        to: screen.target(76, 449).unwrap(),
                        button: MouseButton::Left,
                    },
                    1,
                    -1,
                ),
            ] {
                let (mut input, mut peer) = indigo_wire().await;
                let drain = tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    peer.read_to_end(&mut bytes).await.unwrap();
                    bytes
                });
                let record = screen.coordinates();
                let destination =
                    swipe_destination(&action, &NativePoint { x: 75, y: 450 }, record)
                        .unwrap()
                        .unwrap();
                input
                    .press(IndigoKey::Contact {
                        display: 2,
                        x: 75.0,
                        y: 450.0,
                    })
                    .await
                    .unwrap();
                input
                    .swipe(&destination, &CancellationToken::default(), i64::MAX)
                    .await
                    .unwrap();
                input.release().await.unwrap();
                drop(input);
                let (mut expected, mut reference) = indigo_wire().await;
                let reference_bytes = tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    reference.read_to_end(&mut bytes).await.unwrap();
                    bytes
                });
                for i in 0..=21 {
                    let event = match i {
                        0 => DigitizerEventType::Start,
                        21 => DigitizerEventType::End,
                        _ => DigitizerEventType::Position,
                    };
                    expected
                        .client
                        .send_digitizer(
                            (
                                75.0 + f64::from(i.min(20) * dx) / 20.0,
                                450.0 + f64::from(i.min(20) * dy) / 20.0,
                            ),
                            None,
                            event,
                            DigitizerEdge::None,
                            DigitizerTarget::Display(2),
                        )
                        .await
                        .unwrap();
                }
                drop(expected);
                assert!(drain.await.unwrap() == reference_bytes.await.unwrap());
            }
        });
    }

    #[test]
    fn cancelled_secondary_drag_lifts_at_last_fractional_position() {
        use tokio::io::AsyncReadExt;

        async fn expected_events(count: usize) -> Vec<u8> {
            let (mut expected, mut reference) = indigo_wire().await;
            for (point, event) in [
                ((75.0, 450.0), DigitizerEventType::Start),
                ((75.05, 449.95), DigitizerEventType::Position),
                ((75.05, 449.95), DigitizerEventType::End),
            ]
            .into_iter()
            .take(count)
            {
                expected
                    .client
                    .send_digitizer(
                        point,
                        None,
                        event,
                        DigitizerEdge::None,
                        DigitizerTarget::Display(2),
                    )
                    .await
                    .unwrap();
            }
            drop(expected);
            let mut events = Vec::new();
            reference.read_to_end(&mut events).await.unwrap();
            events
        }

        Runtime::new().unwrap().block_on(async {
            let (mut input, mut peer) = indigo_wire().await;
            input
                .press(IndigoKey::Contact {
                    display: 2,
                    x: 75.0,
                    y: 450.0,
                })
                .await
                .unwrap();
            let token = CancellationToken::default();
            let end = NativePoint { x: 76, y: 449 };
            let mut actual = vec![0; expected_events(2).await.len()];
            let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(input.swipe(&end, &token, i64::MAX), async {
                    peer.read_exact(&mut actual).await.unwrap();
                    token.cancel();
                })
            })
            .await
            .expect("timed out waiting for the first drag position and cancellation");
            assert!(matches!(result, Err(ProtocolError::ObservationCancelled)));
            IndigoInput::finish(&mut Some(input), false).await;
            peer.read_to_end(&mut actual).await.unwrap();
            assert!(actual == expected_events(3).await);
        });
    }

    #[test]
    fn successful_indigo_actions_share_a_wire_until_an_error() {
        use tokio::io::AsyncReadExt;

        Runtime::new().unwrap().block_on(async {
            let (input, mut peer) = indigo_wire().await;
            let mut slot = Some(input);
            let (mut expected, mut reference) = indigo_wire().await;
            for key in [IndigoKey::Home, IndigoKey::Keyboard(0x28)] {
                let input = slot.as_mut().unwrap();
                input.press(key).await.unwrap();
                input.release().await.unwrap();
                IndigoInput::finish(&mut slot, true).await;
                assert!(slot.is_some());
                expected.send(key, ButtonState::Down).await.unwrap();
                expected.send(key, ButtonState::Up).await.unwrap();
            }
            IndigoInput::finish(&mut slot, false).await;
            assert!(slot.is_none());
            drop(expected);
            let mut actual = Vec::new();
            let mut events = Vec::new();
            peer.read_to_end(&mut actual).await.unwrap();
            reference.read_to_end(&mut events).await.unwrap();
            assert!(actual == events);
        });
    }

    #[test]
    fn cancelled_indigo_input_releases_home_and_shift_chords_before_disconnect() {
        use IndigoKey::{Contact, Home, Keyboard};
        use tokio::io::AsyncReadExt;

        Runtime::new().unwrap().block_on(async {
            for chord in [
                &[Home][..],
                &[Contact {
                    display: 2,
                    x: 103.0,
                    y: 944.0,
                }],
                &[Keyboard(0xe1)],
                &[Keyboard(0xe1), Keyboard(4)],
            ] {
                let (mut input, mut peer) = indigo_wire().await;
                let token = CancellationToken::default();
                let result: Result<(), _> = bounded(&token, i64::MAX, async {
                    for &key in chord {
                        input.press(key).await?;
                    }
                    token.cancel();
                    std::future::pending().await
                })
                .await;
                assert!(matches!(result, Err(ProtocolError::ObservationCancelled)));
                let mut slot = Some(input);
                IndigoInput::finish(&mut slot, result.is_ok()).await;
                assert!(slot.is_none());
                let mut actual = Vec::new();
                peer.read_to_end(&mut actual).await.unwrap();

                let (mut expected, mut peer) = indigo_wire().await;
                for &key in chord {
                    expected.send(key, ButtonState::Down).await.unwrap();
                }
                for &key in chord.iter().rev() {
                    expected.send(key, ButtonState::Up).await.unwrap();
                }
                drop(expected);
                let mut events = Vec::new();
                peer.read_to_end(&mut events).await.unwrap();
                assert!(actual == events);
            }
        });
    }

    #[test]
    fn partial_input_services_only_offer_available_routes() {
        let mut session = IphoneSession {
            device_id: String::new(),
            services: vec![INDIGO.into()],
            native_capture: true,
            native_input: true,
        };
        let press = |key: &str| Action::Press {
            key: key.into(),
            count: 1,
            delay_ms: None,
        };
        assert_eq!(session.input_actions(None), ["press"]);
        assert!(session.supports_input(&press("home"), None));
        assert!(!session.supports_input(&press("return"), None));
        session.services = vec![DISPLAY_SERVICE.into(), UNIVERSAL.into()];
        assert_eq!(
            session.input_actions(None),
            ["click", "drag", "scroll", "press"]
        );
        assert_eq!(session.input_actions(Some(2)), ["press"]);
        assert!(!session.supports_input(&press("home"), None));
        assert!(session.supports_input(&press("escape"), None));
        session
            .services
            .push("com.apple.coredevice.pasteboardservice".into());
        let actions = session.input_actions(None);
        assert!(actions.iter().any(|action| action == "type_text"));
        assert!(actions.iter().any(|action| action == "paste"));
        for (text, supported) in [("a!", true), ("a", false)] {
            let action = Action::TypeText {
                text: text.into(),
                clear: false,
                press_return: false,
                delay_ms: None,
            };
            assert!(validate_action(&action, session.has_pasteboard()).is_ok());
            assert_eq!(session.supports_input(&action, None), supported);
        }
        session.services = vec![DISPLAY_SERVICE.into()];
        assert!(session.input_actions(None).is_empty());
    }

    #[test]
    fn hid_without_pasteboard_supports_only_direct_text() {
        let mut session = IphoneSession {
            device_id: String::new(),
            services: vec![DISPLAY_SERVICE.into(), UNIVERSAL.into(), INDIGO.into()],
            native_capture: true,
            native_input: true,
        };
        let actions = session.input_actions(None);
        assert!(actions.iter().any(|a| a == "type_text"));
        assert!(!actions.iter().any(|a| a == "paste"));
        let typing = |text, press_return| Action::TypeText {
            text,
            clear: false,
            press_return,
            delay_ms: None,
        };
        assert!(
            validate_action(&typing("Ab1 ".repeat(32), false), session.has_pasteboard()).is_ok()
        );
        assert!(validate_action(&typing("example-site.org/docs".into(), false), false).is_ok());
        let fallback = [
            typing("a".repeat(129), false),
            typing("!".into(), false),
            typing("a".into(), true),
            Action::Paste { text: "a".into() },
        ];
        for action in &fallback {
            assert!(validate_action(action, session.has_pasteboard()).is_err());
        }
        session
            .services
            .push("com.apple.coredevice.pasteboardservice".into());
        assert!(session.input_actions(None).iter().any(|a| a == "paste"));
        for action in &fallback {
            assert!(validate_action(action, session.has_pasteboard()).is_ok());
        }
        for (text, accepted) in [
            (String::new(), false),
            ("é".repeat(8192), true),
            ("é".repeat(8192) + "a", false),
        ] {
            assert_eq!(
                validate_action(&typing(text.clone(), false), true).is_ok(),
                accepted
            );
            assert_eq!(
                validate_action(&Action::Paste { text }, true).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn pending_observation_preserves_deadline_and_cancellation_outcomes() {
        Runtime::new().unwrap().block_on(async {
            let cancellation = CancellationToken::default();
            let result: Result<(), _> =
                bounded(&cancellation, now_ms() + 2, std::future::pending()).await;
            assert!(matches!(result, Err(ProtocolError::ObservationExpired)));
            cancellation.cancel();
            let result: Result<(), _> =
                bounded(&cancellation, now_ms() - 1, std::future::pending()).await;
            assert!(matches!(result, Err(ProtocolError::ObservationCancelled)));
        });
    }

    fn screen() -> IphoneScreen {
        IphoneScreen {
            png: vec![],
            coordinates: CoordinateObservation {
                protocol_version: PROTOCOL_VERSION,
                snapshot_id: "iphone-test-observation".into(),
                display_geometry_hash: "a".repeat(64),
                snapshot_content_hash: "b".repeat(64),
                observed_at_ms: now_ms(),
                displays: vec![DisplayGeometry {
                    display_id: DISPLAY.into(),
                    x: 0,
                    y: 0,
                    width: 301,
                    height: 601,
                }],
            },
        }
    }

    #[test]
    fn screenshot_targets_reject_forged_content_geometry_age_and_foreign_snapshots() {
        let screen = screen();
        let target = screen.target(75, 450).unwrap();
        let record = screen.coordinates();
        let point = validate_fence(record, record, &target).unwrap();
        assert_eq!((point.x, point.y), (75, 450));
        assert_eq!(hid_point(&point, &record.displays[0]), (16384, 49151));
        let center = NativePoint { x: 150, y: 300 };
        assert_eq!(hid_point(&center, &record.displays[0]), (32768, 32768));
        assert!(screen.target(-1, 0).is_err());
        assert!(screen.target(301, 0).is_err());
        assert!(screen.target(0, 601).is_err());
        let edge = screen.target(300, 600).unwrap();
        let edge = validate_fence(record, record, &edge).unwrap();
        assert_eq!(hid_point(&edge, &record.displays[0]), (65535, 65535));
        let mut changed = record.clone();
        changed.snapshot_content_hash = "c".repeat(64);
        assert!(validate_fence(&changed, &changed, &target).is_err());
        changed = record.clone();
        changed.display_geometry_hash = "d".repeat(64);
        assert!(validate_fence(record, &changed, &target).is_err());
        changed = record.clone();
        changed.snapshot_id = "iphone-new-observation".into();
        assert!(validate_fence(&changed, record, &target).is_err());
        changed = record.clone();
        changed.observed_at_ms -= 30_001;
        assert!(validate_fence(&changed, record, &target).is_err());
        changed.observed_at_ms = now_ms() + 60_000;
        assert!(validate_fence(&changed, record, &target).is_err());
    }

    #[test]
    fn dynamic_input_accepts_pixel_changes_only_on_the_same_display() {
        let screen = screen();
        let record = screen.coordinates();
        let target = screen.target(75, 450).unwrap();
        let mut changed = record.clone();
        changed.snapshot_content_hash = "c".repeat(64);
        let tap = Action::Click {
            button: MouseButton::Left,
            count: 1,
            allow_coordinate_fallback: false,
        };
        let scroll = Action::Scroll {
            direction: Direction::Down,
            amount: 1,
        };
        let drag = Action::Drag {
            to: screen.target(75, 150).unwrap(),
            button: MouseButton::Left,
        };
        assert!(validate_action_frame(record, &changed, &target, &drag, true).is_err());
        let mut moved = changed.clone();
        moved.display_geometry_hash = "d".repeat(64);
        let shortcut = Action::Hotkey {
            keys: vec!["command".into(), "l".into()],
        };
        assert!(validate_action(&shortcut, false).is_ok());
        assert!(
            validate_action(
                &Action::Hotkey {
                    keys: vec!["command".into(), "q".into()]
                },
                false
            )
            .is_err()
        );
        for action in [
            tap,
            Action::Click {
                button: MouseButton::Right,
                count: 1,
                allow_coordinate_fallback: false,
            },
            scroll,
            shortcut,
            Action::Press {
                key: "return".into(),
                count: 1,
                delay_ms: None,
            },
            Action::Press {
                key: "home".into(),
                count: 1,
                delay_ms: None,
            },
            Action::Paste { text: "a".into() },
            Action::TypeText {
                text: "a".into(),
                clear: false,
                press_return: false,
                delay_ms: None,
            },
        ] {
            assert!(validate_action_frame(record, &changed, &target, &action, false).is_err());
            let point = validate_action_frame(record, &changed, &target, &action, true).unwrap();
            assert_eq!((point.x, point.y), (75, 450));
            assert!(validate_action_frame(record, &moved, &target, &action, true).is_err());
        }
    }

    fn palette_png(palette: &[u8], note: &str) -> Vec<u8> {
        let mut bytes = vec![];
        {
            let mut encoder = png::Encoder::new(&mut bytes, 3, 1);
            encoder.set_color(png::ColorType::Indexed);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_palette(palette);
            encoder
                .add_text_chunk("Comment".into(), note.into())
                .unwrap();
            let mut writer = encoder.write_header().unwrap();
            writer.write_image_data(&[0, 1, 0]).unwrap();
        }
        bytes
    }

    #[test]
    fn image_fences_hash_visible_palette_colors_but_not_png_metadata() {
        let first = palette_png(&[255, 0, 0, 0, 255, 0], "first capture");
        let same = palette_png(&[255, 0, 0, 0, 255, 0], "different metadata");
        let changed = palette_png(&[0, 0, 255, 0, 255, 0], "first capture");
        let (width, height, hash) = image_fence(&first).unwrap();
        assert_eq!((width, height), (3, 1));
        assert_eq!(hash, image_fence(&same).unwrap().2);
        assert_ne!(hash, image_fence(&changed).unwrap().2);
        assert!(image_fence(b"not a PNG").is_err());
        let core = screen_from_png(first, "test-device").unwrap();
        let repeated = screen_from_png(same.clone(), "test-device").unwrap();
        let usb = screen_from_png(same, "usb-screenshotr:test-device").unwrap();
        assert_eq!(
            core.coordinates.snapshot_content_hash,
            usb.coordinates.snapshot_content_hash
        );
        assert_eq!(
            core.coordinates.display_geometry_hash,
            repeated.coordinates.display_geometry_hash
        );
        assert_ne!(
            core.coordinates.snapshot_id,
            repeated.coordinates.snapshot_id
        );
        assert_ne!(
            core.coordinates.display_geometry_hash,
            usb.coordinates.display_geometry_hash
        );
        assert_eq!(
            core.coordinates.display_geometry_hash,
            hash_serializable(&("test-device", &core.coordinates.displays)).unwrap()
        );
    }

    #[test]
    fn native_service_actions_reject_unimplemented_variants_instead_of_falling_back() {
        for action in [
            Action::Click {
                button: MouseButton::Right,
                count: 1,
                allow_coordinate_fallback: true,
            },
            Action::Click {
                button: MouseButton::Left,
                count: 2,
                allow_coordinate_fallback: false,
            },
            Action::Scroll {
                direction: Direction::Down,
                amount: 2,
            },
            Action::TypeText {
                text: "replace".into(),
                clear: true,
                press_return: false,
                delay_ms: None,
            },
            Action::Application {
                operation: ApplicationOperation::Quit,
                name: "com.example.app".into(),
            },
        ] {
            assert!(validate_action(&action, true).is_err());
        }
    }

    #[test]
    fn stop_interrupts_a_pending_pairing_handshake() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let config = IphoneConfig {
            endpoint: listener.local_addr().unwrap(),
            pairing: RpPairingFile::generate("cancel-test"),
            allow_dynamic_input: false,
        };
        let token = CancellationToken::default();
        let result = IphoneExecutor::connect_cancellable(config, &token, |stage| {
            if stage == IphoneConnectionStage::Handshake {
                token.cancel();
            }
        });
        assert!(matches!(result, Err(ProtocolError::ObservationCancelled)));
    }

    #[test]
    fn connection_configuration_rejects_zero_ports_and_invalid_pairing_without_network_io() {
        assert!(IphoneConfig::on_phone(0, b"not credentials").is_err());
        assert!(IphoneConfig::on_phone(49152, b"not credentials").is_err());
        let mut record = RpPairingFile::generate("config-test");
        assert!(IphoneConfig::on_phone(49152, &record.to_bytes()).is_err());
        record.peer_identity = Some(crate::iphone_transport::PeerIdentity {
            identifier: b"usb-pinned-device".to_vec(),
            public_key: ed25519_dalek::SigningKey::from_bytes(&[31; 32]).verifying_key(),
        });
        assert!(IphoneConfig::on_phone(49152, &record.to_bytes()).is_ok());
    }
}
