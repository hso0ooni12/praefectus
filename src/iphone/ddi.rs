use std::path::Path;

use idevice::cryptexd::{self, Cryptex1Assets, CryptexdClient, installed_ddi};
use idevice::provider::RsdProvider;
use idevice::tss::{TSSRequest, select_cryptex_build_identity};
use idevice::xpc::{Dictionary as XpcDict, XPCObject as Xpc};
use idevice::{RemoteXpcClient, RsdService};
use plist::{Dictionary, Value};
use sha2::{Digest, Sha384};

use super::{AdapterHandle, ProtocolError, RsdHandshake, service_error};

pub(super) async fn prepare(
    adapter: &mut AdapterHandle,
    rsd: &mut RsdHandshake,
    restore: &Path,
) -> Result<Option<(Cryptex1Assets, Vec<u8>)>, ProtocolError> {
    if installed_ddi(adapter, rsd)
        .await
        .map_err(|_| service_error())?
        .is_some()
    {
        return Ok(None);
    }
    let restore = restore.to_owned();
    let assets = tokio::task::spawn_blocking(move || load(&restore))
        .await
        .map_err(|_| service_error())??;
    let domain = assets.nonce_domain().map_err(|_| service_error())?;
    let identifiers = CryptexdClient::connect_rsd(adapter, rsd)
        .await
        .map_err(|_| service_error())?
        .read_personalization_identifiers()
        .await
        .map_err(|_| service_error())?;
    let nonce = CryptexdClient::connect_rsd(adapter, rsd)
        .await
        .map_err(|_| service_error())?
        .cryptex_nonce(domain)
        .await
        .map_err(|_| service_error())?;
    let xml = request_xml(&assets.build_identity, &identifiers, &nonce)?;
    Ok(Some((assets, xml)))
}

pub(super) async fn install(
    adapter: &mut AdapterHandle,
    rsd: &mut RsdHandshake,
    assets: Cryptex1Assets,
    ticket: Vec<u8>,
) -> Result<(), ProtocolError> {
    if ticket.is_empty() || ticket.len() > 1024 * 1024 {
        return Err(service_error());
    }
    let properties = assets.cryptex1_properties().map_err(|_| service_error())?;
    let transfers: [(&str, &[u8]); 5] = [
        ("image", &assets.image),
        ("trustcache", &assets.trustcache),
        ("im4m", &ticket),
        ("info", &assets.info),
        ("volumehash", &assets.volumehash),
    ];
    let service = rsd
        .services
        .get(CryptexdClient::rsd_service_name().as_ref())
        .ok_or_else(service_error)?;
    let stream = adapter
        .connect_to_service_port(service.port)
        .await
        .map_err(|_| service_error())?;
    let mut client = RemoteXpcClient::new(stream)
        .await
        .map_err(|_| service_error())?;
    client.do_handshake().await.map_err(|_| service_error())?;
    let request = XpcDict::from([
        ("routine".into(), Xpc::String("install".into())),
        (
            "argv".into(),
            Xpc::Dictionary(install_args(properties, &transfers)),
        ),
    ]);
    client
        .send_object(request, true)
        .await
        .map_err(|_| service_error())?;
    for (id, (_, payload)) in (1..).zip(transfers) {
        client
            .send_file_transfer(id, payload)
            .await
            .map_err(|_| service_error())?;
    }
    let reply = client
        .recv()
        .await
        .map_err(|_| service_error())?
        .into_dictionary()
        .ok_or_else(service_error)?;
    if reply.contains_key("cferr")
        || reply.get("error").and_then(Value::as_signed_integer) != Some(0)
    {
        return Err(service_error());
    }
    installed_ddi(adapter, rsd)
        .await
        .map_err(|_| service_error())?
        .ok_or_else(service_error)?;
    Ok(())
}

// Adapted from jkcoxson/idevice cryptexd.rs (MIT, © 2026 Jackson Coxson;
// see ../iphone_transport/LICENSE.txt). 0.1.68 sends nonce persistence for both fields.
fn install_args(properties: XpcDict, transfers: &[(&str, &[u8])]) -> XpcDict {
    let mut args = XpcDict::from([
        ("auth".into(), Xpc::UInt64(0)),
        (
            "client-version".into(),
            Xpc::UInt64(cryptexd::CLIENT_VERSION),
        ),
        ("cryptex1-properties".into(), Xpc::Dictionary(properties)),
        (
            "image-type-index".into(),
            Xpc::Int64(cryptexd::DDI_IMAGE_TYPE_INDEX),
        ),
        (
            "nonce-persistence".into(),
            Xpc::UInt64(cryptexd::DDI_NONCE_PERSISTENCE),
        ),
        ("persistence".into(), Xpc::UInt64(cryptexd::DDI_PERSISTENCE)),
    ]);
    for (msg_id, &(key, payload)) in (1..).zip(transfers) {
        let size = XpcDict::from([("s".into(), Xpc::UInt64(payload.len() as u64))]);
        args.insert(
            key.into(),
            Xpc::FileTransfer {
                msg_id,
                data: Box::new(Xpc::Dictionary(size)),
            },
        );
    }
    args
}

fn request_xml(
    identity: &Dictionary,
    identifiers: &Dictionary,
    nonce: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let mut request = TSSRequest::new();
    request
        .add_cryptex1_tags(identity, identifiers, nonce)
        .map_err(|_| service_error())?;
    // idevice 0.1.68 only exposes remove or an HTTP send. Swift submits this over HTTPS.
    let mut fields = Dictionary::new();
    let manifest = identity
        .get("Manifest")
        .and_then(Value::as_dictionary)
        .ok_or_else(service_error)?;
    for key in [
        "@HostPlatformInfo",
        "@VersionInfo",
        "@UUID",
        "@Cryptex1,Ticket",
        "Cryptex1,Nonce",
        "Cryptex1,ProductionMode",
        "Cryptex1,UDID",
        "Cryptex1,UniqueTagList",
    ]
    .into_iter()
    .chain(identity.keys().chain(manifest.keys()).map(String::as_str))
    {
        if let Some(value) = request.remove(key) {
            fields.insert(key.to_owned(), value);
        }
    }
    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, &fields).map_err(|_| service_error())?;
    Ok(xml)
}

fn load(restore: &Path) -> Result<Cryptex1Assets, ProtocolError> {
    const MIB: u64 = 1024 * 1024;
    let bytes = read_asset(restore, "BuildManifest.plist", 8 * MIB)?;
    let build: Dictionary =
        plist::from_reader_xml(bytes.as_slice()).map_err(|_| service_error())?;
    let identity = select_cryptex_build_identity(&build).map_err(|_| service_error())?;
    let payload = |key: &str, limit| {
        let entry = identity
            .get("Manifest")
            .and_then(Value::as_dictionary)
            .and_then(|m| m.get(key))
            .and_then(Value::as_dictionary)
            .ok_or_else(service_error)?;
        let path = entry
            .get("Info")
            .and_then(Value::as_dictionary)
            .and_then(|i| i.get("Path"))
            .and_then(Value::as_string)
            .ok_or_else(service_error)?;
        let digest = entry
            .get("Digest")
            .and_then(Value::as_data)
            .ok_or_else(service_error)?;
        let bytes = read_asset(restore, path, limit)?;
        if &Sha384::digest(&bytes)[..] != digest {
            return Err(service_error());
        }
        Ok(bytes)
    };
    Ok(Cryptex1Assets::from_parts(
        payload("Cryptex1,GenericDmg", 128 * MIB)?,
        payload("Cryptex1,GenericTrustCache", 4 * MIB)?,
        payload("Cryptex1,CryptexInfoPlist", MIB)?,
        payload("Cryptex1,GenericVolume", MIB)?,
        identity.clone(),
    ))
}

#[cfg(unix)]
fn read_asset(restore: &Path, path: &str, limit: u64) -> Result<Vec<u8>, ProtocolError> {
    use std::io::Read;
    use std::path::Component;

    let relative = Path::new(path);
    if !restore.is_absolute()
        || relative.is_absolute()
        || path.is_empty()
        || restore
            .components()
            .skip(1)
            .chain(relative.components())
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(service_error());
    }
    let file = open_asset(&restore.join(relative)).map_err(|_| service_error())?;
    let metadata = file.metadata().map_err(|_| service_error())?;
    if !metadata.is_file() || !(1..=limit).contains(&metadata.len()) {
        return Err(service_error());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| service_error())?;
    if bytes.len() as u64 != metadata.len() {
        return Err(service_error());
    }
    Ok(bytes)
}

#[cfg(target_vendor = "apple")]
fn open_asset(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // A security-scoped URL grants access to the selection, not its parent directories.
    std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn open_asset(path: &Path) -> std::io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};

    let mut file = File::open("/")?;
    let mut parts = path.iter().skip(1).peekable();
    while let Some(name) = parts.next() {
        let name = CString::new(name.as_encoded_bytes())?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        if parts.peek().is_some() {
            flags |= libc::O_DIRECTORY;
        }
        // SAFETY: each lookup is one NUL-terminated component relative to a live directory.
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: openat returned a fresh descriptor owned only by this File.
        file = unsafe { File::from_raw_fd(fd) };
    }
    Ok(file)
}

#[cfg(not(unix))]
fn read_asset(_: &Path, _: &str, _: u64) -> Result<Vec<u8>, ProtocolError> {
    Err(service_error())
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist_macro::plist;

    fn identifiers() -> Dictionary {
        plist!(dict {"img4_chip_chip": 1, "img4_chip_ecid": 2, "img4_chip_cpro": true})
    }

    #[test]
    fn install_uses_distinct_ddi_and_nonce_persistence() {
        let args = install_args(XpcDict::new(), &[("image", b"ddi")]);
        assert!(matches!(args["persistence"], Xpc::UInt64(2)));
        assert!(matches!(args["nonce-persistence"], Xpc::UInt64(1)));
        assert!(matches!(args["image"], Xpc::FileTransfer { msg_id: 1, .. }));
    }

    #[test]
    fn xml_preserves_tss_headers_conversions_and_personalized_digests() {
        let identity = plist!(dict {
            "Cryptex1,ChipID": "0x10", "Cryptex1,ProductClass": 2,
            "Cryptex1,Type": 3, "Cryptex1,SubType": 4, "Cryptex1,UseProductClass": true,
            "Cryptex1,NonceDomain": 5, "Cryptex1,Version": 6, "Cryptex1,PreauthorizationVersion": 7,
            "Manifest": {
                "Cryptex1,GenericDmg": {"Info": {"Personalize": false}},
                "Cryptex1,GenericVolume": {"Info": {"Personalize": true}, "Digest": Value::Data(vec![8])}
            }
        });
        let xml = request_xml(&identity, &identifiers(), &[9]).unwrap();
        let fields: Dictionary = plist::from_reader_xml(xml.as_slice()).unwrap();
        assert_eq!(fields.len(), 17);
        assert!(fields.contains_key("@UUID"));
        assert_eq!(fields["Cryptex1,ChipID"], Value::from(16));
        assert_eq!(fields["Cryptex1,Nonce"], Value::Data(vec![9]));
        assert_eq!(
            fields["Cryptex1,GenericVolume"].as_dictionary().unwrap()["Digest"],
            Value::Data(vec![8])
        );
        assert!(!fields.contains_key("Cryptex1,GenericDmg"));
    }

    #[cfg(unix)]
    #[test]
    fn asset_reads_reject_escapes_links_and_oversize_files() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("image"), b"ddi").unwrap();
        symlink("image", root.join("link")).unwrap();
        symlink(".", root.join("Firmware")).unwrap();
        assert_eq!(read_asset(&root, "image", 3).unwrap(), b"ddi");
        assert!(read_asset(&root, "image", 2).is_err());
        for path in ["link", "Firmware/image", "../image", "/etc/hosts"] {
            assert!(read_asset(&root, path, 1024).is_err());
        }
    }

    #[test]
    #[ignore = "requires the local Xcode DDI"]
    fn xcode_restore_generates_request_offline() {
        let assets = load(Path::new(
            "/Library/Developer/DeveloperDiskImages/iOS_DDI/Restore",
        ))
        .unwrap();
        assets.cryptex1_properties().unwrap();
        let xml = request_xml(&assets.build_identity, &identifiers(), &[0; 32]).unwrap();
        let fields: Dictionary = plist::from_reader_xml(xml.as_slice()).unwrap();
        assert_eq!(fields["@Cryptex1,Ticket"], Value::Boolean(true));
    }
}
