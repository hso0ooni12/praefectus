# Acknowledgements

Third-party Rust dependencies retain their respective licenses and copyright notices. See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for the generated locked dependency inventory.

iPhone interoperability research reviewed [Poki at `7725461`](https://github.com/JosssphZhou/poki/tree/77254611596335464927258f62c7641b95ef2d02), licensed AGPL-3.0-only. No Poki source, assets, or patches are included or linked. Praefectus's optional iPhone executor uses the separately distributed [MIT-licensed idevice 0.1.68](https://crates.io/crates/idevice/0.1.68) protocol library and an adapted MIT RemotePairing client from that crate. Its provenance, adaptations, and full permission notice are retained in [src/iphone_transport](src/iphone_transport/README.md). Praefectus's own executor and reference phone host remain ISC. Poki's current default in-process XCTest controller differs from Praefectus's experimental native CoreDevice path.
