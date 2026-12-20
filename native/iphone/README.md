# Try the iPhone reference host

This experimental Swift app embeds the Praefectus Rust engine and uses CoreDevice to capture the screen and send input on the same iPhone. You submit each action yourself. After setup, the app uses a loopback VPN instead of a computer relay. A separate host has captured the screen, tapped and typed on a physical iPhone with this executor. **This reference app has not been verified end to end on a physical phone.**

Start with the simulator to check the UI. If you only need a screenshot over USB, skip the app and use [USB observation](#check-one-screenshot-over-usb).

## Embed the host in another iPhone app

Use [bindings.sh](bindings.sh) to build the Rust archive and generate the `PraefectusHost` Swift module with eqswift. Import `PraefectusHost` and pass JSON as `Data` to `phoneCall(input:)` off the main thread. The host owns pairing, signing and the private working directory. Call `phoneBegin()` before connecting, poll `phoneStage()` for connection progress and call `phoneCancel()` to interrupt the session. Drain outstanding calls before beginning another session.

Copy the `SWIFT_INCLUDE_PATHS`, `LIBRARY_SEARCH_PATHS` and `OTHER_LDFLAGS` settings from [Host.xcconfig](Host.xcconfig) into the embedding target. Set `PRAEFECTUS_RUST_LIB_DIR` to the generated library directory for that target: `target/aarch64-apple-ios/debug` for a device or `target/aarch64-apple-ios-sim/debug` for an Apple Silicon simulator. The `PraefectusHost` subdirectory supplies the Swift module and C module map. Link both `libPraefectusHost.a` and `libpraefectus_iphone_host.a`, along with the system libraries and frameworks listed in `OTHER_LDFLAGS`. Do not mix device and simulator artifacts.

`discover` returns service information and bundle IDs. `launch_catalog` returns an `applications` map of visible bundle IDs to display names, which may be empty if discovery times out. Pass `display: [uniqueId, displayId]` to `observe` to select a display. Omit it for the default display. Only a trusted host can opt into `allow_dynamic_input: true` at connection time. It permits Home, taps, one-step scrolling and text input across pixel changes on the same display. Use `scroll` to move the viewport by a quarter of the screen. A `drag` to a specific endpoint still requires matching pixels. A moved control or changed focus can redirect input. The reference app leaves this off.

To request a context menu, pass `{"kind":"click","button":"right","count":1,"allow_coordinate_fallback":false}` as the action in `prepare`. Execute the signed request unchanged. The executor holds the observed point for about 700 ms and lifts without moving. Long presses follow the same display and pixel checks as taps, including opt-in dynamic input. Without a stream on a secondary display, the executor targets that display through Indigo only when dynamic input is enabled. Observe again to check whether a menu opened. Never replay an `outcome_unknown` request.

For experimental live observations, include `live_video` in `observe`. Both values opt into read-only accessibility updates when the device supports them. Treat `controls` as private, untrusted screen data. It contains labels, roles and normalized centers measured from the top left, or null when unavailable. No overlay or focus change is requested.

The live response adds `ax_status`: `ready` (controls included), `unavailable` (service not advertised), `pending` (waiting for a push), `disconnected` (connection failed or ended), `no_controls` (unusable update or no eligible controls), `stale`, or `geometry_mismatch`. Only `ready` includes non-null controls. Remove `ax_status`, `controls` and `video` before passing coordinates to strict decoders. Rust hosts can call `IphoneExecutor::observe_live_with_status` with the same arguments as `observe_live`.

Live renews the existing read-only subscription when a push expires during capture. It does not request a direct tree snapshot, wait for AX after capture, or retry the image. Updates must be less than 700 ms old and match the display aspect ratio within 1%. Input or a display switch invalidates the old subscription. A changed image cannot reuse a push from before capture. AX and pixels are not atomic: a transition during capture can still produce inconsistent evidence. Check the image before acting; never infer foreground identity from a label.

Use entries with role `text` as reading evidence only, never as tap targets. A snapshot includes only eligible onscreen elements, not an app’s full dataset. Live captures can be JPEG or PNG. Decode the image by its signature.

Use `live_video: true` with dynamic input to allow a recent, same-size JPEG from the display stream or a fresh screenshot. `video` indicates JPEG encoding, not whether the stream is connected. Use `false` for a PNG before a drag. Omit the field for the original PNG-only response. The executor still checks the display before input.

### Experimental pairing on iOS 27

With the host disconnected, call `start_pairing` only at the owner's request. Publish the returned `identifier`, `port` and `txt` as a temporary `_remotepairing-pairable-host._tcp` Bonjour service. Inform the owner if the name will be visible on the local network. The listener rejects connections from other devices. Poll `poll_pairing` with the same `identifier`. `connected` and `handshake` indicate progress, not trust. Show the `pin` for the owner to enter in Developer Mode settings, then continue polling for `record` (hex-encoded XML). Store the record in device-only Keychain. Never log either payload.

Withdraw the advertisement and call `cancel_pairing` with that identifier on dismissal, lock or expiration. Each attempt expires after 90 seconds. No automatic fallback runs on failed verification. Pairing does not install a developer image. After connection, `displays` returns integrated display routes when advertised or an empty list otherwise. Neither flow has been verified on physical iOS 27 hardware.

### Prepare a developer image before capture

To check whether assets are needed, call `prepare_image` without `restore` after `phoneBegin()`. This only checks the paired device. Acquire assets only on an explicit `installed: false`, never on an error. Preparation checks again before requesting a ticket.

With no active session, ask the owner to select a compatible, unpacked Xcode `iOS_DDI/Restore` folder and approve sending device identifiers to Apple. Call `phoneBegin()`, then `prepare_image` with `port`, `pairing_plist` and the absolute `restore` path. This uses the authenticated tunnel without opening screen capture. If `installed` is true, skip installation.

Otherwise send the hex-decoded `request` as XML to `https://gs.apple.com/TSS/controller?action=2` over HTTPS without redirects. Pass the returned Apple ticket as hex to `install_image` with the same `identifier`. Never log these values. The attempt is single-use. Always call `disconnect` when finished, including on cancellation. If the result is uncertain, check service availability before another attempt. The framework does not distribute Apple images. Physical installation remains experimental.

## Check the host without a phone

Use a repository checkout on an Apple Silicon Mac with full Xcode, an installed iPhone simulator running iOS 18 or later, and rustup. Run all commands from the repository root. The [build script](build.sh) adds the Rust target, builds the Rust library, and builds an unsigned Debug app. It does not install or upload the app.

```sh
cargo install cargo-eqswift --locked --version 0.2.0
bash native/iphone/build.sh aarch64-apple-ios-sim
xcrun simctl list devices available
```

Replace `SIMULATOR_ID` with the ID of a simulator without stored pairing credentials. The UI test keeps screenshots in the test results.

```sh
xcodebuild -project native/iphone/PraefectusPhone.xcodeproj \
	-scheme PraefectusPhone -configuration Debug \
	-destination 'platform=iOS Simulator,id=SIMULATOR_ID' \
	-derivedDataPath target/iphone-xcode \
	PRAEFECTUS_RUST_LIB_DIR="$PWD/target/aarch64-apple-ios-sim/debug" \
	CODE_SIGNING_ALLOWED=NO test
```

Expect `TEST SUCCEEDED`. [AppUITests.swift](AppUITests.swift) checks refusal without pairing, the confirmation switch, and operation fields. It does not connect to phone services.

To check host authorization and authenticated pairing without a device, run:

```sh
cargo test --locked -p praefectus-iphone-host --lib
cargo test --locked -p praefectus-phone --lib authenticated_rpc_and_adversarial_handshakes
```

On macOS, this optional test uses [a test-only adapter](../../phone/ApplePairingPeer.m) and Apple's private CoreUtils framework. It checks setup, verification, and session-key agreement with `CUPairingSession`, not the iPhone pairing service.

```sh
cargo test --locked -p praefectus-phone --lib apple_pairing_framework_interoperability -- --ignored
```

## Prepare a physical iPhone

Use only a phone you own or have permission to test. Before installing, check that you can supply all of the following:

- An iPhone running iOS 18 or later. This is the app's deployment minimum, not a compatibility guarantee.
- An Apple development team and signing profile valid for the phone, Developer Mode, and a compatible mounted developer disk image. Use authorized developer tools to prepare the image. The app does not mount it or renew signing.
- A trusted Mac or Linux computer with an existing USB trust relationship with the phone and a local `/var/run/usbmuxd` socket.
- A trusted external loopback VPN that routes `10.7.0.1` back to this phone, including dynamic developer-service ports. The app does not include a VPN.
- The phone's current RemotePairing port and a tunnel-capable endpoint with compatible CoreDevice services. Get the port from your developer tooling. The app does not discover it.

### Build and install the app

1. On the Mac, install the pinned `cargo-eqswift` version with `--locked` as shown in [Check the host without a phone](#check-the-host-without-a-phone), then build the unsigned device app:

	```sh
	bash native/iphone/build.sh aarch64-apple-ios
	```

2. Open `native/iphone/PraefectusPhone.xcodeproj` in Xcode. Select the **PraefectusPhone** target and set your team and a unique bundle identifier.
3. In **Build Settings**, set `PRAEFECTUS_RUST_LIB_DIR` to the absolute path of `target/aarch64-apple-ios/debug` in this checkout. Do not use the simulator library.
4. Select the authorized iPhone as the destination. Sign and install the Debug app with Xcode.

### Pair through Developer Mode on iOS 27

Tap **Pair via Developer Mode (iOS 27, no Wi-Fi needed)**. The app advertises a temporary pairable host on the phone itself, so Wi-Fi, a VPN and a port are not needed. Open Settings, go to Privacy & Security, then Developer Mode, and choose the host named in the app. Enter the pairing code the app shows there, and switch back quickly: each attempt expires after 90 seconds and iOS suspends the app soon after it leaves the foreground. The first attempt asks for Local Network access. Experimental and not verified on a physical phone.

### Pair automatically on the phone

Instead of importing a file, enable the loopback VPN, enter the current RemotePairing port and tap **Pair automatically (no file needed)**. The app reaches this iPhone's own RemotePairing service at `10.7.0.1` through the VPN, which must give the phone a tunnel address in `10.7.0.0/16` (LocalDevVPN uses `10.7.1.1`). When it asks for the pairing code, type the 6-digit code that iOS shows and tap **Submit code**. The host builds the record itself and stores it in the device-only Keychain; each attempt expires after 90 seconds. Keep the app open until it finishes. This path is experimental and has not been verified on a physical phone.

### Export and import a pairing record

The public setup PIN does not authenticate the device. Setup relies on the trusted computer, its USB service, and the physical USB connection. There is no network setup fallback.

1. Unlock the phone and connect it by USB to the trusted computer. Verify the phone's unique device identifier (UDID) in your developer tools.
2. On that computer, replace `OWNED_USB_DEVICE_UDID` with the exact UDID and `NEW_OUTPUT_PLIST` with a new private file path. The [pairing helper](../../phone/examples/iphone_pair.rs) creates a credential file with mode `0600`. Approve a trust prompt only for the intended computer.

	```sh
	cargo run --locked -p praefectus-phone --example iphone_pair -- OWNED_USB_DEVICE_UDID NEW_OUTPUT_PLIST
	```

3. Transfer the file securely to the phone. Tap **Import pairing plist** and select the file. After the app confirms storage, remove exported copies.

Import stores a readable plist in the device-only Keychain. It does not prove the record works. When you connect, the client checks the device identity pinned during USB setup. A traditional lockdown plist or an old host-only RemotePairing record is insufficient. Export a new record instead of editing identity fields.

## Connect and run one action

Input goes to the shared device, not a specific app. Use a harmless test screen without sensitive content. **Paste text** replaces the system clipboard and sends Command-V to the focused field. The coordinates do not focus the field. Paste and launch share a text field, so check its contents after switching operations.

1. Enable the loopback VPN. Enter the current **RemotePairing port**. The initial value `49152` is a placeholder.
2. Tap **Connect to this iPhone**. Allow local network access if prompted. A successful connection enables local execution for 15 minutes. Turn on **Confirm each action** if you want a second prompt. It is off by default.
3. Tap **Discover services and apps**. The app displays counts, not bundle identifiers. `Native input advertised: true` means the phone lists services for at least one input action. Some devices may support only Home. Discovery does not prove that input works.
4. For **Launch app**, enter an installed app's bundle identifier and skip to step 6. Otherwise, tap **Observe after 3 seconds** and switch to the target app during the delay. Return to Praefectus after capture. Check that the preview shows the intended screen.
5. Choose **Tap**, **Swipe**, **Scroll down**, **Paste text**, or **Home**. Enter X and Y as whole pixels in the original screenshot, not the scaled preview. Start at zero and stay below the image width and height. For **Swipe**, choose a different end point in the same image. For **Scroll down**, leave at least a quarter of the screen height above the starting point for the upward swipe. Even Home and paste require a valid point.
6. Tap **Run after 3 seconds**. If prompted, tap **Authorize this action**. For actions with coordinates, switch back to the target app during the delay. The latest screenshot must still match the screen pixels and geometry and be no more than 30 seconds old at execution.
7. Inspect the phone, then return to read the result. Tap **Stop and revoke** when finished.

The Swift host signs each submitted request with a device-only Keychain key. The Rust engine verifies the signature. Each grant lasts at most 15 seconds and expires no later than the session. Reconnecting starts a new session and discards old targets. iOS can suspend or terminate the app. Each operation gets limited background time, and background-task expiry revokes the session.

**Stop cannot undo a dispatched action.** `succeeded` means unverified delivery, not proof of the intended effect. For `outcome_unknown`, a disconnect, or an interrupted action, inspect the phone first. Never retry automatically. Even starting the display stream can affect the device.

If display streaming fails to start, Home and opt-in dynamic taps, scrolling, text, Command-L and Return can still try HID once after a fresh frame check. The only supported `hotkey` is `["command", "l"]`. Check the focused app before requesting it and verify the field before Return, which can submit a form. A successful fallback write records `iphone_hid_without_stream` in `fallback_chain`. Check the next screenshot: the phone can accept a write without routing it to the app.

Revocation does not erase the pairing record, `screen.png`, or the operation ledger `operations.jsonl`. Protect the app's private files and test results. Never log the plist or enable verbose `idevice` tracing.

## Troubleshoot a failed operation

| Symptom | What to check |
| --- | --- |
| USB export fails | Check the exact UDID, physical USB connection, existing lockdown trust, local `usbmuxd`, and unused output path. |
| Import or connection fails | Import a valid plist no larger than 64 KiB. Check the port is between 1 and 65535, local network permission, VPN route, and developer image. A computer-created record may not work for a same-phone connection. |
| Discovery works but input does not | Check for a working DisplayService media session and HID services. Paste also needs the pasteboard service. The global-input restriction blocks dispatch. There is no XCTest or accessibility fallback. |
| A target expires or the screen changes | Capture again on a stable screen. Rotation, animation, or a change in focus can invalidate the image. The app does not offer a pixel-check override. |
| The session expires or the transport breaks | Inspect any pending effect. Reconnect and capture a new screenshot before sending more input. |

Before relying on the app, verify USB setup, same-phone authentication and routing, capture, and each intended action on an authorized device with the computer disconnected after setup. Check rotation, stale targets, cancellation, replay, lock and unlock, reboot, and background expiry. The separate [Home XCTest diagnostic](validation/README.md) tests a different path, not this executor.

## Check one screenshot over USB

On a trusted Mac or Linux computer with the authorized phone connected by USB and existing lockdown trust, replace `OWNED_USB_DEVICE_UDID` with its exact UDID:

```sh
cargo run --locked -p praefectus-phone --example iphone_observe_usb -- OWNED_USB_DEVICE_UDID
```

The [example](../../phone/examples/iphone_observe_usb.rs) requests one screenshot through `screenshotr`, decodes it in memory, and prints metadata only. Look for `ok`, `decoded_pixels_verified`, and `bounds_verified` set to `true`. This passed once on an iPhone 13 running iOS 16.3.1 at 1170 × 2532 pixels. That phone's USB pairing handshake did not advertise incoming tunnels. Neither result establishes compatibility with other phones. USB observation provides no input, no target for CoreDevice actions, and no automatic fallback.

## Source and licenses

The [Swift app](App.swift) and [Rust host](src/lib.rs) use the [`praefectus-phone` crate](../../phone), not the desktop CLI. Praefectus remains [ISC](../../LICENSE). Device services use MIT-licensed [idevice 0.1.68](https://crates.io/crates/idevice/0.1.68). See the adapted [RemotePairing client](../../phone/src/iphone_transport/README.md), its [MIT notice](../../phone/src/iphone_transport/LICENSE.txt), and the [import script](import-transport.py).

Interoperability research reviewed [Poki at `7725461`](https://github.com/JosssphZhou/poki/tree/77254611596335464927258f62c7641b95ef2d02), licensed AGPL-3.0-only. Unlike Poki's built-in loopback and default in-process XCTest controller, this app requires an external VPN and uses CoreDevice. No Poki source, assets, or patches are included. See [Acknowledgements](../../ACKNOWLEDGEMENTS.md).
