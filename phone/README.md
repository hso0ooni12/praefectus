# Praefectus Phone

`praefectus-phone` provides experimental iPhone observation and input through Apple CoreDevice. It runs in an iOS app or on a computer connected to the paired device. It does not support Android.

```sh
cargo add praefectus@0.10 praefectus-phone@0.10
```

Upgrading from 0.9? Remove the `iphone` feature from `praefectus` and replace `praefectus::iphone::` with `praefectus_phone::`. Keep `Engine`, `CancellationToken`, and the signing and protocol types in `praefectus`.

## Observe a paired phone

Follow the [reference host setup](https://github.com/softwarecorporation/praefectus/blob/v0.10.0/native/iphone/README.md) first. The host selects the endpoint and loads the device-pinned pairing record from private storage. Never accept either from the agent. These calls block and own a Tokio runtime. Run them on a dedicated worker thread outside an async runtime.

```rust,no_run
use praefectus::{CancellationToken, ProtocolError, TargetRef, now_ms};
use praefectus_phone::{IphoneConfig, IphoneExecutor};
use std::net::SocketAddr;

fn observe(endpoint: SocketAddr, record: &[u8], cancel: &CancellationToken)
    -> Result<(IphoneExecutor, TargetRef), ProtocolError>
{
    let config = IphoneConfig::computer_assisted(endpoint, record)?;
    let phone = IphoneExecutor::connect_cancellable(config, cancel, |_| {})?;
    let screen = phone.observe_screen(cancel, now_ms() + 15_000)?;
    // Pick coordinates from this frame only. This example sends no input.
    let target = screen.target(100, 200)?;
    Ok((phone, target))
}
```

On iOS use `IphoneConfig::on_phone(port, record)` with a host-managed loopback VPN.

On a Mac or Linux computer, `observe_iphone_over_usb` reads a screenshot from a trusted USB device. It does not enable input. This helper is unavailable on iOS, visionOS and Windows.

## Authorize an action

Pass the same executor to `praefectus::Engine::new` with a private ledger and your host verifier. Sign the approved action and target together. See the [signed example](https://github.com/softwarecorporation/praefectus/blob/d1573530adcadc753175e6cc1ce38b6382749349/examples/signed_execution.rs) for the protocol and the [Rust host](https://github.com/softwarecorporation/praefectus/blob/v0.10.0/native/iphone/src/lib.rs) for phone-specific requests. Inspect `report.terminal()` after execution. Reconcile `outcome_unknown` with the device instead of resending the action.

Use `VerificationPolicy::None` for unverified delivery and inspect the device afterward to confirm the result. The phone rejects the signed example's `TargetState` policy. Its only other supported policy, `SnapshotChanged`, cannot prove the requested effect, even if pixels change.

The executor checks pixels by default. `allow_dynamic_input()` can send taps or text to a different control if focus or content changes. Keep pairing records, screenshots and typed text out of logs.

Check `engine.capabilities()` after selecting a display. An advertised action can support only some variants. For example, a phone with only Indigo input can accept `press` for Home without a display stream. If the direct keyboard route is unavailable, the executor rejects direct text rather than silently switching to the clipboard.

For `scroll`, set `amount` to 1. Leave a quarter of the display free in the direction of finger travel, opposite the scroll direction. The executor rejects shorter paths before contact rather than risk a tap.

For `type_text`, set `clear` to false and omit `delay_ms`. Direct typing assumes a US keyboard and accepts up to 128 ASCII bytes of letters, digits, spaces, periods, hyphens and slashes with `press_return: false`. Other text or `press_return: true` requires the pasteboard service and replaces the clipboard, as does `paste`. Obtain approval for that side effect. Both actions require 1 to 16,384 UTF-8 bytes.

ISC. The adapted RemotePairing client retains its [MIT notice](https://github.com/softwarecorporation/praefectus/blob/v0.10.0/phone/src/iphone_transport/LICENSE.txt).
