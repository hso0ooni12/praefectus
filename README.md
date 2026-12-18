# Praefectus

Praefectus is a Rust library and JSON CLI for inspecting desktop controls and acting on them. A fenced action binds the request to a recent observation. Praefectus checks that the target still matches before dispatch.

Use the CLI to inspect your setup. For host-authorized execution, use the [Rust library](https://docs.rs/praefectus/latest/praefectus/) with your own `Ed25519AuthorityVerifier`. The CLI signs its own requests and cannot enforce independent host approval.

## Install the CLI and check capabilities

Praefectus requires Rust 1.89 or later. To check the native backend without reading window contents or sending input, run:

```sh
cargo install --locked praefectus
praefectus capabilities
```

Look for `"ok":true` and check `data.permissions` and `data.supported_actions`. In this checkout, the CLI lists only element actions. The library reports the full backend capabilities. Availability still depends on the target.

## Try the Rust library

In your Rust project, run `cargo add praefectus`. Version 0.9.1 accepts `VerifyingKey` values from `ed25519-dalek` 2 and 3. For an empty keyring, use `Ed25519AuthorityVerifier::default()` instead of `new([])` because Rust needs a key type to infer the latter.

`cargo install` and `cargo add` above use crates.io. Unlike the tagged `v0.9.1` CLI, this checkout rejects `click` and `move` at the command boundary. To try this checkout, run from the repository root:

```sh
cargo run --locked -- capabilities
cargo run --locked --example capabilities
```

The [library example](examples/capabilities.rs) constructs an `Engine` with `NativeExecutor` and `DenyAuthority`, which cannot authorize actions. It prints the capabilities and ends with `status=none` because its temporary ledger has no matching operation.

## Trust model

Praefectus implements protocol v2 as a policy-neutral Rust library and JSON CLI for computer-use execution. Models propose strict `ActionRequest` values; the host retains planning, identity, approval, permissions, and policy ownership. The host signs one bounded `AuthorityGrant` with Ed25519, and Praefectus verifies it against a host-pinned issuer key before it claims or dispatches an operation.

The protocol provides durable at-most-once dispatch. Desktop and browser APIs are not transactional, so a crash, cancellation, or verification failure after dispatch can produce `outcome_unknown`; Praefectus never reports those cases as safely cancelled or retries them automatically.

## CLI

The CLI writes one stable JSON envelope to standard output: `{"ok":true,"data":...}` on success or `{"ok":false,"error":{"code":...,"message":...}}` on failure. Exit code `0` means success, `2` means invalid CLI usage, `3` means a protocol, observation, or serialization failure, and `1` is reserved for failure to write the JSON envelope itself. Only that last failure writes a diagnostic to standard error.

### Check an operation

Run `praefectus status --ledger ./operations.jsonl OPERATION_ID` with the ledger path and operation ID used for execution. The response contains the stored terminal acknowledgement or `"data":null` if none exists. A missing acknowledgement does not prove that the action had no effect.

### Inspect a window

Observations can contain private application content. Only inspect windows you have permission to read.

- `praefectus observe` returns an accessibility snapshot of the active surface with short element tags such as `e1`.
- `praefectus surfaces` lists available surfaces. Replace `SURFACE_ID` in `praefectus observe-surface SURFACE_ID` with an ID from that list to inspect one surface without activating it.

Observation commands use a 30-second deadline and return `observation_error` with exit code `3` when observation is unavailable.

### Control global input

Global input is allowed by default and can reach the wrong window if focus changes. Run `praefectus allow-global-input` to check the setting. Run `praefectus allow-global-input deny` to restrict it or `praefectus allow-global-input allow` to remove the restriction. Adding `--no-yolo` to any command **persists** the restriction beyond that command.

### Execute a self-authorized action

`execute --self-authorize-no-host-boundary` reads one JSON object from stdin with `observation` (the `data` from a recent `observe` or `observe-surface` response), `tag` (a short tag from that exact observation), and `action` (a protocol action object). Optional `interaction_mode` defaults to `interactive`; optional `verification` defaults to `none`, except `set_value`, which defaults to a hash of the supplied value. For example, select an observed tag, then send `{"observation": OBSERVATION, "tag": "e1", "action": {"kind": "invoke"}}` on stdin. `OBSERVATION` represents the actual observation object, not a literal JSON value. The snapshot expires quickly and the native backend revalidates its stored fence and live target before dispatch. Do not reuse a tag with a different snapshot.

The command supports `invoke`, `set_value`, `type_text`, `press`, `hotkey`, `paste`, `scroll`, `select_text`, and `perform_secondary_action`, subject to native platform capabilities. The action object uses the library's strict protocol fields. The command generates an ephemeral key, signs one short-lived grant bound to the complete request, and verifies it using `Ed25519AuthorityVerifier`. This self-signing same-user CLI establishes no independent host-authority boundary; trusted hosts should inject their own verifier through the library. It never retries an action. A successful terminal returns the full report in `data`; a non-success terminal returns exit 3 with the full report in `error.report`, including `outcome_unknown` when verification cannot establish the result. Reconcile the actual state before any retry. Screenshot bytes, typed text, clipboard contents, selectors, credentials, and backend detail are excluded from output and trajectory logs.

## Library

Use `Engine<E>` with a host-selected `Executor` and `AuthorityVerifier`. Protocol v2 uses strict, versioned, unknown-field-denying request, target, acknowledgement, terminal, receipt, and verification types. A host computes the canonical action hash, atomically consumes its own approval, binds its UID/subject, session, policy generation, risk, expiry, operation ID, and hash into `AuthorityGrant`, and signs it. `Ed25519AuthorityVerifier::new` rejects invalid identifiers and duplicate issuer/key identifiers instead of choosing one key. Praefectus never owns host approval or policy ledgers. Hosts can use `CancellationToken` for cooperative cancellation and implement another executor. Engine calls the boundary-aware observation, resolution, and shared-context methods; custom executors should override them when their provider can honor cancellation or deadlines within a blocking operation. The host must isolate its ledger and observation directory from untrusted same-UID filesystem writers; user-only permissions do not create a boundary between processes already running as that user.

### Native actions

`NativeExecutor` uses macOS Accessibility (AX), Windows UI Automation (UIA), and Linux AT-SPI2. All three backends support `invoke` and `set_value` when permissions and target capabilities allow. `invoke` activates a control through accessibility. It never sends a pointer click.

Check `supported_actions` for `click`, `type_text`, `press`, `paste`, `hotkey`, `move`, and `scroll`. Platform limits also apply:

- macOS supports `select_text` with range readback and `perform_secondary_action` for allowlisted actions the live element still advertises. The latter excludes the activation action and applies the same checks as `invoke` to activation equivalents. Scrolling uses the accessibility page-scroll action when available and a per-process wheel event otherwise. Both report the per-process route.
- Use the library for `click`, `move`, and `drag`. Only the macOS native backend advertises `drag`. It requires two fenced coordinate targets, both bound by the action hash.
- Windows supports one-step semantic scrolling when UIA reports the matching scroll pattern.
- Linux X11 display validation requires an authenticated native Xorg peer, RandR topology, and no XWAYLAND extension. Global input requires XTEST. Wayland supports portal screenshots only. It does not send global input through XWayland.

Every semantic target binds its observation generation and expiry, backend provenance, process identity and generation, window identity, display geometry, opaque element identity, and element fingerprint. Praefectus rejects missing, hidden, disabled, unstable, stale, ambiguous, or mismatched elements. Unix permissions or a protected current-user Windows ACL restrict access to private state.

### Browser actions

Browser hosts can opt into `CdpExecutor` with a host-constructed `CdpConfig`. Configuration accepts only an exact IPv4 loopback endpoint and binds one explicit target ID to a live browser PID and process generation. The implementation observes the selected page or webview's root frame through the DOM Snapshot and Accessibility domains, uses an isolated world for fixed actionability probes, and exposes fenced semantic invoke, single-step element scroll, and value actions only after a current observation supplies real display geometry. CDP invoke revalidates the exact root-frame object, document, geometry, accessibility fingerprint, and actionability immediately before one fixed object-bound native HTML activation; it never advertises or dispatches pointer click. CDP scroll requires amount `1` and `VerificationPolicy::None`, revalidates the root-frame target, geometry, exact hit target, and directional scrollability, then runs one fixed internal offset update on the resolved node. It succeeds only when that exact node reaches the intended offset; it does not send wheel input, activate a target, or fall back to caller JavaScript, an ancestor, or another DOM node. `SemanticObservation::target(tag)` is the intended short-tag selection path; CDP dispatch performs its own stricter live actionability and identity checks rather than requiring the generic conservative `route_action` helper. CDP sessions are shared-desktop by default; background invoke, scroll, and value actions require the host to construct an isolated session because the CDP executor has no native foreground or cursor sentinel. CDP configuration is library-only: it is not a CLI or model parameter, it does not accept remote endpoints, and it does not expose arbitrary JavaScript execution.

### Operation recovery

A host can supply an `OutcomeLedger` alongside its `Executor` and `AuthorityVerifier`. `OutcomeLedger::begin` is keyed by `OutcomeKey`, which is the operation ID and the canonical action hash, and returns `Dispatch`, `Recorded` with the stored terminal, or `Interrupted`. Praefectus consults it before dispatch: a recorded terminal is returned without re-dispatching the effect, and an operation the ledger already granted but never recorded terminates as `outcome_unknown` without dispatch. Praefectus records terminals for granted operations in the host ledger and never owns its storage. Recovery of an incomplete local claim also calls `begin`, but does not dispatch even if the host grants it. `NullOutcomeLedger` records nothing and always grants dispatch, which leaves the built-in per-operation file ledger as the only durability. `MemoryOutcomeLedger` is a process-local reference implementation for tests and single-process hosts. An attempt counter is deliberately not part of the key: a retried attempt of the same operation and action must resolve to the recorded outcome rather than dispatch again.

`INTERRUPTED_OUTCOME_MESSAGE` is the stable statement a host surfaces to the model when an outcome was lost: the outcome was not recorded, and the actual state must be verified before anything with side effects is redone. It appears in the `outcome_unknown` terminal message for a durable claim without a terminal receipt and for a ledger grant without a recorded outcome. It carries no screenshot bytes, typed text, clipboard contents, selectors, credentials, or backend detail.

When an execution waits for a contended ledger lock, cancellation or the authority-bounded deadline ends the wait with a ledger error rather than a terminal acknowledgement. Another attempt may already be running, so this error does not prove that the operation had no effect. `status` has no deadline parameter and can still wait for the ledger lock.

### Background execution

`ActionRequest.interaction_mode` is required and authority-bound. `interactive` permits the executor's advertised route. `background_only` refuses any action whose runtime capability cannot satisfy the host-selected session isolation. Capabilities report that executor-owned `session_isolation` before execution, and receipts bind it afterward. A model cannot assert that a session is isolated: `SessionIsolation` belongs to the executor configuration constructed by the host.

On a shared native desktop, check `action_capabilities` for background support. Praefectus samples the foreground process and window, keyboard or accessibility focus, and pointer before background dispatch and again afterward. A change or an unavailable sentinel makes the result `outcome_unknown`, even when target verification succeeds. `unchanged_at_boundaries` describes only those two samples. Receipts report the requested interaction mode, actual session isolation, delivery route, and context-preservation result. Global pointer delivery is never advertised as shared-desktop background execution.

macOS delivers input aimed at a fenced element to that element's process through `CGEventPostToPid`, reported as the `per_process_event` delivery route. That delivery does not move the pointer or change the foreground application, so it is background-capable under the same sentinel guard as the target-addressed actions; it is not a noninterference claim, because the target process still receives synthetic input. A coordinate target carries no process identity, so `click`, `move`, and `drag` keep the global `pointer` route and are never background-capable. On every platform, an input action that cannot be delivered to a specific process is allowed by default. Pass `--no-yolo` or run `praefectus allow-global-input --no-yolo` to persist the old refusal (a private regular file under the Praefectus state directory). `PRAEFECTUS_NO_YOLO=1` or `PRAEFECTUS_ALLOW_GLOBAL_INPUT=0` restricts the current process even without that file; `PRAEFECTUS_ALLOW_GLOBAL_INPUT=1` or `PRAEFECTUS_NO_YOLO=0` restores the unrestricted default. Linux and Windows have no per-process delivery path, so their input synthesis uses this global route unless `--no-yolo` is set. Praefectus reports these refusals as no effect, never as an unknown outcome, because nothing was dispatched.

macOS accessibility trees are read through `AXChildren`, falling back to `AXRows` and then `AXVisibleChildren` when the preceding axis is absent, empty, or larger than the traversal bound. The same precedence resolves observation paths, so an element's index means the same thing at observation and at dispatch. Some applications, notably Chromium and Electron hosts, only publish a full tree once `AXEnhancedUserInterface` or `AXManualAccessibility` is set on their application element. Praefectus never sets those implicitly: the host opts in with `PRAEFECTUS_AX_OPT_IN=AXEnhancedUserInterface,AXManualAccessibility`, and every attribute actually applied is recorded in `SemanticProvenance::host_opt_ins`, which is covered by the provenance hash that fences every target. A target observed under an opt-in therefore cannot be replayed against an observation taken without it.

Strong noninterference requires a host-owned isolated desktop, browser profile/process, session, container, or virtual machine. `host_isolated` records that trusted executor configuration; Praefectus does not create or coordinate those environments. CDP invoke, scroll, and value actions are background-capable only under that isolation contract. This follows the common split in the reviewed systems: exact semantic or protocol-addressed delivery can avoid activation, while dependable concurrent pointer input requires a separately owned environment.

### Coordinate targets and auxiliary actions

Protocol v2 accepts native coordinate targets only from a current `NativeExecutor::observe_coordinates` record whose display geometry and screen-content hashes still match. The native and CDP backends do not return screenshot bytes. Screenshot bytes never enter requests, receipts, ledgers, trajectories, or plugin results.

`screenshot`, `application`, `window`, `open`, and `clipboard_write` are auxiliary host actions. They require `TargetRef::None` and `VerificationPolicy::None`. The macOS backend advertises `application`, but the CLI does not accept auxiliary actions. If an effect must bind to an observed window, use a fenced semantic target instead.

## Protocol guarantees

- Strict protocol, action, target, and verification versions and JSON fields.
- Same operation ID and action hash replays the stored terminal result.
- Same operation ID with a different hash is rejected as a conflict.
- A durable claim without a terminal result becomes `outcome_unknown` on recovery, and its message carries the interrupted-outcome statement.
- A host outcome ledger resolves a re-presented operation from its recorded terminal instead of dispatching again.
- Except for auxiliary host actions, requests require an observation-fenced semantic element or coordinate target.
- Cached element targets are rejected when their live process, process generation, window, display, provenance, observation generation, or element fingerprint is stale.
- Cancellation and deadlines are checked before every effect and between repeated or chunked operations.
- Receipts contain hashes and backend metadata, not screenshot or action content.
- A successful `click` with `VerificationPolicy::None` reports `executed_unverified`. The native executor supports clicks where advertised. CDP does not.
- `set_value` requires `VerificationPolicy::TargetValueHash` matching the requested value, then compares only the post-action value hash on the same fenced target.
- Requested verification that cannot prove the expected result terminates as `outcome_unknown`, never success, and is not retry-safe.

## Host bridges and plugins

The native OpenClaw and Hermes plugins are repository integrations, not members of the neutral crates.io package. They submit strict action proposals to a host-owned bridge. They do not observe the desktop or mint targets; the host must obtain a current Praefectus observation and supply its opaque fenced target. The bridge performs its host's approval/access check and atomic approval consumption, adds subject/session and protocol fields, signs and verifies the complete request with its pinned keyring, then invokes the library. It must return `retry_safe: false` for `outcome_unknown`. Authority material is never a model tool parameter.

Poke Around and Folk Around adapters may invoke Praefectus only after their existing host access and approval checks; their full and per-action approval modes remain host policy. An Omi adapter may prepare a Praefectus authority claim only after atomically consuming its UID-, generation-, and expiry-bound approval, after which an Omi host signer issues the authority. Praefectus does not implement, replace, or persist any of those host policies or approval ledgers.

## Optional features

All optional features are off by default. On macOS, coordinate targets require the `screencapturekit` feature and Screen Recording permission. Check `permissions.coordinate_capture` before requesting coordinates. The feature compiles a Swift bridge and requires an Xcode toolchain.

The macOS-only `skylight` feature tries the undocumented `SLEventPostToPid` before the public per-process delivery path and falls back to it when the symbol is absent. It changes no reported route, capability, or guarantee.

The experimental `iphone` feature contains a library-only CoreDevice executor and an [iPhone reference host](https://github.com/softwarecorporation/praefectus/blob/main/native/iphone/README.md). RemotePairing verifies the device's identity against credentials exported through explicitly selected, trusted physical USB setup. Old host-only records are rejected and must be re-exported with `cargo run --locked --features iphone --example iphone_pair -- OWNED_USB_DEVICE_UDID NEW_OUTPUT_PLIST`. Setup requires preexisting lockdown trust and has no network fallback. The public setup PIN `000000` is not authentication; local USB is the setup trust boundary.

On a Mac satellite, setup and verify passed against the installed native Apple `CUPairingSession`, including comparison of the derived `ServerEncrypt-main` key. The portable authenticated RPC/adversarial test passed all nine cases. This establishes macOS pairing interoperability, not actual iPhone CoreDevice compatibility. The native test adapter is test-only and is not shipped on the phone.

The owner-selected iPhone 13 on iOS 16.3.1 returned a 1170×2532 PNG through the actual `iphone::observe_iphone_over_usb` library API. The metadata-only `iphone_observe_usb` example independently decoded the image and verified dimensions and coordinate bounds without saving or printing image contents. In separate USB service probes, the RemotePairing handshake reported `allowsIncomingTunnelConnections=false`, and CoreDeviceProxy returned `Invalid service`. These observations do not establish a universal iOS limitation. USB observation requires a connected computer and supplies no input backend.

On a separate physical iPhone, an on-device host used CoreDevice to capture the screen, activate a UIKit button and type into a focused field. The executor checks pixels by default. Hosts that opt into `IphoneConfig::allow_dynamic_input()` accept that taps and text can reach a different control if the screen or focus changes.

With native input, `type_text` sends up to 128 ASCII letters, digits, spaces, periods, hyphens or slashes directly without changing the clipboard. Direct typing assumes a US keyboard layout. Longer text, other characters or a trailing Return require the pasteboard service and replace the clipboard. Set `clear` to false and omit `delay_ms` for both paths.

The reference host signs each action within a 15-minute session and offers optional per-action confirmation. Device-service code is MIT-licensed, the library remains ISC, and no AGPL code is included. The vulnerable RSA path is removed without an advisory exception. This feature adds no phone CLI command and no XCTest fallback. See the reference host documentation for credential metadata, setup instructions, and remaining device-validation blockers.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo check --all-targets --all-features
cargo build --release
cargo run --example capabilities
cargo package
```

## License

ISC. See [LICENSE](LICENSE).

## Acknowledgements

Praefectus provides its own native runtime and contains no copied code from the comparison projects reviewed during its design. See [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md) for pinned project revisions, licenses, platform specifications, and the no-endorsement notice. Third-party Rust dependencies retain their respective licenses and copyright notices; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for the locked dependency inventory.
