# Praefectus Examples

## [Signed execution for agent hosts](signed_execution.rs)

```bash
cargo run --locked --example signed_execution
```

This portable example scrolls an in-memory list by one row. It uses a real
Ed25519 signature and a temporary ledger, with no desktop, device or network.
The host signs the normalized action hash as part of the grant. The engine
verifies the signature and checks the resulting row against the requested state.
The example checks `report.terminal()` and then confirms the recorded result:

```text
scroll-1: verified, confirmed by status
```

The demo signs its own request. In production, keep keys and approval decisions
outside the agent, use targets from fresh observations, and retain the ledger,
operation ID and action hash across restarts. If a reply is lost, call
`Engine::status` with the original ID and check the hash. A missing claim,
nonterminal acknowledgement or `outcome_unknown` is not proof of no effect.
Stop and reconcile against independent evidence. Never replay an unknown outcome.

## [Capabilities](capabilities.rs)

Inspect native capabilities without a desktop session. `DenyAuthority` prevents
dispatch. The status lookup returns `None` for an ID with no ledger claim.

```bash
cargo run --locked --example capabilities
```

## Supervised macOS examples

### [TextEdit](tofu_textedit_demo.rs)

With `--approved-demo`, this replaces the contents of the disposable document
`Tofu Praefectus Demo.txt` with a fixed note and verifies the value hash.
It sends a single request using `Engine::execute`.

### [FaceTime host](facetime_host.rs)

`facetime_host` is an operator-supervised macOS example using an ephemeral,
self-signed host authority. It is not an independent approval boundary or a
remote execution service. Every command requires `--approved-facetime`;
destination commands additionally require an exact entry in the process-local
`PRAEFECTUS_APPROVED_DESTINATIONS` allowlist. No destinations are supplied by
the repository. Accessibility permission is required; native input restrictions
remain unchanged.

`set-destination` retains value-hash verification. `type-destination` uses
Interactive input with no verification and never presses Return: dispatch is
not proof of input. `read-destination` checks independent native readback;
`commit-destination` requires the approved destination argument and repeats that
check before Return. Missing or mismatched hashes stop without committing.
Before invoking Call, the operator must independently confirm the committed
recipient is the approved test identity. No automatic dialing or retries occur.
Output omits element names and destination values; do not publish private
desktop observations or call links.

Run `cargo test --locked --example facetime_host` for construction/readback
regressions. These tests do not establish connected calls or media behavior.
