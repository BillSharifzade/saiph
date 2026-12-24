# Saiph

Records how employees use AI services on managed company devices, removes
secrets and personal data on the device, and shows the result as team totals,
data-leak alerts and an audit log. Built from the
[technical specification](Corporate%20AI%20Usage%20Analytics%20%26%20Governance%20Platform%20%E2%80%94%20Technical%20Specification.md),
Phase 1 plus the governance controls that are costly to add later.

Recording cannot be switched on until a disclosure notice and an impact
assessment are entered. The agent runs quietly but never hides: any user can
run `saiph-agent status`, and every employee has a page showing what is held
about them.

## Try it

Needs Rust and PostgreSQL's `initdb` and `postgres` on the `PATH`. No root, no
running database, nothing leaves the machine.

```sh
cargo run -p saiph-e2e --example demo
```

It prints the console address and one sign-in per role. The people and prompts
are invented.

## Parts

| Crate | What it is |
|---|---|
| `crates/core` | Service catalog, traffic parsers, redaction, signed policy, classification. Shared by both sides |
| `crates/agent` | `saiph-agent`: local proxy, capture, encrypted buffer, delivery. Linux and Windows |
| `crates/server` | `saiph-server`: device gateway, processing, retention, web console |
| `crates/e2e` | Tests of everything together, and the demo |
| `packaging` | systemd units, firewall rules, Windows installer script, sample configuration |

[Architecture](docs/ARCHITECTURE.md) explains the design and where it departs
from the specification. [Operations](docs/OPERATIONS.md) covers installation,
going live, keys and failures.

## Tests

```sh
cargo test --workspace              # unit, parser samples, end to end
./scripts/test-transparent.sh       # firewall redirect, in a private network namespace
```

Measured once on a development machine, with a new connection per request: the
agent used 21 MB of memory and 5 ms of processor time per recorded request. It
added about 8 ms to a recorded request and under 1 ms to any other.

## What is and is not proven

| | State |
|---|---|
| Capture, redaction, delivery, alerts, roles, retention, erasure, audit | Tested end to end on Linux, against stand-ins for the AI services |
| Linux transparent mode | Tested with the shipped firewall rules in a network namespace. The systemd unit has been checked for syntax only |
| Windows agent | Compiles and links. **Never run.** The installer script is untested |
| Parsers for Claude, ChatGPT, Gemini and Copilot | Tested on samples written by hand from the known formats. **Not yet checked against live traffic**; the web apps' private endpoints change without notice |
| S3 content storage | Uses the same interface as file storage, but is untested |

Not built: eBPF capture, browser extension, clipboard capture, transparent
capture on Windows, macOS, WebSocket parsing, classification by a language
model, single sign-on, agent self-update, blocking, scheduled reports. Apps
that pin certificates are passed through and reported, not recorded.
