# Saiph

Records how employees use AI services on managed company devices, removes
secrets and personal data on the device, and shows the result in a web console:
totals, conversations, data-leak alerts and an audit log. Built from the
[technical specification](Corporate%20AI%20Usage%20Analytics%20%26%20Governance%20Platform%20%E2%80%94%20Technical%20Specification.md).

Recording cannot be switched on until a disclosure notice and an impact
assessment are entered. The agent runs quietly but never hides: any user can
run `saiph-agent status`, and every employee has a page showing what is held
about them.

## Start

Needs Docker with Compose, on Linux. The first build takes 10 to 30 minutes.

```sh
scripts/up.sh                       # to try it on this computer
scripts/up.sh saiph.example.com     # for a company, with HTTPS
```

It prints a link for creating the administrator. The console then leads through
the rest: the notice, the services, and one command for each Linux or Windows
computer that should be recorded. [Operations](docs/OPERATIONS.md) has the
details, and everything to know before going live.

To look around with invented people and prompts, with Rust and PostgreSQL's
`initdb` and `postgres` on the `PATH`:

```sh
cargo run -p saiph-e2e --example demo
```

## What the administrator sees

- **Overview and teams.** Who uses which service, how much, for what, and
  whether the company approved it.
- **Conversations.** Every question and answer, with search and filters. Names
  and text open for an hour after a reason is given, and each view is logged.
- **Alerts and exposure.** Secrets, personal data, uploaded files and the
  company's own words that went to an AI service.
- **People and devices.** Each person's history, export and erasure; each
  device's health, and what its agent could not record.
- **Settings.** What is recorded and for how long, own detection words, console
  accounts for nine roles, company sign-in, alerts and summaries by email or
  webhook, CSV export, and the audit log.

## Parts

| Crate | What it is |
|---|---|
| `crates/core` | Service catalog, traffic parsers, redaction, signed policy, classification. Shared by both sides |
| `crates/agent` | `saiph-agent`: local proxy, browser extension, encrypted buffer, delivery. Linux and Windows |
| `crates/server` | `saiph-server`: device gateway, processing, retention, web console |
| `crates/e2e` | Tests of everything together, and the demo |
| `packaging` | Installers for devices, Docker and systemd files, sample configuration |

[Architecture](docs/ARCHITECTURE.md) explains the design and where it departs
from the specification.

## Tests

```sh
cargo test --workspace              # unit, parser samples, end to end
./scripts/test-transparent.sh       # firewall redirect, in a private network namespace
./scripts/test-windows.ps1          # installs and removes the agent; for a throwaway Windows
```

Add `-j 4` to the first one on a computer with little memory.

Measured once on a development machine, with a new connection per request: the
agent used 21 MB of memory and 5 ms of processor time per recorded request. It
added about 8 ms to a recorded request and under 1 ms to any other. With a
million recorded turns, the overview opened in 0.7 seconds.

@@PROVEN@@
