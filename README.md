# Saiph

Records how employees use AI services on managed company devices, removes
secrets and personal data on the device, can stop passwords and whole services,
and shows the result in a web console: totals, conversations, data-leak alerts
and an audit log. Built from the
[technical specification](Corporate%20AI%20Usage%20Analytics%20%26%20Governance%20Platform%20%E2%80%94%20Technical%20Specification.md).

Recording cannot be switched on until a disclosure notice and an impact
assessment are entered. The agent runs quietly but never hides: any user can
run `saiph-agent status`, and every employee has a page showing what is held
about them.

[docs/presentation.html](docs/presentation.html) shows it in twelve pages:
download the file and open it in a browser.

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
- **Blocking.** Services nobody may use, and messages with a password or key in
  them. The person is told what was stopped and why.
- **People and devices.** Each person's history, export and erasure; each
  device's health, what its agent could not record, and whether it was stopped.
- **Changes in steps.** Recording, blocking and agent updates go to a pilot group
  first. An update that does not work undoes itself.
- **Corrections.** When a service changes its format, its mapping is fixed and
  tried out in the console. A regular check measures what redaction misses.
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
sudo ./scripts/test-linux.sh        # installs, updates and removes the agent; for a throwaway Linux
./scripts/test-distros.sh           # the same in containers, with the programs from scripts/up.sh
./scripts/test-windows.ps1          # the same for a throwaway Windows
```

Add `-j 4` to the first one on a computer with little memory.

Measured once on a development machine, with a new connection per request: the
agent used 21 MB of memory and 5 ms of processor time per recorded request. It
added about 8 ms to a recorded request and under 1 ms to any other. With a
million recorded turns, the overview opened in 0.7 seconds.

## What is and is not proven

| | State |
|---|---|
| Capture, redaction, blocking, delivery, alerts, roles, sign-in, retention, erasure, audit | Tested end to end by `cargo test`, against stand-ins for the AI services |
| Backend from `scripts/up.sh` | Built and started by every CI run. Updated, and used with HTTPS, by hand |
| Linux agent | Installed, used, updated and removed on Ubuntu 24.04, and in containers with Debian 12, Fedora 43 and Arch, by every CI run |
| Windows agent | Installed, used, updated and removed on Windows Server 2025 by every CI run. Not tried on Windows 10 or 11, nor with browsers there |
| Gemini and ChatGPT in the browser | Recorded live without signing in. Signed in, ChatGPT uses another format, which is tested on written samples only |
| Claude, GitHub Copilot and the public APIs | Tested on samples written from the known formats, not on live answers |
| Microsoft Copilot, DeepSeek, Perplexity, Grok, Mistral, Qwen | *Provisional*: best guesses, because they need an account |
| Agent updates | Installed, undone when broken and refused when forged, on both systems, by every CI run |
| Browser extension | Works in Chromium on Linux, where claude.ai, Perplexity and Mistral turn the agent away. Blocking in it was tried in Chrome against a stand-in for claude.ai. On Windows its installation is tested, not its use |
| S3 storage, email, company sign-in | Tested with one S3 store, a test mail server and a stand-in identity provider |

So try every service once on a pilot device, as [Operations](docs/OPERATIONS.md#going-live)
says. The sites change without notice, and the console shows when one is no
longer read correctly.

Not built: macOS, clipboard and eBPF capture, transparent capture on Windows,
restoring redacted values, a Kubernetes chart, and keys in a hardware module.
Programs that pin certificates are passed through and reported, not recorded or
checked for passwords, unless their service is blocked.
