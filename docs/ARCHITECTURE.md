# Architecture

```
 app ──► saiph-agent (device) ───────────────► AI service
              │ redacted copy, encrypted buffer
              ▼ mutual TLS
         gateway ──► sealed queue ──► workers ──► events (PostgreSQL)
                                          └────► text (encrypted objects)
                                                      │
                                    console ◄─────────┘
```

## On the device

**Traffic.** Apps reach the agent through a PAC file, an explicit proxy, or on
Linux a firewall redirect. Only hosts in the signed catalog are decrypted.
Everything else is passed on by name, unread. Requests and responses stream
through unchanged; the agent works on a copy.

**Interception authority.** Each device creates its own signing key. The
backend certifies it for 30 days, limited by a critical name constraint to the
catalog's hosts. A stolen device key therefore cannot impersonate a bank. The
root key never leaves the backend. Identity providers, banks and similar hosts
are on a compiled-in list that no policy can override.

**Pinned apps.** If a client refuses the certificate twice, its connections to
that host pass through untouched for 24 hours and the console shows the host.
Clients are told apart by their TLS fingerprint, so programs built on the same
TLS library are passed through together.

**Redaction.** Secrets, card numbers, emails and similar are replaced by
placeholders such as `〈SECRET:aws_key〉` before anything is written or sent. The
original value is not kept. Embedded files become a size and a hash.

**Failure.** Traffic matters more than records. If capture, parsing or the
backend fails, requests continue. If the agent dies, the PAC file falls back to
a direct connection and systemd removes the redirect.

## In the backend

**Second look.** Workers redact again before storing. A secret split across
two streamed events is invisible to the device and is caught here. The queue is
encrypted and its entries are deleted once processed. `edge_missed` counts
these catches. Parsing on the device (a policy choice) avoids the case, at the
price that parser fixes reach devices later.

**Parsing.** Services are described by data, not code: hosts, paths and field
selectors in `crates/core/config/catalog.toml`. A service added by its link
alone starts with a heuristic that looks for common shapes. The console shows
how much traffic each parser still understands.

**Repeated history.** Chat APIs resend the whole conversation each turn. Only
the new turn is counted, classified and alerted on.

**Identity.** Events carry a pseudonym. One table links it to a person. Names
appear only through a request with a reason, which is logged. Groups below the
minimum size are combined.

**Audit.** Each entry authenticates the previous one with a key the database
does not hold, and a trigger refuses changes. Someone with full database access
can still damage the log, but not without `verify-audit` reporting it. Removing
the newest entries is the exception: compare with the service logs, which carry
each entry's number and hash.

## Roles

| Role | Sees |
|---|---|
| Executive | Organisation totals |
| Team lead | Own team's totals |
| Learning and development | All teams' totals |
| Security | Alerts and exposure. Text and names with a logged reason |
| Platform owner | Services and usage totals |
| Administrator | Devices, people, policy. No usage and no text |
| Auditor | The audit log. No text |
| Employee | Own data. Every role has this page too |

## Departures from the specification

| Specification | Here | Why |
|---|---|---|
| Kafka, ClickHouse, OpenSearch | PostgreSQL | The specification estimates 360,000 events a month. One database holds that and is one thing to run. The queue and the event table are each used in one module, so they can be replaced |
| Next.js console | Pages rendered in Rust | "Realize it using Rust". It also allows a strict content policy with no inline script |
| `os_user` on every event | Kept only in the account table | On the event it would defeat the pseudonym |
| One event per direction | One per prompt and answer | They are always read together |
| Classification by a language model | Keyword rules | Sending prompts to a model is a decision about data processing that should be yours. The `Classifier` trait is where it goes |

One `saiph-server` process runs the gateway, workers and console. More
processes can share a database and content store, since workers lock the rows
they take. A policy change reaches the other processes within ten seconds.
