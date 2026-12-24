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
through unchanged; the agent works on a copy. WebSocket conversations are read
message by message and cut into turns; to keep them readable, the agent does
not offer the service compression.

**Interception authority.** Each device creates its own signing key. The
backend certifies it for 30 days, limited by a critical name constraint to the
catalog's hosts. A stolen device key therefore cannot impersonate a bank. The
root key never leaves the backend. Identity providers, banks and similar hosts
are on a compiled-in list that no policy can override.

**Conversations over many requests.** The Gemini app sends a question in one
request and hears the answer in another. The agent joins them by the session
they name. Which numbered fields hold the text is in the catalog.

**Sites that refuse the agent.** Some services compare a connection with the
browser it claims to come from, and answer with a check for robots when the two
differ. The agent does not imitate a browser to get past that. It asks the
browser to connect again, lets that client through untouched for 24 hours, and
leaves the recording to its browser extension.

**Browser extension.** It runs only on pages of catalogued services, copies the
requests that the catalog asks for, and hands them to the agent on the same
computer, where they meet the same rules as other traffic: personal accounts,
redaction, encryption. The agent signs the extension with a key of its own,
serves it, and accepts reports only from it. A request that the agent has read
itself is not recorded twice. The installer adds it through browser policy, and
the browser shows that it is there.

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

**Labels.** Topics and kinds of task come from word lists, or from a language
model if one is configured. A model can raise the sensitivity that the word
lists found, never lower it. Its answers are cached by content.

**Own words.** Names the company adds under *Detection rules* are looked for
after redaction and raise alerts like any other finding. The text itself stays
readable, because such names are not secrets.

**Repeated history.** Chat APIs resend the whole conversation each turn. Only
the new turn is counted, classified and alerted on.

**Whose request.** On Linux the kernel lists the owner of every connection. On
Windows the agent's account may not look into other users' programs, so a
second, very small service does only that and answers only the agent.

**Identity.** Events carry a pseudonym. One table links it to a person. Groups
below the minimum size are combined.

**Names and text.** Administrators and security staff see conversations under
pseudonyms, without text. To open names and text they give a reason; both then
stay open for one hour in that session. Every list, search, conversation and
person they look at in that hour is logged with the reason, and unusual amounts
are flagged to the auditor.

**Messages out.** Alerts and summaries wait in a table until the webhook or mail
server has taken them, so an outage delays them. They name pseudonyms and kinds
of data, never people or text.

**Device packages.** The gateway serves the installer to whoever has a valid
enrollment token. The command pins the gateway's public key, so a computer that
trusts nothing of Saiph's yet still knows that it talks to the right server.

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
| Security | Alerts, conversations and exposure. Text and names with a logged reason |
| Platform owner | Services and usage totals |
| Operator | Devices, people, policy. No usage and no text |
| Auditor | The audit log. No text |
| Administrator | Everything. Text and names with a logged reason |
| Employee | Own data. Every role has this page too |

Only an administrator can create or change administrator, security and auditor
accounts, and nobody can change their own.

## Departures from the specification

| Specification | Here | Why |
|---|---|---|
| Kafka, ClickHouse, OpenSearch | PostgreSQL | The specification estimates 360,000 events a month. One database holds that and is one thing to run. The queue and the event table are each used in one module, so they can be replaced |
| Next.js console | Pages rendered in Rust | "Realize it using Rust". It also allows a strict content policy with no inline script |
| Everything in Rust | The browser extension is JavaScript | Browsers run nothing else in a page |
| `os_user` on every event | Kept only in the account table | On the event it would defeat the pseudonym |
| One event per direction | One per prompt and answer | They are always read together |
| Classification by a language model | Optional | Sending prompts to a model is a decision about data processing that should be yours |
| Administrators without access to usage | The role *Operator* | An administrator who sees everything was asked for. The separation is still available |

One `saiph-server` process runs the gateway, workers and console. More
processes can share a database and content store, since workers lock the rows
they take. A policy change reaches the other processes within ten seconds.
