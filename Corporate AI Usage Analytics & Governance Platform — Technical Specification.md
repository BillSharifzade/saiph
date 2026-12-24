# Corporate AI Usage Analytics & Governance Platform — Technical Specification

Dec 21, 2026 · @Sharifzade Bilal

## 1. Overview and objectives

The platform observes how employees use external AI assistants — Claude, ChatGPT, Gemini, GitHub Copilot and any service added later by URL — captures those interactions at the endpoint, and turns them into two things: **enablement analytics** (what people do with AI, so training and tooling can be targeted) and **data-governance signals** (what sensitive material is leaving the company to third-party AI).

The capture point is the *employee’s device*, not the network or a single browser. An endpoint agent on managed Windows and Linux machines sees web apps, desktop apps and CLI tools alike — the most complete coverage, and the hardest to build and maintain. The agent runs silently (no user-facing UI) but is a properly installed, IT-managed, auditable service — not a hidden rootkit. Section 3 and Section 5 explain why that distinction matters.

### Objectives

- **Full-channel visibility** of AI usage on managed devices: browser, desktop apps, terminal / CLI.
- **Per-user and per-team analytics**: topics and interests, workflow patterns, which services each person leans on, volume and cadence.
- **Enablement signals**: where people struggle, what training or internal tooling would help, which teams under-use AI.
- **Security / shadow-AI governance**: detect source code, credentials, customer data, contracts and internal plans being pasted or uploaded to external AI.
- **Extensible service catalog**: add a new AI service by pasting its URL.
- **Low footprint, central management**: small resource budget, policy pushed from a central console, store-and-forward when offline.

### Goals vs non-goals

| In scope | Out of scope (non-goals) |
| --- | --- |
| AI-service interactions on company-managed devices | General keylogging or full-session surveillance |
| Prompts, responses, uploaded and created files, metadata | Monitoring personal / unmanaged (BYOD) devices |
| Aggregate plus gated per-user analytics | Automated punitive performance scoring of individuals |
| DLP / sensitivity detection on AI traffic | Replacing EDR / antivirus or a general DLP suite |
| Observation first (passive) | Real-time blocking / enforcement (optional later phase) |

The non-goals are deliberate: they keep the system legally defensible, cheaper to run, and trusted by the workforce. Each can be revisited, but every expansion of scope raises the legal and cultural cost (Section 3).

## 2. Stakeholders and use cases

Five groups consume the output, and their questions shape the data model and dashboards. The subjects — the employees — are a sixth group whose interests (Section 3) constrain the whole design.

| Stakeholder | What they want to answer | Typical output |
| --- | --- | --- |
| L&D / training | Where are the skill gaps? Who would benefit from which training? | Topic coverage by team, asked-but-struggled patterns, cohort lists |
| Team leads / managers | How is my team using AI? What tools do they need? | Team usage summary, service mix, workflow themes |
| Security / IT (CISO) | Is sensitive data going to external AI? Which services, which data? | DLP alerts, sensitivity heatmap, shadow-AI inventory |
| Platform / tooling owners | Which services should we license, standardize, or self-host? | Service adoption, cost signals, redundant-tool detection |
| Executives | What is our AI posture and return? | Org-level adoption, trend lines, risk summary |
| Employees (subjects) | What is collected about me, and why? | Privacy notice, optional personal usage view |

Two use cases dominate and should drive the MVP:

1. **Shadow-AI data governance** — the strongest, most defensible value: catching confidential code, customer PII, credentials and internal documents being sent to third-party AI. This is a concrete security risk most organizations already worry about.
2. **Enablement analytics** — understanding interests and workflows to target training, standardize on the right tools, and spot teams under- or over-using AI.

*Effectiveness* measurement — how productively each person works — is the most sensitive use and is handled separately and cautiously (Sections 3 and 10): framed as team-level enablement, not individual scoring.

## 3. Legal, privacy and governance foundation

This is a design pillar, not a disclaimer. A system that reads employees’ AI prompts handles sensitive personal and business data and, in most jurisdictions, is regulated monitoring. Getting it wrong creates legal liability and destroys workforce trust faster than any feature can earn it. Build the controls below in from the start; they are far more expensive to retrofit.

### The “silent but disclosed” principle

You asked for an agent the ordinary user does not see. That is fine and standard — a non-interactive background service with no tray icon or prompts, exactly like endpoint-security agents. But **silent operation and secret monitoring are different things**:

- **Silent (recommended)**: no user-facing UI, but the agent is a normally installed, IT-visible, auditable service, and employees are told *through policy* that AI usage on company devices is monitored.
- **Secret / covert (not recommended)**: a hidden rootkit employees are never told about. Unlawful in many jurisdictions, breaks on every OS and AV update, and is indistinguishable from malware to security tooling.

Disclose through a signed Acceptable Use / Monitoring Policy; keep the agent silent in daily use. You get the coverage you want without the legal and trust cost.

### Core requirements

- **Scope to work context.** Managed, company-owned devices only. Never deploy to personal devices. Do not capture from accounts clearly marked personal where that is detectable.
- **Lawful basis, documented.** Typically legitimate interest (security) plus the employment relationship; write down a balancing test weighing the business need against employee privacy. Where you operate in, hire from, or serve the EU, GDPR applies: Art. 6(1)(f), Art. 88 national employment rules, and works-council / employee-representative consultation before deployment.
- **Data Protection Impact Assessment (DPIA).** Run one before go-live. Systematic monitoring of this kind usually requires it under GDPR and is good practice everywhere.
- **Data minimization.** Capture only AI-service traffic, not everything. Redact secrets and personal identifiers as early as possible (ideally at the edge). Prefer metadata and classifications over raw content where the use case allows.
- **Purpose limitation.** The data is for security and enablement. Using it for individual disciplinary or performance action is a separate, far riskier purpose — if you ever intend it, disclose it explicitly up front; I’d advise against automated individual scoring entirely.
- **Strict access control plus audit.** Raw prompts are the crown jewels. Role-based access, least privilege, and an immutable audit log of *every* access to individual content. No analyst should freely browse a named person’s prompts without a logged, justified reason.
- **Retention tiers.** Short retention for raw content (e.g. 30–90 days), longer for de-identified aggregates. Automatic deletion.
- **Pseudonymization by default.** Analytics run on pseudonymized IDs; re-identifying a named individual is a separate, gated, logged action.
- **Transparency.** Consider giving employees a view of what is collected. Transparency is what turns “surveillance” into “governance” in how the system is received.

### Jurisdiction note

Tajikistan has its own data-protection and labor provisions; the EU’s GDPR is the strictest regime you are likely to touch and a sound design target if you expect any EU footprint. Treat the specifics as a question for qualified local counsel — this section is engineering guidance, not legal advice. Flagged as an open item in Section 17.

## 4. System architecture

*Diagram: Captured and redacted on the device, served as role-scoped analytics (System architecture · device to dashboards)*

+ Endpoint agent · managed Windows / Linux device
  + Capture modules · proxy · eBPF · browser · files
  + Edge redaction · encrypted buffer
  + mTLS transport
+ Ingestion and processing
  + Ingestion gateway · mTLS · auth
  + Queue · Kafka
  + Workers · parse · redact · classify · enrich
+ Storage
  + Raw content store · encrypted · 30-90 days
  + Event DB · PostgreSQL
  + Analytics warehouse · ClickHouse
+ Serve
  + Analytics + LLM · classify · aggregate · insights
  + API gateway
  + Dashboards + admin · role-scoped · RBAC
+ Control plane · configured via admin console
  + Policy and config · signed, pushed to agents
  + Identity and SSO · device to user
  + Service catalog · matchers · parsers
+ Endpoint agent · managed Windows / Linux device → Ingestion and processing
+ Ingestion and processing → Storage
+ Storage → Serve
+ Ingestion gateway → Queue
+ Queue → Workers
+ Analytics + LLM → API gateway
+ API gateway → Dashboards + admin
+ Serve ⇢ Control plane · configured via admin console

Interactions are captured and redacted on the device, shipped over mTLS, parsed and classified by the workers, written to tiered stores, and served as role-scoped dashboards. A control plane pushes signed policy and identity down to the agents and supplies identity to the workers.

## 5. Endpoint agent core design

The agent is the hardest and most important component. It must capture AI interactions across every channel on a machine, run invisibly in daily use, survive reboots and updates, and cost almost nothing in CPU, memory and bandwidth.

### Platforms

- **Windows** 10/11 and Server — a Windows Service under a dedicated service account.
- **Linux** (Debian/Ubuntu, RHEL/Rocky, Arch) — a systemd unit running as a dedicated system user with only the capabilities it needs.
- **macOS** — later. It is the most restrictive (SIP, notarization, TCC) and lowest priority if your fleet is Windows plus Linux.

### Process model

- A **supervisor** process manages capture modules, local storage and transport, and enforces resource caps.
- **Capture modules** (one per channel — proxy, browser bridge, clipboard, file watcher, eBPF/ETW) run under the supervisor and can be toggled per policy.
- A **local store** (encrypted, embedded — SQLite with SQLCipher, or an encrypted `sled`/RocksDB) buffers events.
- A **transport** module ships events to the backend.

### Silent, but not a rootkit

Silent means no tray icon, no notifications, no user interaction. It does **not** mean hidden from the OS or from IT. Deliberately hiding processes, files or network connections (rootkit techniques) is fragile, trips antivirus and EDR, is often illegal, and is a maintenance nightmare across OS versions. Build a clean, signed, managed agent that is simply non-interactive — it is still invisible to the ordinary user going about their day.

### Deployment and management

- Push via the fleet’s existing channels: GPO / Intune / SCCM on Windows; the package repo plus Ansible/MDM on Linux.
- Code-sign all binaries (Authenticode on Windows, signed packages on Linux) to avoid AV flags and establish trust.
- A central **policy** defines which modules run, which services to capture, redaction rules, and sampling rates.

### Self-update

Signed update packages, version pinning, **staged rollout** (canary → ring → fleet), and automatic **rollback** on crash-loop. A bad agent update across the whole fleet is a serious incident — treat updates like any production deploy.

### Tamper-resistance (proportionate)

- A watchdog restarts the service if stopped; config and binaries are signed and integrity-checked; attempts to disable the agent are logged and reported.
- Scope this to resisting *casual* disabling by ordinary users, not to defeating a determined administrator. Over-hardening pushes you back toward rootkit territory and its costs.

### Reliability posture

- **Fail-open** in observe-only mode: if the agent fails, it must never break the employee’s ability to work or use AI. Only an explicit enforcement mode would fail-closed, and only for the blocked action.
- **Resource budget**: hard CPU and memory ceilings, a bounded local buffer with rotation, backpressure when the backend is unreachable.
- **Offline**: store-and-forward with an encrypted, size-capped local queue; drop-oldest or stop-capturing (configurable) when full.

## 6. Capture subsystems

Each AI channel needs its own capture technique. The table summarizes; the notes below cover the hard parts.

| Channel | Primary capture method | Coverage | Key challenge |
| --- | --- | --- | --- |
| Web apps (claude.ai, chatgpt.com, Gemini) | Local TLS-intercepting proxy with corporate root CA; or managed browser extension | High | Browser-specific trust stores; HTTP/3 (QUIC) |
| Desktop apps (Electron and native) | TLS proxy via the system trust store | Medium–High | Certificate pinning; apps with a bundled CA store |
| CLI / SDK tools (claude code, openai, aider, `llm`) | TLS proxy plus runtime CA injection; or eBPF TLS capture | Medium | Bundled CA bundles (Node, Python, Rust, Go) |
| Clipboard | OS clipboard hooks, correlated with the focused AI app | Signal | Noise; capture only near AI context |
| File uploads | Parse multipart bodies in intercepted traffic; file-dialog correlation | Medium | Large / binary payloads |

### Approach A — TLS-intercepting proxy (the backbone)

A local proxy on the device transparently intercepts outbound HTTPS to configured AI domains, using a **corporate root CA** installed in the device trust store. It decrypts, parses and re-encrypts — classic enterprise interception, as CASB and DLP products do. The OS redirects traffic to the proxy: **WFP** (Windows Filtering Platform) on Windows, **nftables / TPROXY** or a transparent proxy on Linux. This single mechanism covers web, desktop and CLI at once — whenever apps use the system trust store.

The hard parts:

- **Certificate pinning.** Some native and Electron apps pin certificates or ship their own CA bundle and ignore the system store, so interception fails or breaks the app. These cannot be cleanly intercepted at the network layer.
- **Separate trust stores.** Firefox (own store) and Node / Python / Go / Rust tooling (bundled bundles) do not trust the system CA by default.
- **HTTP/3 / QUIC.** Encrypted UDP transport that standard TCP proxies miss — typically handled by **blocking QUIC** so clients fall back to TLS-over-TCP, which you then intercept.

### Approach B — eBPF / TLS-library instrumentation (the robust answer to pinning)

Rather than fight pinning at the network, capture **plaintext inside the TLS library** — before encryption and after decryption — using **eBPF uprobes** on `SSL_write` / `SSL_read` in OpenSSL / GnuTLS / BoringSSL (the technique behind tools like `ecapture`). On Linux this is powerful and pinning-proof for anything using those libraries; for statically-linked Go/Rust, hook their runtime equivalents. On Windows the analogue is **API hooking / Schannel instrumentation plus ETW**. This is the “most complete” path you flagged — and the most engineering-intensive. Recommendation: ship the TLS proxy first, add eBPF as a second wave for the apps that defeat it.

### Approach C — managed browser extension (web, pinning-proof)

For web AI, an enterprise-policy browser extension (Chrome/Edge via `ExtensionInstallForcelist`) reads the DOM and `fetch`/XHR directly — no CA, no pinning problem — and cleanly attributes prompts, responses and uploads. It only covers browsers you manage, so it complements the proxy rather than replacing it.

### Clipboard and file capture

- **Clipboard**: hook OS clipboard-change events; to respect minimization, retain clipboard content only when an AI app or tab is the foreground target. This catches large sensitive pastes that never appear as a clean API field.
- **Files**: from intercepted multipart uploads, capture file name, type, size and a content hash; classify and optionally store the content per policy. Correlate file-open dialogs with AI apps as a fallback. *Files they create* (AI-generated code or docs saved from a response) can be inferred from response content plus, optionally, a file-system watcher on common work paths.

### Attribution

Every captured event is tagged with device, OS user, resolved corporate identity (via directory/SSO mapping, Section 4), the AI service, the app/channel, and a timestamp.

## 7. AI service detection and extensibility

A service in the catalog has two parts: **matchers** (how to recognize its traffic) and a **parser** (how to pull prompt, response, model, tokens and files out of that traffic).

| Part | Contents |
| --- | --- |
| Matchers | Domains / SNI, URL path patterns, request content-type — e.g. `api.anthropic.com`, path `/v1/messages` |
| Parser | Where prompt, response, model, token counts and file parts live (JSONPath / regex / SSE stream handling) |

Ship these as **declarative config**, versioned centrally and applied **backend-side** by default: agents match on domain/SNI and forward matched payloads (after edge redaction), and the backend parses. A parser fix then needs no fleet-wide agent redeploy — which matters because AI APIs change often. The trade-off is that more raw content crosses the wire and is centralized, so pair this with strong edge redaction and transport encryption.

### Adding a service by pasting a link

The admin pastes a URL (e.g. `https://chat.newvendor.com`). The system:

1. **Derives the domain** and creates a matcher for its traffic — and probes for the API host the web app actually calls, which is often a different domain (e.g. a `*/backend-api/*`).
2. **Applies a generic heuristic parser**: in matched JSON, find the largest natural-language text fields; detect **server-sent-event (SSE) streaming** responses (how most chat APIs stream); extract multipart file parts.
3. **Optionally runs an LLM-assisted parser-builder**: feed a few captured, redacted samples to an LLM that proposes a parser mapping, which the admin confirms or edits.
4. **Marks the service provisional** until a parser is validated — so you capture *something* immediately and refine later.

### Reference: parsing the major services

The web UI almost always calls a backend host that differs from the marketing domain, and responses stream token-by-token over SSE that the parser must reassemble into one record. Representative shapes — verify per release, as these drift:

| Service | Web / app host | Call to parse | Response format |
| --- | --- | --- | --- |
| Claude | claude.ai | `/api/…/completion`; API `api.anthropic.com/v1/messages` | SSE deltas (`content_block_delta`) |
| ChatGPT | chatgpt.com | `/backend-api/conversation`; API `api.openai.com/v1/chat/completions`, `/v1/responses` | SSE (`data:` JSON lines) |
| Gemini | gemini.google.com | `batchexecute` RPC; API `…/streamGenerateContent` | chunked JSON array |
| Microsoft Copilot | copilot.microsoft.com, m365 | substrate / sydney endpoints | WebSocket or SSE frames |
| GitHub Copilot | api.githubcopilot.com | `/chat/completions`, completions | SSE deltas |

**Reassembly.** A streamed response arrives as many fragments, each carrying a token delta keyed to a message or content-block id. The parser concatenates deltas until the terminating event (or a timeout), then emits one response record — never one event per token. Gemini’s `batchexecute` wraps the answer in a chunked array envelope that needs its own unwrapper; WebSocket transports need frame reassembly.

**Files.** Uploads are multipart bodies or pre-signed PUTs to a separate blob host (e.g. an `oaiusercontent` or file-API domain). Capture the file-create call for name, size and hash; store content only per policy. Treat each blob host as its own matcher so uploads are caught even when the chat call is missed.

### Keeping parsers healthy

- Monitor each parser’s extraction success rate; alert when a service changes its API and extraction drops (parser drift).
- Keep a test corpus of sample payloads per service to validate parser updates before rollout.

## 8. Backend ingestion and processing pipeline

*Diagram: Redacted and classified before storage; sensitive hits alert security (Processing pipeline · ingest to store, with a security branch)*

+ 1 · Ingest · mTLS gateway · enrolled agents only
+ 2 · Parse and normalize · per-service parser to canonical event
+ 3 · Redact and detect · PII + secret scanning
+ 4 · Classify · topic · intent · sensitivity · language
+ 5 · Enrich · identity · team · file links · quality
+ 6 · Persist · raw (short) · events · warehouse
+ Security alerts (highlighted) · DLP queue · severity
+ 1 · Ingest → 2 · Parse and normalize
+ 2 · Parse and normalize → 3 · Redact and detect
+ 3 · Redact and detect → 4 · Classify
+ 4 · Classify → 5 · Enrich
+ 5 · Enrich → 6 · Persist
+ 3 · Redact and detect → Security alerts: DLP findings

Only enrolled agents can post. Each payload is parsed into a canonical event, stripped of secrets and PII, classified (topic, intent, sensitivity, language) and enriched with identity and file links, then written to the tiered stores. Sensitive findings branch off to the security alert queue in parallel. Prefer **edge redaction before transport** plus a second **backend pass**, so raw secrets are caught even if one layer misses.

### Redaction and secret detection

The most safety-critical stage, run in two layers:

- **Edge (on device, before transport).** Fast, cheap detectors strip the highest-risk tokens so they never leave the machine in the clear: credential and secret patterns — API keys, tokens, private keys, connection strings — via regex plus high-entropy string detection (gitleaks / detect-secrets rulesets), and obvious PII (emails, phone numbers, national IDs, card numbers with a Luhn check). Each match becomes a typed placeholder.
- **Backend (second pass).** Heavier detectors the edge can’t afford: NER models for names, addresses and organizations, context-aware classifiers, service-specific structure. Catches what the edge missed.

**Destructive by default, reversible by exception.** The default replaces a finding with a typed placeholder — `〈SECRET:aws_key〉`, `〈PII:email〉` — keeping only the type and offset in metadata; the raw value is gone. A narrow, opt-in set can use **reversible tokenization** (a format-preserving token resolvable only through a separately access-controlled vault, every resolution logged) when an investigator genuinely needs a value in context. Default it off.

**Tuning posture.** For secrets, tune for near-zero false-negatives and accept false-positives — a leaked key is a breach. For ordinary PII, the reverse: over-redaction destroys the analytics value. Track a sampled, human-reviewed **redaction-escape rate** as a quality metric, and never persist pre-redaction content beyond the transient processing buffer.

### Sessionization: chunks to interactions to conversations

Captured traffic is not one tidy record per prompt; the pipeline reconstructs three levels:

- **Chunk** — a single intercepted request or stream fragment.
- **Interaction** — one prompt plus its reassembled response and any files, stitched by correlating a request with its streamed response on the same connection or message id, closing on the terminating stream event or a timeout.
- **Conversation** — a thread of interactions sharing a conversation id (most services expose one), ordered in time. This is what reveals iteration depth and workflow signatures.

Edge cases to handle: retried or duplicated requests (dedupe by idempotency key or content hash), parallel streams, and abandoned responses (emit with a `truncated` flag). The one that matters most for cost: most chat APIs **re-send the whole conversation history on every turn** — dedupe it so the same context isn’t re-stored and re-classified each time (Section 15).

## 9. Data model and storage

### Canonical interaction event

Every captured interaction normalizes to one event record:

| Field | Notes |
| --- | --- |
| `event_id`, `timestamp` | Unique id; capture time in UTC |
| `identity` | Pseudonymized user id; device id; OS user |
| `service`, `model` | e.g. `openai` / `gpt-4o`, from the parser |
| `channel` | web / desktop / cli |
| `direction` | prompt / response |
| `content_ref` | Pointer to the stored, redacted content in the object store |
| `tokens_in`, `tokens_out` | When available from the parser |
| `files[]` | name, type, size, hash, classification, content\_ref |
| `classifications` | topic, language, intent, sensitivity level, detected secret types |
| `dlp_findings[]` | matched rules, severity |
| `redaction` | what was removed, and how |

A single prompt event, after redaction, looks like this:

```json
{
  "event_id": "01JF8Z...",
  "timestamp": "2026-12-24T09:14:22Z",
  "identity": { "user_pseud": "u_7f3c9a", "device_id": "dv_lin_221", "os_user": "a.karimov" },
  "service": "openai", "model": "gpt-4o", "channel": "web",
  "conversation_id": "c_5521", "interaction_id": "i_9087", "direction": "prompt",
  "content_ref": "s3://raw/2026/12/24/i_9087.prompt.txt",
  "tokens_in": 1840, "tokens_out": null,
  "files": [
    { "name": "q4_forecast.xlsx", "type": "spreadsheet", "size": 48213,
      "sha256": "9b1c...", "classification": "financial", "content_ref": "s3://raw/.../f1" }
  ],
  "classifications": { "topic": "financial-analysis", "language": "ru", "intent": "data-analysis", "sensitivity": "high" },
  "dlp_findings": [ { "rule": "customer-pii.email", "severity": "medium", "count": 3 } ],
  "redaction": { "mode": "destructive", "removed": [ { "type": "SECRET:api_key", "count": 1 }, { "type": "PII:email", "count": 3 } ] }
}
```

### Stores

- **Raw content store** — object storage (S3-compatible / MinIO), encrypted, **short retention** (30–90 days, configurable), strict access plus audit. Holds redacted prompts, responses and file content.
- **Metadata / event store** — **PostgreSQL** for the structured event records, identities, catalog, policies and audit log.
- **Analytics warehouse** — a columnar store (**ClickHouse**, or Postgres + TimescaleDB at smaller scale) for fast aggregation over large event volumes; holds derived, largely de-identified data with **longer retention**.
- **Search index** (optional) — OpenSearch, for investigators to query content during its retention window, access-gated.

### Retention and deletion

Separate clocks per tier: raw content short, events medium, aggregates long. Automatic hard-deletion on expiry. A per-subject deletion path (for data-subject requests) can purge an individual across every store.

## 10. Analytics and metrics

Four metric families, in rising order of sensitivity. The first two plus the security family are the safe, high-value core; the third is handled with care.

### A. Interests and topics — “what they like / work on”

- Topic distribution per user / team / org (code, writing, data analysis, research, HR, legal, translation…), derived by an LLM or classifier over prompts.
- Language mix; recurring themes; questions asked repeatedly (a direct training-gap signal).
- Service and model preferences per person and team.

### B. Work patterns — “how they work”

- Volume and cadence: interactions per day, time-of-day distribution, bursts vs steady use.
- Channel mix: browser vs desktop vs CLI (a strong proxy for technical sophistication).
- Workflow signatures: iteration depth (how many follow-ups to reach an answer), typical task shapes, file types shared and created.
- Adoption: active users per team, under- or over-use, services that overlap and could be consolidated.

### C. Effectiveness — “how effectively they work” — handle with care

The most sensitive and most easily abused family. Recommendations:

- Report it at **team / cohort level**, not as individual punitive scores.
- Use **enablement-framed** signals — iteration counts, apparent rework, asked-but-didn’t-get-there patterns, breadth of tasks — as indicators of *where training and tooling help*, not of who is “good” or “bad”.
- Avoid naive productivity proxies: prompt count is not output. More prompting can mean more struggle, not more work.
- Make any individual-level effectiveness view explicitly disclosed, access-gated and logged. The fastest way to lose the workforce’s trust is a secret individual productivity score built from their AI chats.

### D. Security / DLP signals — “which files and data they share”

- Sensitivity classification per interaction: source code, credentials / secrets, customer PII, financial data, contracts, internal strategy.
- Files uploaded to and created via external AI, with type, size and classification.
- DLP rule hits with severity; a shadow-AI inventory of which unsanctioned services are in use.
- These feed security alerts (Section 8) as well as analytics.

Every metric records its **source and sensitivity** so dashboards can respect access rules — the enablement team sees topics and adoption; only security sees raw DLP content.

## 11. Dashboards, reporting and training workflows

Role-scoped views, each backed by the access rules in Section 13 so people see only what their role permits.

- **Org overview (execs)**: adoption, trend lines, service mix, risk summary — all aggregate.
- **Team view (managers, L&D)**: topic coverage, adoption, workflow themes, training-gap signals for the team; individual drill-down only where policy allows, and always logged.
- **Security console (CISO / IT)**: the DLP alert queue, a sensitivity heatmap, the shadow-AI inventory, and investigation search over the retention window.
- **Tooling view (platform owners)**: service adoption and overlap, consolidation and licensing signals.
- **Employee view (optional, recommended)**: each person sees what is collected about them — a transparency feature that pays for itself in trust.

### Training workflows (the point of the whole thing)

- Turn recurring asked-but-struggled patterns into **suggested training topics** with auto-built cohort lists.
- Flag teams under-using a sanctioned tool for targeted enablement.
- Export curated, **de-identified** examples of good and poor prompting as training material.
- Scheduled digests: weekly team summaries, monthly org reports, and real-time security alerts.

## 12. Admin console and configuration

The control plane for the whole system.

- **Service catalog**: add and edit AI services (including the paste-a-URL flow, Section 7), manage matchers and parsers, watch parser health.
- **Policy management**: which capture modules run per fleet segment; sampling rates; redaction rule sets; retention windows; enforcement mode, if enabled.
- **Agent fleet management**: rollout rings, versions, health, which devices are reporting, update control.
- **Identity mapping**: device to user via directory / SSO; team and org structure.
- **RBAC and audit**: define roles and scopes; browse the immutable audit log of content access.
- **DLP rules**: define and tune sensitivity classifiers and alert thresholds.
- **Data-subject tools**: per-user export and deletion.

Policy changes are versioned and pushed to agents over the same secure channel; agents reconcile to the latest signed policy on a heartbeat.

## 13. Security architecture and access control

This system concentrates extremely sensitive data, so it is itself a high-value target. It must be at least as secure as the data it holds.

### Agent to backend

- **mTLS** with per-agent client certificates; only enrolled agents can send to the ingestion gateway.
- Certificate provisioning at enrollment; rotation and revocation for lost or retired devices.
- Payloads encrypted in transit; the local buffer encrypted at rest.

### Backend

- Encryption at rest for all stores; the raw content store separately encrypted with tightly held keys (KMS / HSM).
- Network segmentation: ingestion, processing and query tiers isolated; the raw store reachable only by the processing tier and the gated investigation path.
- Secrets in a vault; no long-lived credentials in services.

### Access control

- **RBAC with least privilege**, scoped by role *and* data tier: enablement roles get aggregates and topics; only security roles reach raw DLP content, and only within retention.
- **Re-identification is a privileged, logged action** — moving from a pseudonymized aggregate to a named individual’s prompts requires a reason and leaves an audit trail.
- **Immutable, tamper-evident audit log** of every access to individual content, reviewable by a separate oversight role.

### Abuse resistance

- No single admin should be able to both read raw content *and* edit or delete the audit log — separate those duties.
- Alert on anomalous internal access: one analyst reading a single person’s history, bulk exports.

The guiding rule: the people running this platform must themselves be constrained and audited. A monitoring system with no controls on its own operators is exactly what employees most reasonably fear.

## 14. Technology stack recommendations

Rust-first where it earns its keep — the agent and the hot ingestion path — with pragmatic choices elsewhere.

| Component | Recommendation | Why |
| --- | --- | --- |
| Endpoint agent | **Rust** | One codebase for Windows + Linux, small static binary, no runtime, low footprint, strong for systems and network work |
| TLS proxy | Rust (`rustls`, `hyper`, `tokio`), or an embedded mitmproxy-style core | Performance and memory safety on the hot path |
| eBPF capture (Linux) | `aya` (Rust eBPF), or libbpf + CO-RE | Pinning-proof TLS capture |
| Windows capture | WFP callout + ETW; user-mode in Rust/C++ | Native interception points |
| Ingestion gateway | **Rust** (`axum` / `tonic`) | High-throughput, mTLS, backpressure |
| Message queue | **Kafka** (NATS JetStream or Redis Streams at smaller scale) | Durable buffering, replay, decoupling |
| Processing workers | Rust for parse/redact; Python only where ML libraries demand it | Speed on the common path, ecosystem where needed |
| Classification / LLM | Self-hosted (vLLM) or API, behind an abstraction | Keep sensitive content in-house if required |
| Event / metadata store | **PostgreSQL** | Reliable relational core, audit log |
| Analytics warehouse | **ClickHouse** | Fast aggregation at event scale |
| Object store | **MinIO** (S3-compatible) | Self-hostable encrypted content store |
| Search (optional) | OpenSearch | Investigator queries |
| Admin / dashboards | **Next.js** + a typed API | Matches your frontend experience |
| Deploy | Containers + Kubernetes or Nomad; infrastructure-as-code | Standard operations |

Two cross-cutting notes: keep the **LLM / classification layer behind an interface** so you can swap self-hosted for API per data-sensitivity policy; and given the data involved, **self-hosting the analytics and model layer** is worth the operational cost for many organizations.

## 15. Cost and scale model

At a thousand-employee scale this system is cheap to run, and the cost is dominated not by storage or bandwidth but by **LLM classification**. The numbers below are illustrative — substitute your own fleet size and rates.

| Assumption | Value |
| --- | --- |
| Employees | 1,000 |
| Daily-active AI users | 40% |
| Interactions / active user / day | 30 |
| Avg text / interaction (prompt + response) | \~5.5 KB |
| **Interactions / month** | **\~360,000** |
| **Redacted text stored / month** | **\~2 GB** |
| **Classification input / day** | **\~24M tokens** |

Storage and agent bandwidth are negligible at this scale — a few GB a month of redacted text, tens of MB a day over the wire — and the warehouse and queue handle 360k events a month on a single modest cluster. The one cost that grows with usage is classifying each interaction.

**The classification bill, and the two levers that control it.** Classifying \~24M input tokens a day with a small classifier-grade model (assume \~$0.15 per million input tokens — use your own rate, or amortized GPU cost if self-hosted) is on the order of a few dollars a day. It balloons only if you push full content through a large model. Keep it flat with two levers:

1. **Dedupe re-sent context.** Chat APIs re-send the whole conversation history every turn (Section 8). Classify only the new turn, not the repeated history — usually the single biggest saving.
2. **Tier DLP against topic.** Run cheap regex / ML **secret and PII detection on 100%** of traffic (security can’t sample), but **sample, or use a small local model, for topic and workflow analytics**. Cache classifications by content hash and batch the calls.

The practical conclusion: size capacity around classification throughput, not data stores, and keep a small self-hosted classifier within reach so sensitive content never has to leave for a third-party API (Section 14).

## 16. Phased roadmap and MVP

*Diagram: Four phases: from a secure-capture MVP to governed, org-wide scale (Roadmap · four phases with exit gates)*

+ Phase 1 · Foundation (highlighted)
  + \~8 weeks
  + Gate: 3 services end-to-end
  + · Rust agent on Windows + Linux (TLS-proxy capture)
  + · Core catalog with 3 services end-to-end
  + · Ingest + store, secret-leak DLP, basic dashboard
+ Phase 2 · Coverage
  + \~10 weeks
  + Gate: pinned apps + CLI captured
  + · eBPF capture + managed browser extension
  + · Paste-a-URL onboarding; clipboard + file capture
  + · LLM classification layer
+ Phase 3 · Analytics
  + \~8 weeks
  + Gate: first training cohorts live
  + · Topic + workflow analytics
  + · Team / training dashboards, digests, cohort export
  + · Training-gap detection; sensitivity tuned
+ Phase 4 · Governance
  + ongoing
  + Gate: DPIA signed, audited
  + · RBAC, audit log, retention automation
  + · DPIA + policy sign-off; scale-out
  + · Optional enforcement mode
+ Phase 1 · Foundation → Phase 2 · Coverage
+ Phase 2 · Coverage → Phase 3 · Analytics
+ Phase 3 · Analytics → Phase 4 · Governance

Start with a secure-capture MVP on both operating systems plus secret-leak DLP — that alone delivers the strongest use case (shadow-AI governance). Then add pinning-proof capture and the paste-a-URL catalog, then analytics and training, then governance hardening and scale. Durations are rough estimates, not commitments.

## 17. Risks, hard challenges and open decisions

### Hardest technical challenges

- **Certificate pinning** on native and Electron apps — the single biggest capture obstacle; it drives the eBPF second wave (Section 6).
- **Cross-OS maintenance** — the agent must track Windows and Linux changes indefinitely; budget ongoing maintenance, not just a build.
- **AV / EDR coexistence** — a network-intercepting, self-protecting agent looks like malware; you will need allow-listing and vendor cooperation, and code signing is mandatory.
- **Parser drift** — AI APIs change often; parsers break silently without monitoring (Section 7).
- **Scale and cost** — intercepting, classifying (LLM calls) and storing every interaction across a fleet is expensive; sampling and edge redaction keep it in check.
- **False positives in DLP** — noisy alerts get ignored; tune carefully.

### Open decisions for you

1. **Jurisdictions and legal basis** — where are the employees, and what do local law and (if relevant) EU GDPR require? Needs qualified counsel before go-live. (Section 3)
2. **Observe-only vs enforcement** — passive analytics first, or also block sensitive sends? Enforcement is far more intrusive and failure-sensitive.
3. **Individual effectiveness scoring — in or out?** Strong recommendation: out, or team-level and disclosed only. (Section 10)
4. **Edge vs backend parsing / redaction balance** — how much raw content leaves the device? (Section 7)
5. **Self-hosted vs API classification** — data sensitivity vs cost and effort. (Section 14)
6. **macOS — in scope?** Significantly more effort, possibly for a small slice of the fleet.
7. **Transparency level** — silent-and-disclosed only, or also an employee-facing view? The latter buys trust.
8. **Build vs buy** — commercial CASB / DLP and AI-governance tools exist; this spec is the build path. Worth a deliberate comparison before committing.

### A note on framing

The system’s reception depends heavily on how it is positioned. “Governance and enablement — keeping company data safe and helping people work better with AI” is both more accurate to the high-value use cases and far better received than “watching what employees type.” The former also happens to be the legally defensible one.
