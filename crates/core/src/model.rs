//! What travels from agent to backend, and what the backend stores.

use crate::policy::Group;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Web,
    Desktop,
    Cli,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Desktop => "desktop",
            Self::Cli => "cli",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A detector hit, without the value that triggered it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// For example `SECRET:aws_key` or `PII:email`.
    pub rule: String,
    pub severity: Severity,
    pub count: u32,
}

/// An uploaded or attached file. Contents never leave the device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub name: Option<String>,
    pub media_type: Option<String>,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub classification: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
}

/// One prompt with its reassembled answer, as extracted by a parser.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Parsed {
    pub model: Option<String>,
    /// The service's own conversation id, when it exposes one.
    pub conversation_id: Option<String>,
    /// Stable for all turns of one thread when the service has no id.
    pub thread_key: Option<String>,
    /// What the person typed this turn. Re-sent history is excluded.
    pub prompt: String,
    /// Other material sent this turn: tool results, pasted documents.
    pub context: String,
    pub response: String,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    #[serde(default)]
    pub files: Vec<FileMeta>,
    /// The stream ended before its terminating event.
    pub truncated: bool,
    /// Extracted by the generic heuristic, not a service-specific mapping.
    pub heuristic: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    /// Edge-redacted bodies for the backend to parse.
    Raw {
        request_type: String,
        request: String,
        response_type: String,
        response: String,
    },
    /// Parsed and redacted on the device.
    Parsed(Parsed),
    /// A file upload to a service's blob host.
    Upload { files: Vec<FileMeta> },
    /// Usage was seen but its content is deliberately not collected.
    MetadataOnly { reason: String },
}

/// One observed exchange with an AI service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Also the idempotency key when the agent retries a batch.
    pub id: Uuid,
    pub captured_at: DateTime<Utc>,
    pub os_user: String,
    pub channel: Channel,
    pub app: Option<String>,
    pub service: String,
    pub parser: String,
    pub host: String,
    pub method: String,
    /// Path only. Query strings can carry credentials and are dropped.
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    /// A body exceeded the capture limit or the client disconnected.
    pub truncated: bool,
    pub policy_version: u64,
    pub agent_version: String,
    /// Stopped by the agent, so the service never received it.
    #[serde(default)]
    pub blocked: bool,
    pub payload: Payload,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentHealth {
    pub agent_version: String,
    pub os: String,
    pub hostname: String,
    pub policy_version: u64,
    pub uptime_secs: u64,
    pub buffered_events: u64,
    pub captured_total: u64,
    pub dropped_total: u64,
    /// Hosts whose clients rejected interception and are now passed through.
    pub pinned_hosts: Vec<String>,
    /// The copy of the policy in use. Agents before groups do not say.
    #[serde(default)]
    pub policy_group: Option<Group>,
    /// What this device can install by itself: `linux`, `windows`, or empty.
    #[serde(default)]
    pub updates_as: String,
    /// The release that is installed.
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub failed_update: Option<FailedUpdate>,
    #[serde(default)]
    pub stopped: Option<Stopped>,
}

/// An update that did not work and was undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedUpdate {
    pub release: String,
    pub version: String,
    pub attempts: u32,
    pub reason: String,
}

/// The agent was not running while the computer was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stopped {
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub hostname: String,
    pub os: String,
    pub agent_version: String,
    /// CSR for the mTLS client certificate.
    pub client_csr_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub device_id: String,
    pub client_cert_pem: String,
    /// Pinned by the agent; policy signed by any other key is refused.
    pub policy_public_key: String,
    /// Installed in the device trust store by IT, once.
    pub interception_root_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CsrRequest {
    pub csr_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CertResponse {
    pub cert_pem: String,
}
