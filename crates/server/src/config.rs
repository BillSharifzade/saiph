use anyhow::{Context, Result};
use serde::Deserialize;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `postgres://…`. SAIPH_DATABASE_URL overrides it.
    pub database_url: String,
    /// Holds every private key. See `docs/OPERATIONS.md` before moving it.
    pub key_dir: PathBuf,
    /// Encrypted content: `file:///…` or `s3://bucket/prefix`. S3 credentials
    /// come from the usual AWS_* variables; set AWS_ENDPOINT for MinIO.
    pub content_store: String,
    /// Names in the gateway certificate, as agents will address it.
    pub gateway_names: Vec<String>,
    #[serde(default = "default_gateway")]
    pub gateway_listen: SocketAddr,
    /// Plain HTTP: put a TLS-terminating proxy in front of it.
    #[serde(default = "default_console")]
    pub console_listen: SocketAddr,
    #[serde(default = "default_workers")]
    pub workers: usize,
}

fn default_gateway() -> SocketAddr {
    ([0, 0, 0, 0], 8443).into()
}

fn default_console() -> SocketAddr {
    ([127, 0, 0, 1], 8080).into()
}

fn default_workers() -> usize {
    2
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut config: Self =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if let Ok(url) = std::env::var("SAIPH_DATABASE_URL") {
            config.database_url = url;
        }
        Ok(config)
    }
}
