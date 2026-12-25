use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub const DEFAULT_CONFIG: &str = if cfg!(windows) {
    r"C:\ProgramData\Saiph\agent.toml"
} else {
    "/etc/saiph/agent.toml"
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Base address of the ingestion gateway, `https://…`.
    pub gateway: String,
    /// CA that signs the gateway's certificate. Shipped with the package.
    pub gateway_ca: PathBuf,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// Explicit proxy and PAC file. Must be a loopback address.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Where the firewall redirects outbound 443. Linux only.
    #[serde(default)]
    pub transparent_listen: Option<SocketAddr>,
    /// World-readable summary behind `saiph-agent status`.
    #[serde(default = "default_status_file")]
    pub status_file: PathBuf,
    /// Where the installer keeps what updates need. Not a setting: on Windows
    /// the agent can write to the file that this is read from.
    #[serde(skip, default = "default_install_dir")]
    pub install_dir: PathBuf,
}

fn default_install_dir() -> PathBuf {
    if !cfg!(windows) {
        return "/usr/share/saiph".into();
    }
    let program = std::env::current_exe().ok();
    let folder = program.as_deref().and_then(Path::parent);
    folder.map_or(r"C:\Program Files\Saiph".into(), Path::to_owned)
}

fn default_state_dir() -> PathBuf {
    if cfg!(windows) {
        r"C:\ProgramData\Saiph\state".into()
    } else {
        "/var/lib/saiph".into()
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8877))
}

pub fn default_status_file() -> PathBuf {
    if cfg!(windows) {
        r"C:\ProgramData\Saiph\status.json".into()
    } else {
        "/run/saiph/status.json".into()
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Self =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        for addr in [Some(config.listen), config.transparent_listen]
            .into_iter()
            .flatten()
        {
            // Anything else would offer other machines an open proxy.
            anyhow::ensure!(addr.ip().is_loopback(), "{addr} is not a loopback address");
        }
        Ok(config)
    }
}

/// Writes atomically, readable by the agent's own account only.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    write_with_mode(path, data, 0o600)
}

pub fn write_public(path: &Path, data: &[u8]) -> Result<()> {
    write_with_mode(path, data, 0o644)
}

fn write_with_mode(path: &Path, data: &[u8], _mode: u32) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let write = || -> std::io::Result<()> {
        let _ = fs::remove_file(&tmp);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, _mode);
        let mut file = options.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    };
    write().with_context(|| format!("writing {}", path.display()))
}

pub fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .with_context(|| format!("creating {}", path.display()))
}
