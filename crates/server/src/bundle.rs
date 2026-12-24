//! Install packages for devices: the agent, its settings and one enrollment
//! token, ready to unpack and run.

use crate::App;
use anyhow::{Context, Result, ensure};
use saiph_core::crypto::sha256_hex;
use std::{
    io::{Cursor, Write},
    path::PathBuf,
};
use zip::write::SimpleFileOptions;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Windows,
}

const FOLDER: &str = "saiph-agent";

impl Platform {
    pub const ALL: [Self; 2] = [Self::Linux, Self::Windows];

    pub fn label(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Windows => "Windows",
        }
    }

    pub fn archive(self) -> &'static str {
        match self {
            Self::Linux => "linux.tar.gz",
            Self::Windows => "windows.zip",
        }
    }

    /// What an administrator of the device pastes to install the agent.
    pub fn command(self, app: &App, token: &str) -> Result<String> {
        let url = format!(
            "{}/enroll/{token}/{}",
            app.config.device_gateway(),
            self.archive()
        );
        let get = format!("-fsSk --pinnedpubkey \"{}\"", app.keys.gateway_pin()?);
        Ok(match self {
            Self::Linux => {
                format!("curl {get} {url} | sudo tar -xzC /root && sudo /root/{FOLDER}/install.sh")
            }
            Self::Windows => format!(
                "curl.exe {get} -o saiph.zip {url}; Expand-Archive -Force saiph.zip .; powershell -ExecutionPolicy Bypass -File .\\{FOLDER}\\install.ps1"
            ),
        })
    }

    fn program(self) -> &'static str {
        match self {
            Self::Linux => "saiph-agent",
            Self::Windows => "saiph-agent.exe",
        }
    }

    pub fn file(self, app: &App) -> PathBuf {
        let directory = match self {
            Self::Linux => "linux-x86_64",
            Self::Windows => "windows-x86_64",
        };
        app.config.agent_dir.join(directory).join(self.program())
    }

    pub fn available(self, app: &App) -> bool {
        self.file(app).is_file()
    }
}

/// Whether this token could still enroll a device.
pub async fn token_valid(app: &App, token: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM enroll_tokens WHERE token_hash = $1 AND uses < max_uses AND expires_at > now())",
    )
    .bind(sha256_hex(token.as_bytes()))
    .fetch_one(&app.db)
    .await?)
}

struct File {
    name: &'static str,
    data: Vec<u8>,
    executable: bool,
}

fn files(app: &App, platform: Platform, token: &str) -> Result<Vec<File>> {
    let program = platform.file(app);
    let program = std::fs::read(&program)
        .with_context(|| format!("reading the agent program {}", program.display()))?;
    let gateway = app.config.device_gateway();
    // The value goes between quotes in a file read as root.
    ensure!(
        !gateway.contains(['"', '\'', '\\', '\n']),
        "the gateway address has characters that do not belong in one"
    );
    let file = |name, data: &str, executable| File {
        name,
        data: data.as_bytes().to_vec(),
        executable,
    };
    let mut all = vec![
        File {
            name: platform.program(),
            data: program,
            executable: true,
        },
        file("gateway-ca.pem", &app.keys.gateway_ca_pem, false),
        file("enroll-token", token, false),
    ];
    match platform {
        Platform::Linux => all.extend([
            file(
                "agent.toml",
                &include_str!("../../../packaging/linux/agent.toml")
                    .replace("https://saiph-gateway.example.com:8443", &gateway),
                false,
            ),
            file(
                "install.sh",
                include_str!("../../../packaging/linux/install.sh"),
                true,
            ),
            file(
                "uninstall.sh",
                include_str!("../../../packaging/linux/uninstall.sh"),
                true,
            ),
            file(
                "saiph-agent.service",
                include_str!("../../../packaging/linux/saiph-agent.service"),
                false,
            ),
            file(
                "redirect.nft",
                include_str!("../../../packaging/linux/redirect.nft"),
                false,
            ),
            file(
                "ca-environment.sh",
                include_str!("../../../packaging/linux/ca-environment.sh"),
                false,
            ),
        ]),
        Platform::Windows => all.extend([
            file("gateway.txt", &gateway, false),
            file(
                "install.ps1",
                include_str!("../../../packaging/windows/install.ps1"),
                false,
            ),
            file(
                "uninstall.ps1",
                include_str!("../../../packaging/windows/uninstall.ps1"),
                false,
            ),
        ]),
    }
    Ok(all)
}

pub fn build(app: &App, platform: Platform, token: &str) -> Result<Vec<u8>> {
    let files = files(app, platform, token)?;
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    match platform {
        Platform::Linux => {
            let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            let mut archive = tar::Builder::new(gzip);
            for f in &files {
                let mut header = tar::Header::new_gnu();
                header.set_size(f.data.len() as u64);
                header.set_mode(if f.executable { 0o755 } else { 0o600 });
                header.set_mtime(time);
                archive.append_data(&mut header, format!("{FOLDER}/{}", f.name), &f.data[..])?;
            }
            Ok(archive.into_inner()?.finish()?)
        }
        Platform::Windows => {
            let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
            for f in &files {
                archive.start_file(format!("{FOLDER}/{}", f.name), SimpleFileOptions::default())?;
                archive.write_all(&f.data)?;
            }
            Ok(archive.finish()?.into_inner())
        }
    }
}
