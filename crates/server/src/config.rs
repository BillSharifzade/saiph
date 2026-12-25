use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `postgres://…`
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
    /// Where people open the console, `https://…`. Used in messages, install
    /// commands and company sign-in.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Where devices reach the gateway, if a proxy or port mapping makes it
    /// differ from the first gateway name and the listening port.
    #[serde(default)]
    pub gateway_url: Option<String>,
    /// Agent programs offered for download, one directory per platform.
    #[serde(default = "default_agent_dir")]
    pub agent_dir: PathBuf,
    /// Create the keys on the very first start. Refused once there is data.
    #[serde(default)]
    pub create_keys: bool,
    #[serde(default)]
    pub smtp: Option<Smtp>,
    #[serde(default)]
    pub sso: Option<Sso>,
    #[serde(default)]
    pub classifier: Option<Model>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub security: Security,
    pub from: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    #[default]
    Starttls,
    Tls,
    None,
}

/// An OpenID Connect provider: Microsoft Entra, Google, Keycloak, Okta…
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sso {
    /// As shown on the sign-in button.
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
}

/// A language model with an OpenAI-compatible address, such as vLLM or
/// Ollama. It receives redacted text, so where it runs is a data decision.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    /// Up to and including the version, `http://localhost:11434/v1`.
    pub url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    /// Percent of texts the model reads. The keyword rules read all of them.
    #[serde(default = "everything")]
    pub share: u8,
}

fn everything() -> u8 {
    100
}

/// Replaces `${NAME}` with an environment variable, which keeps passwords
/// out of the file. Comments are left alone.
fn expand(text: &str, var: impl Fn(&str) -> Option<String>) -> Result<String> {
    let mut out = String::new();
    for line in text.lines() {
        let mut rest = line;
        while !line.trim_start().starts_with('#')
            && let Some((before, after)) = rest.split_once("${")
        {
            let (name, after) = after.split_once('}').context("`${` without `}`")?;
            let value = var(name).with_context(|| format!("{name} is not set"))?;
            ensure!(
                !value.contains(['"', '\\', '\n']),
                "{name} has a quote, backslash or line break, which cannot go into the file"
            );
            out.push_str(before);
            out.push_str(&value);
            rest = after;
        }
        out.push_str(rest);
        out.push('\n');
    }
    Ok(out)
}

fn default_agent_dir() -> PathBuf {
    "/usr/share/saiph/agents".into()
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
        let text = expand(&text, |name| std::env::var(name).ok())
            .with_context(|| format!("reading {}", path.display()))?;
        let config: Self =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if let Some(model) = &config.classifier {
            ensure!(model.share <= 100, "`share` is a percentage, 0 to 100");
        }
        if let Some(url) = &config.public_url {
            Url::parse(url).context("`public_url` is not a valid address")?;
        }
        Ok(config)
    }

    /// The address written into the configuration of new devices.
    pub fn device_gateway(&self) -> String {
        self.gateway_url.clone().unwrap_or_else(|| {
            let name = self
                .gateway_names
                .first()
                .map_or("localhost", String::as_str);
            format!("https://{name}:{}", self.gateway_listen.port())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_come_from_the_environment() {
        let var = |name: &str| (name == "PW").then(|| "s3cret".to_owned());
        let text = "# ${NOT_SET}\nurl = \"db://u:${PW}@h\"";
        assert_eq!(
            expand(text, var).unwrap(),
            "# ${NOT_SET}\nurl = \"db://u:s3cret@h\"\n"
        );
        assert!(expand("a = \"${NOT_SET}\"", var).is_err());
        assert!(expand("a = \"${PW\"", var).is_err());
        assert!(expand("a = \"${PW}\"", |_| Some("\"\nb = 1".into())).is_err());
    }
}
