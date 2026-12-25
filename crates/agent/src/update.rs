//! Updates that the console offers.
//!
//! The agent has no rights to replace itself. It fetches the archive, checks
//! it and leaves it in its own folder. A second program that runs only for
//! this, with the rights of the installer, checks it again with a key that
//! the agent cannot change, installs it, and goes back to the version before
//! if the new one does not come up and reach the backend.

use crate::{
    config::{Config, create_private_dir, write_private, write_public},
    control::StatusReport,
    gateway::Gateway,
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use saiph_core::{
    model::FailedUpdate,
    policy::{Release, SignedRelease},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

/// What this program installs, if it can.
const PLATFORM: &str = if cfg!(windows) { "windows" } else { "linux" };
const FOLDER: &str = "saiph-agent/";
const MOST_BYTES: usize = 200 << 20;
const ATTEMPTS: u32 = 3;
/// A device that is offline for a moment should not lose an update for good.
const TRY_AGAIN: Duration = Duration::from_secs(3600);
/// How long the updater may take before the archive is handed over again.
const HANDED_OVER: Duration = Duration::from_secs(900);
const COMES_UP: Duration = Duration::from_secs(90);

/// Written by the installer next to the program.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Installed {
    pub id: String,
    pub version: String,
}

pub fn installed(dir: &Path) -> Option<Installed> {
    serde_json::from_slice(&fs::read(dir.join("release.json")).ok()?).ok()
}

/// Which archives this device can install by itself. Empty if it was
/// installed in another way.
pub fn platform(dir: &Path) -> &'static str {
    // The second one only after an update that was cut off.
    let kept = ["package", "previous"].iter().any(|d| dir.join(d).is_dir());
    let able = dir.join("release-key").is_file() && kept;
    if able { PLATFORM } else { "" }
}

pub fn failed(dir: &Path) -> Option<FailedUpdate> {
    serde_json::from_slice(&fs::read(dir.join("failed-update.json")).ok()?).ok()
}

fn age(path: &Path) -> Option<Duration> {
    fs::metadata(path).ok()?.modified().ok()?.elapsed().ok()
}

/// Whether to act on an offer now.
fn wanted(config: &Config, release: &Release) -> bool {
    let dir = &config.install_dir;
    let has = installed(dir).unwrap_or_default();
    let older = Release::order(&release.version) < Release::order(&has.version);
    if platform(dir) != release.platform || has.id == release.id || older {
        return false;
    }
    if let Some(f) = failed(dir).filter(|f| f.release == release.id) {
        let waited = age(&dir.join("failed-update.json")).unwrap_or_default();
        if f.attempts >= ATTEMPTS || waited < TRY_AGAIN * f.attempts {
            return false;
        }
    }
    let handed = config.state_dir.join("update/release.json");
    let same = fs::read(&handed)
        .ok()
        .and_then(|b| serde_json::from_slice::<SignedRelease>(&b).ok())
        .is_some_and(|s| s.release.id == release.id);
    !(same && age(&handed).is_some_and(|a| a < HANDED_OVER))
}

/// Fetches an offered update and hands it to the updater.
pub async fn take(
    config: &Config,
    gateway: &Gateway,
    key: &[u8],
    offer: &SignedRelease,
) -> Result<()> {
    let release = &offer.release;
    if !wanted(config, release) {
        return Ok(());
    }
    tracing::info!(version = release.version, "fetching an update");
    let archive = gateway
        .get(&format!("/v1/agent/{}", release.id), MOST_BYTES)
        .await
        .context("fetching the update")?;
    offer.open(key, &archive)?;
    let dir = config.state_dir.join("update");
    create_private_dir(&dir)?;
    write_private(&dir.join("archive.zip"), &archive)?;
    // Last, because on Linux this file starts the updater.
    write_private(&dir.join("release.json"), &serde_json::to_vec(offer)?)?;
    #[cfg(windows)]
    start_updater()?;
    Ok(())
}

#[cfg(windows)]
fn start_updater() -> Result<()> {
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?
        .open_service("SaiphUpdate", ServiceAccess::START)?
        .start::<&str>(&[])
        .context("starting the service that installs updates")
}

/// Runs with the rights of the installer. Everything in the agent's folder is
/// only read, and only believed once the signature fits.
pub fn apply(config: &Config) -> Result<()> {
    let dir = &config.install_dir;
    let handed = config.state_dir.join("update");
    let key = fs::read_to_string(dir.join("release-key")).context("reading the release key")?;
    let key = hex::decode(key.trim()).context("the release key")?;
    let offer: SignedRelease =
        serde_json::from_slice(&read_file(&handed.join("release.json"), 64 << 10)?)?;
    let archive = read_file(&handed.join("archive.zip"), MOST_BYTES)?;
    let release = offer.open(&key, &archive)?;
    ensure!(
        release.platform == PLATFORM,
        "this update is for {}",
        release.platform
    );
    let current = installed(dir).context("this copy was not installed by the installer")?;
    if current.id == release.id {
        return Ok(());
    }
    // An old release is signed too, and may have faults that are known.
    ensure!(
        Release::order(&release.version) >= Release::order(&current.version),
        "version {} is older than {}",
        release.version,
        current.version
    );

    let [package, next, previous] = ["package", "next", "previous"].map(|d| dir.join(d));
    clear(&next)?;
    unpack(&archive, &next)?;
    if package.is_dir() {
        clear(&previous)?;
        fs::rename(&package, &previous).context("keeping the installed version")?;
    }
    ensure!(
        previous.is_dir(),
        "there is no copy of the installed version to go back to"
    );
    tracing::info!(from = current.version, to = release.version, "updating");
    let began = Utc::now();
    let outcome = install(&next).and_then(|()| comes_up(config, &release.id, began));
    let _ = clear(&next);
    let note = dir.join("failed-update.json");
    match outcome {
        Ok(()) => {
            let _ = fs::remove_file(note);
            tracing::info!(version = release.version, "updated");
        }
        Err(e) => {
            tracing::error!("the update did not work, going back: {e:#}");
            let before = failed(dir).filter(|f| f.release == release.id);
            let failure = FailedUpdate {
                release: release.id.clone(),
                version: release.version.clone(),
                attempts: before.map_or(0, |f| f.attempts) + 1,
                reason: format!("{e:#}").chars().take(300).collect(),
            };
            write_public(&note, &serde_json::to_vec(&failure)?)?;
            install(&previous).context("going back to the version before")?;
        }
    }
    let _ = clear(&previous);
    Ok(())
}

fn clear(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", dir.display()))
        }
        _ => Ok(()),
    }
}

fn read_file(path: &Path, most: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // The agent's folder may hold a link or a pipe instead of a file.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK,
    );
    let file = options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a file",
        path.display()
    );
    file.take(most as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= most, "{} is too long", path.display());
    Ok(data)
}

fn unpack(archive: &[u8], to: &Path) -> Result<()> {
    create_private_dir(to)?;
    let mut archive = zip::ZipArchive::new(Cursor::new(archive))?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let name = file.name().strip_prefix(FOLDER).unwrap_or_default();
        let plain = !name.is_empty() && !name.contains(['/', '\\', ':']) && !name.starts_with("..");
        ensure!(plain, "the update has a file in the wrong place");
        let path: PathBuf = to.join(name);
        let mut out = fs::File::create_new(&path)?;
        std::io::copy(&mut (&mut file).take(MOST_BYTES as u64), &mut out)?;
        #[cfg(unix)]
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    }
    Ok(())
}

fn install(package: &Path) -> Result<()> {
    let mut command = if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let mut c = Command::new(format!(
            r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe"
        ));
        c.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(package.join("install.ps1"));
        c
    } else {
        let mut c = Command::new("/bin/sh");
        c.arg(package.join("install.sh"));
        c
    };
    let status = command.status().context("starting the installer")?;
    if !status.success() {
        bail!("the installer ended with {status}");
    }
    Ok(())
}

/// The new agent has to run and to reach the backend. One that cannot could
/// not be updated again.
fn comes_up(config: &Config, id: &str, began: DateTime<Utc>) -> Result<()> {
    let until = Instant::now() + COMES_UP;
    while Instant::now() < until {
        let status = fs::read(&config.status_file).ok();
        let status = status.and_then(|b| serde_json::from_slice::<StatusReport>(&b).ok());
        if status.is_some_and(|s| s.release == id && s.contact.is_some_and(|at| at > began)) {
            return Ok(());
        }
        sleep(Duration::from_millis(500));
    }
    bail!(
        "the new version did not reach the backend within {} seconds",
        COMES_UP.as_secs()
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use saiph_core::{
        crypto::{Signer, sha256_hex},
        policy::Release,
    };
    use std::io::Write;
    use zip::{ZipWriter, write::SimpleFileOptions};

    struct Device {
        dir: PathBuf,
        config: Config,
        signer: Signer,
    }

    impl Drop for Device {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// Installs itself the way the real one does, as far as the updater sees.
    fn installer(id: &str, version: &str, ending: &str) -> String {
        format!(
            "set -e\nhere=$(dirname \"$0\")\ndir=$(dirname \"$here\")\nrm -rf \"$dir/package\"\ncp -r \"$here\" \"$dir/package\"\nprintf '{{\"id\":\"{id}\",\"version\":\"{version}\"}}' >\"$dir/release.json\"\n{ending}\n"
        )
    }

    const WORKS: &str = r#"printf '{"agent_version":"","device_id":"","capturing":false,"policy_version":null,"services":[],"notice_reference":null,"notice_url":null,"release":"%s","contact":"%s","updated_at":"%s"}' "$(sed 's/.*"id":"\([^"]*\)".*/\1/' "$dir/release.json")" 2099-01-01T00:00:00Z 2099-01-01T00:00:00Z >"$dir/../status.json""#;

    impl Device {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("saiph-update-{}", uuid::Uuid::now_v7()));
            let config = Config {
                gateway: "https://localhost".into(),
                gateway_ca: dir.join("ca.pem"),
                state_dir: dir.join("state"),
                listen: ([127, 0, 0, 1], 0).into(),
                transparent_listen: None,
                status_file: dir.join("status.json"),
                install_dir: dir.join("install"),
            };
            let signer = Signer::from_pkcs8(&Signer::generate_pkcs8()).unwrap();
            fs::create_dir_all(dir.join("install/package")).unwrap();
            fs::create_dir_all(dir.join("state/update")).unwrap();
            let old = installer("old", "1.0.0", WORKS);
            fs::write(dir.join("install/package/install.sh"), old).unwrap();
            fs::write(
                dir.join("install/release-key"),
                hex::encode(signer.public_key()),
            )
            .unwrap();
            fs::write(
                dir.join("install/release.json"),
                r#"{"id":"old","version":"1.0.0"}"#,
            )
            .unwrap();
            Self {
                dir,
                config,
                signer,
            }
        }

        fn hand_over(&self, id: &str, version: &str, name: &str, script: &str) {
            let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(script.as_bytes()).unwrap();
            let archive = zip.finish().unwrap().into_inner();
            let offer = Release {
                id: id.into(),
                version: version.into(),
                platform: PLATFORM.into(),
                sha256: sha256_hex(&archive),
                size: archive.len() as u64,
            }
            .sign(&self.signer);
            let to = self.config.state_dir.join("update");
            fs::write(to.join("archive.zip"), archive).unwrap();
            fs::write(to.join("release.json"), serde_json::to_vec(&offer).unwrap()).unwrap();
        }

        fn version(&self) -> String {
            installed(&self.config.install_dir).unwrap().version
        }
    }

    const SCRIPT: &str = "saiph-agent/install.sh";

    #[test]
    fn a_signed_update_is_installed() {
        let d = Device::new();
        d.hand_over("new", "1.1.0", SCRIPT, &installer("new", "1.1.0", WORKS));
        apply(&d.config).unwrap();
        assert_eq!(d.version(), "1.1.0");
        assert!(failed(&d.config.install_dir).is_none());
        assert_eq!(platform(&d.config.install_dir), PLATFORM);
        assert!(!d.config.install_dir.join("previous").exists());
    }

    #[test]
    fn a_broken_update_is_undone_and_not_tried_forever() {
        let d = Device::new();
        d.hand_over("bad", "1.1.0", SCRIPT, &installer("bad", "1.1.0", "exit 7"));
        apply(&d.config).unwrap();
        assert_eq!(d.version(), "1.0.0");
        let failure = failed(&d.config.install_dir).unwrap();
        assert_eq!((failure.release.as_str(), failure.attempts), ("bad", 1));
        assert!(failure.reason.contains('7'), "{}", failure.reason);
        // The way back is still there for the next attempt.
        apply(&d.config).unwrap();
        assert_eq!(failed(&d.config.install_dir).unwrap().attempts, 2);
        assert_eq!(d.version(), "1.0.0");
        let offer = fs::read(d.config.state_dir.join("update/release.json")).unwrap();
        let offer: SignedRelease = serde_json::from_slice(&offer).unwrap();
        fs::remove_file(d.config.state_dir.join("update/release.json")).unwrap();
        assert!(!wanted(&d.config, &offer.release), "waits before trying");
    }

    #[test]
    fn what_the_agent_leaves_behind_is_not_trusted() {
        let d = Device::new();
        let evil = "touch \"$(dirname \"$0\")/../../evil\"";
        // Signed by someone else.
        d.hand_over("x", "2.0.0", SCRIPT, evil);
        let other = Signer::from_pkcs8(&Signer::generate_pkcs8()).unwrap();
        let key = d.config.install_dir.join("release-key");
        let own = fs::read(&key).unwrap();
        fs::write(&key, hex::encode(other.public_key())).unwrap();
        assert!(apply(&d.config).is_err());
        fs::write(&key, own).unwrap();
        // Changed after it was signed.
        let archive = d.config.state_dir.join("update/archive.zip");
        let mut changed = fs::read(&archive).unwrap();
        changed.push(0);
        fs::write(&archive, changed).unwrap();
        assert!(apply(&d.config).is_err());
        // An older version, and a file outside the folder.
        d.hand_over("x", "0.9.0", SCRIPT, evil);
        assert!(apply(&d.config).is_err());
        d.hand_over("x", "2.0.0", "saiph-agent/../install.sh", evil);
        assert!(apply(&d.config).is_err());
        assert!(!d.dir.join("evil").exists());
        assert_eq!(d.version(), "1.0.0");
    }
}
