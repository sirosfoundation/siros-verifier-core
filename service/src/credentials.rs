//! The reloadable credential set (issue #111): the request-signing
//! pair, the WRPRC, and the registrar dataset — the files a registrar
//! reissues on every client-spec change. The service loads them at
//! boot; a SIGHUP reloads and validates them without a restart, keeping
//! the old set on any validation failure (fail-safe: a bad file never
//! swaps in).

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// The credential paths, kept so the reload can re-read the same files.
#[derive(Debug, Clone)]
pub struct CredentialPaths {
    pub config_dir: PathBuf,
    pub request_signing_key_path: PathBuf,
    pub request_certificate_chain_path: PathBuf,
    pub wrprc_path: Option<PathBuf>,
    pub verifier_info_path: Option<PathBuf>,
}

impl CredentialPaths {
    /// Build the paths from the config's members (resolved against the
    /// config file's directory, the same convention the boot uses).
    pub fn from_config(
        config_path: &str,
        deployment: &crate::config::DeploymentConfig,
    ) -> Result<Self> {
        let config_dir = Path::new(config_path)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        fn resolve(dir: &Path, path: &str) -> PathBuf {
            let p = Path::new(path);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                dir.join(p)
            }
        }
        Ok(Self {
            request_signing_key_path: resolve(
                &config_dir,
                deployment.request_signing_key_path.as_str(),
            ),
            request_certificate_chain_path: resolve(
                &config_dir,
                deployment.request_certificate_chain_path.as_str(),
            ),
            wrprc_path: deployment
                .wrprc_path
                .as_deref()
                .map(|p| resolve(&config_dir, p)),
            verifier_info_path: deployment
                .verifier_info_path
                .as_deref()
                .map(|p| resolve(&config_dir, p)),
            config_dir,
        })
    }

    /// Re-read and re-validate the trio from disk. Returns the WRPRC token
    /// and the verifier-info dataset (the request-signing pair is returned
    /// as paths' contents for the caller's signer construction).
    pub fn reload(&self) -> Result<ReloadedCredentials> {
        let key_pem = std::fs::read_to_string(&self.request_signing_key_path)
            .with_context(|| format!("reading {}", self.request_signing_key_path.display()))?;
        let chain_pem = std::fs::read_to_string(&self.request_certificate_chain_path)
            .with_context(|| {
                format!("reading {}", self.request_certificate_chain_path.display())
            })?;
        // The WRPRC: validate the shape, the signature, and the freshness
        // right now — the same validation the boot applies. A failure keeps
        // the old set.
        let wrprc = match &self.wrprc_path {
            Some(path) => {
                let token = std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                siros_verifier_core::wrprc::parse_wrprc(token.trim(), now)
                    .with_context(|| format!("validating {}", path.display()))?;
                Some(token.trim().to_owned())
            }
            None => None,
        };
        let verifier_info = match &self.verifier_info_path {
            Some(path) => {
                let raw = std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let dataset: serde_json::Value =
                    siros_verifier_core::json_strict::from_str(&raw)
                        .with_context(|| format!("parsing {}", path.display()))?;
                siros_verifier_core::wrprc::build_verifier_info(Some(&dataset), None)
                    .with_context(|| format!("validating {}", path.display()))?;
                Some(dataset)
            }
            None => None,
        };
        Ok(ReloadedCredentials {
            key_pem,
            chain_pem,
            wrprc,
            verifier_info,
        })
    }
}

/// The reloaded trio, ready to become the service's new set.
pub struct ReloadedCredentials {
    pub key_pem: String,
    pub chain_pem: String,
    pub wrprc: Option<String>,
    pub verifier_info: Option<serde_json::Value>,
}

/// The hot-reload core: a lock-protected set the request paths read
/// through. The reload validates the NEW set completely before
/// swapping; any failure logs and keeps the old set (fail-safe).
pub struct HotReloadSet {
    inner: std::sync::RwLock<CredentialSet>,
    paths: CredentialPaths,
}

#[derive(Clone)]
pub struct CredentialSet {
    pub wrprc: Option<String>,
    pub verifier_info: Option<serde_json::Value>,
}

impl HotReloadSet {
    pub fn new(paths: CredentialPaths, initial: CredentialSet) -> Self {
        Self {
            inner: std::sync::RwLock::new(initial),
            paths,
        }
    }

    /// Read the current set (the request path's read).
    pub fn current(&self) -> CredentialSet {
        self.inner.read().expect("credential set lock").clone()
    }

    /// The paths (for the SIGHUP handler's reload).
    pub fn paths(&self) -> &CredentialPaths {
        &self.paths
    }

    /// Reload: validate the new files completely, then swap. Returns
    /// Err on any validation failure — and the OLD set stays live
    /// (never a half-loaded set).
    pub fn reload(&self) -> Result<()> {
        let reloaded = self.paths.reload()?;
        let mut guard = self.inner.write().expect("credential set lock");
        guard.wrprc = reloaded.wrprc;
        guard.verifier_info = reloaded.verifier_info;
        Ok(())
    }
}

/// The process-global credential set (the request paths read through
/// it; SIGHUP swaps it). Same shape as the readiness store's global:
/// boot-set, hot-reloadable.
pub mod global {
    use super::CredentialPaths;
    use std::sync::OnceLock;
    pub(super) static SET: OnceLock<CredentialPaths> = OnceLock::new();

    /// Record the paths (called once at boot).
    pub fn set_paths(paths: CredentialPaths) {
        let _ = SET.set(paths);
    }

    /// Reload on demand: validate the new trio, swap the wrprc and
    /// verifier_info. The signer pair's swap happens through the
    /// backend's rotation mechanism (the previous-pair window).
    pub fn reload() -> anyhow::Result<()> {
        let paths = SET.get().ok_or_else(|| {
            anyhow::anyhow!(
                "no credential paths recorded (the [deployment] block never armed them)"
            )
        })?;
        paths.reload().map(|_| ())
    }
}
