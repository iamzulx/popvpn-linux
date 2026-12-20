//! Cross-platform secure store compatible with DpapiSecretStore fallback format (spec §2.4).
//! File per key: <state_dir>/SecureStore/<sha256hex_lower(UTF8(key))>.dat
//! Blob: nonce(12) || tag(16) || ciphertext ; AES-256-GCM key = SHA256("PopVPN_CrossPlatform_Test_Seed_2026"), AAD empty.

use anyhow::{anyhow, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::crypto::{sha256_hex, store_decrypt, store_encrypt, store_fallback_key};

#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn default_dir() -> PathBuf {
        if let Ok(d) = std::env::var("POPVPN_STATE_DIR") {
            if !d.is_empty() {
                return PathBuf::from(d);
            }
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        if let Ok(x) = std::env::var("XDG_STATE_HOME") {
            if !x.is_empty() {
                return PathBuf::from(x).join("popvpn");
            }
        }
        PathBuf::from(home).join(".local").join("state").join("popvpn")
    }

    pub fn open_default() -> Result<Self> {
        Self::open(Self::default_dir())
    }

    pub fn open(dir: PathBuf) -> Result<Self> {
        let secure = dir.join("SecureStore");
        fs::create_dir_all(&secure)
            .with_context(|| format!("create store dir {}", secure.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&secure, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn secure_dir(&self) -> PathBuf {
        self.dir.join("SecureStore")
    }

    pub fn key_path(&self, key: &str) -> PathBuf {
        self.secure_dir()
            .join(format!("{}.dat", sha256_hex(key.as_bytes())))
    }

    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        let p = self.key_path(key);
        let blob = fs::read(&p).ok()?;
        let k = store_fallback_key();
        match store_decrypt(&k, &blob) {
            Ok(pt) => Some(pt),
            Err(e) => {
                eprintln!("[store] WARN: failed to decrypt {}: {}", key, e);
                None
            }
        }
    }

    pub fn get_string(&self, key: &str) -> Option<String> {
        self.get(key)
            .and_then(|b| String::from_utf8(b).ok())
    }

    pub fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        let p = self.key_path(key);
        let k = store_fallback_key();
        let blob = store_encrypt(&k, value)?;
        atomic_write_0600(&p, &blob)?;
        Ok(())
    }

    pub fn set_string(&self, key: &str, value: &str) -> Result<()> {
        self.set(key, value.as_bytes())
    }

    pub fn delete(&self, key: &str) -> Result<()> {
        let p = self.key_path(key);
        if p.exists() {
            fs::remove_file(&p).with_context(|| format!("remove store file {}", p.display()))?;
        }
        Ok(())
    }

    pub fn has(&self, key: &str) -> bool {
        self.key_path(key).exists()
    }

    /// NextNonce(): persisted monotonic int64 under `pop.request.nonce`.
    /// Serialized across processes/threads with an flock; atomic tmp+rename write (0600).
    /// Never resets to 0/1 when the existing blob is present but unreadable/corrupt.
    pub fn next_nonce(&self) -> Result<i64> {
        let _lock = FileLock::acquire(&self.secure_dir().join("pop.request.nonce.lock"))?;
        let cur = match self.get_string("pop.request.nonce") {
            Some(s) => match s.trim().parse::<i64>() {
                Ok(v) => v,
                Err(_) => {
                    return Err(anyhow!(
                        "nonce store value unreadable (corrupt int {:?}); refusing to reset",
                        s
                    ))
                }
            },
            None => {
                if self.has("pop.request.nonce") {
                    return Err(anyhow!(
                        "nonce store file exists but could not be decrypted; refusing to reset"
                    ));
                }
                0
            }
        };
        let next = cur.saturating_add(1);
        self.set_string("pop.request.nonce", &next.to_string())?;
        Ok(next)
    }

    /// DeviceIdentifier.GetOrCreate() (spec §3).
    pub fn get_or_create_device_id(&self) -> Result<String> {
        let stored = self.get_string("pop.device.id").filter(|s| !s.is_empty());
        // Linux derivation from /etc/machine-id using the Windows salt pattern.
        if let Ok(mid) = fs::read_to_string("/etc/machine-id") {
            let guid = mid.trim().to_lowercase();
            if !guid.is_empty() {
                let msg = format!("popvpn:win:v1:{}", guid);
                let hexh = sha256_hex(msg.as_bytes());
                let id = format!("win-{}", &hexh[..32]);
                if stored.as_deref() != Some(id.as_str()) {
                    self.set_string("pop.device.id", &id)?;
                }
                return Ok(id);
            }
        }
        if let Some(s) = stored {
            if s.len() >= 16 && s.len() <= 128 {
                return Ok(s);
            }
        }
        // Fallback: "win-" + 32 hex (Guid "N" style)
        use rand::RngCore;
        let mut b = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let id = format!("win-{}", hex::encode(b));
        self.set_string("pop.device.id", &id)?;
        Ok(id)
    }

    /// Mirrors PopAuthService.ClearLocalSession: token, account_number, refresh_token,
    /// account_secret, has_subscription.
    pub fn clear_session(&self) {
        for k in [
            "pop.auth.token",
            "pop.auth.account_number",
            "pop.auth.refresh_token",
            "pop.auth.account_secret",
            "pop.auth.has_subscription",
        ] {
            let _ = self.delete(k);
        }
    }


    pub fn require(&self, key: &str) -> Result<String> {
        self.get_string(key)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing store key {key}"))
    }
}

/// Atomic write: temp file created 0600 (from the start), then renamed into place.
fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("store");
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}",
        fname,
        std::process::id(),
        rand::random::<u64>()
    ));
    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("create temp store file {}", tmp.display()))?;
        f.write_all(data)
            .with_context(|| format!("write temp store file {}", tmp.display()))?;
        let _ = f.sync_all();
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
    }
    Ok(())
}

/// Advisory flock guard (released on drop/close).
struct FileLock {
    _file: fs::File,
}

impl FileLock {
    fn acquire(path: &Path) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("open lock file {}", path.display()))?;
        loop {
            let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if r == 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("flock {} failed: {}", path.display(), e));
        }
        Ok(Self { _file: file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
