//! Backups — encrypted copies of the store written outside the data directory.
//!
//! One code path serves `saffev backup`, the panel's **Back up** button
//! (`POST /api/backup`) and the optional schedule (`[backup] auto`).
//!
//! ## Chains: full, then incremental
//!
//! A **full** backup is a `VACUUM INTO` snapshot of the whole store. Each later
//! backup is **incremental**: a small database holding only what was added or
//! re-archived since the previous link (see [`Store::backup_delta_to`]), plus a
//! manifest naming that previous link. So backing up every hour costs roughly
//! one hour of new activity, not the whole archive again. After
//! `[backup] full_every` incremental links the next backup starts a fresh chain,
//! which bounds how much a restore replays and how much one damaged file costs.
//!
//! Every link is a sibling folder in the destination:
//!
//! ```text
//! Saffev-Backup-20261019-090000/        full    (saffev.db, manifest.json, …)
//! Saffev-Backup-20261019-100000-incr/   delta   (delta.db,  manifest.json, …)
//! Saffev-Backup-20261019-110000-incr/   delta   (parent = the folder above)
//! ```
//!
//! `saffev restore <any link>` walks the parents back to the full copy and
//! replays the chain into a new database ([`restore`]).
//!
//! ## Safety properties
//!
//! - **Atomic.** A link is built in a hidden `.<name>.partial` folder and only
//!   renamed into place once complete; a failure removes the partial folder, so
//!   a half-written backup never looks like a real one.
//! - **Never into thin air.** The destination must already exist. An unplugged
//!   drive's mount point is NOT recreated on the internal disk.
//! - **Same key.** Every file is SQLCipher-encrypted under the store's key,
//!   which stays in the OS keychain and is never written into the folder.
//! - **Nothing deleted by default.** Old chains are pruned only when
//!   `[backup] keep_chains` is set, and only folders carrying our manifest.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::config::{BackupDestination, Config};
use crate::store::{BackupCursor, RestoreStats, Store, WriteOp};
use crate::{Error, Result};

/// Every backup folder starts with this.
pub const DIR_PREFIX: &str = "Saffev-Backup-";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const FULL_DB_FILE: &str = "saffev.db";
pub const DELTA_DB_FILE: &str = "delta.db";
/// Manifest format version.
const FORMAT: u32 = 1;

/// Environment override for the macOS iCloud Drive root (for deterministic tests
/// on any OS/CI). When set and non-empty, Saffev treats this directory as the
/// iCloud Drive root and stores backups under `<root>/Saffev`.
pub const ICLOUD_DRIVE_ROOT_ENV: &str = "SAFFEV_ICLOUD_DRIVE_ROOT";
/// Dedicated subfolder created inside iCloud Drive once the root is confirmed.
pub const ICLOUD_SUBFOLDER: &str = "Saffev";
/// Relative path from `$HOME` to the standard macOS iCloud Drive root.
pub const ICLOUD_REL_PATH: &str = "Library/Mobile Documents/com~apple~CloudDocs";

/// Availability and paths for macOS iCloud Drive backup destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcloudStatus {
    pub available: bool,
    pub root_path: Option<PathBuf>,
    pub backup_dir: Option<PathBuf>,
    pub reason: Option<String>,
}

/// Active iCloud Drive root directory: `SAFFEV_ICLOUD_DRIVE_ROOT` when set and
/// non-empty, otherwise `~/Library/Mobile Documents/com~apple~CloudDocs` on
/// macOS, and `None` on other platforms.
pub fn icloud_drive_root() -> Option<PathBuf> {
    if let Some(raw) = std::env::var_os(ICLOUD_DRIVE_ROOT_ENV) {
        if !raw.is_empty() {
            return Some(PathBuf::from(raw));
        }
    }
    #[cfg(target_os = "macos")]
    {
        Some(crate::agents::home().join(ICLOUD_REL_PATH))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Dedicated iCloud Drive backup directory (`<iCloud Drive>/Saffev`).
pub fn icloud_backup_dir() -> PathBuf {
    icloud_drive_root()
        .unwrap_or_else(|| crate::agents::home().join(ICLOUD_REL_PATH))
        .join(ICLOUD_SUBFOLDER)
}

/// Probe whether iCloud Drive is available for backups.
pub fn icloud_status() -> IcloudStatus {
    let Some(root) = icloud_drive_root() else {
        return IcloudStatus {
            available: false,
            root_path: None,
            backup_dir: None,
            reason: None,
        };
    };
    let available = root.is_dir();
    let reason = (!available)
        .then(|| "Sign in to iCloud and enable iCloud Drive in System Settings".to_string());
    let backup_dir = Some(root.join(ICLOUD_SUBFOLDER));
    IcloudStatus {
        available,
        root_path: Some(root),
        backup_dir,
        reason,
    }
}

/// True when `path` lies inside the active iCloud Drive root (or references
/// macOS's `Library/Mobile Documents/com~apple~CloudDocs` path).
pub fn is_icloud_path(path: &Path) -> bool {
    let lossy = path.to_string_lossy();
    if lossy.contains(ICLOUD_REL_PATH)
        || lossy.contains("Library\\Mobile Documents\\com~apple~CloudDocs")
    {
        return true;
    }
    let Some(root) = icloud_drive_root() else {
        return false;
    };
    if path.starts_with(&root) {
        return true;
    }
    if let Ok(canon_root) = root.canonicalize() {
        if let Ok(canon_path) = path.canonicalize() {
            if canon_path.starts_with(&canon_root) {
                return true;
            }
        } else {
            // Path may not exist yet (e.g. `.../Saffev` before first backup);
            // check the nearest existing ancestor.
            let mut anc = path.parent();
            while let Some(a) = anc {
                if let Ok(canon_a) = a.canonicalize() {
                    return canon_a.starts_with(&canon_root);
                }
                anc = a.parent();
            }
        }
    }
    false
}

/// Translate `PermissionDenied` on macOS (or iCloud paths) into an actionable
/// TCC Files & Folders guidance error.
pub(crate) fn translate_permission_err(e: std::io::Error, path: &Path) -> Error {
    if e.kind() == std::io::ErrorKind::PermissionDenied
        && (cfg!(target_os = "macos") || is_icloud_path(path))
    {
        return Error::Store(format!(
            "macOS denied access to {} — grant permission in System Settings → Privacy & Security → Files & Folders → Saffev ({e})",
            path.display()
        ));
    }
    Error::Io(e)
}

/// Confirm the iCloud Drive root exists (never fabricating `com~apple~CloudDocs`
/// into thin air) and ensure the dedicated `Saffev` subfolder exists inside it.
pub fn ensure_icloud_backup_dir() -> Result<PathBuf> {
    let Some(root) = icloud_drive_root() else {
        return Err(Error::Store(
            "iCloud Drive is not available on this platform".into(),
        ));
    };
    match std::fs::metadata(&root) {
        Ok(meta) if meta.is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(translate_permission_err(e, &root));
        }
        _ => {
            return Err(Error::Store(format!(
                "iCloud Drive is not available at {} — sign in to iCloud and enable iCloud Drive in System Settings",
                root.display()
            )));
        }
    }
    let dir = root.join(ICLOUD_SUBFOLDER);
    if !dir.is_dir() {
        std::fs::create_dir_all(&dir).map_err(|e| translate_permission_err(e, &dir))?;
    }
    Ok(dir)
}

/// Given `/dir/file`, returns `/dir/.file.icloud` — the placeholder macOS
/// iCloud Drive leaves behind when Optimize Mac Storage evicts the file.
pub fn icloud_placeholder_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let lossy = name.to_string_lossy();
    if lossy.starts_with('.') && lossy.ends_with(".icloud") {
        return None;
    }
    let parent = path.parent()?;
    let mut placeholder = std::ffi::OsString::from(".");
    placeholder.push(name);
    placeholder.push(".icloud");
    Some(parent.join(placeholder))
}

/// True when `path` is absent locally but its iCloud Drive `.{name}.icloud`
/// eviction placeholder exists alongside it.
pub fn is_evicted_file(path: &Path) -> bool {
    !path.exists() && icloud_placeholder_path(path).is_some_and(|p| p.is_file())
}

/// Materialize an evicted iCloud Drive file via `brctl download` on macOS,
/// waiting briefly (~15s) for the file to appear on disk. Returns a clear,
/// actionable error if the file remains evicted (or on non-macOS).
pub fn materialize_icloud_file(path: &Path) -> Result<()> {
    if path.is_file() || !is_evicted_file(path) {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let started = std::process::Command::new("brctl")
            .arg("download")
            .arg(path)
            .output()
            .is_ok_and(|o| o.status.success());
        if started {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while std::time::Instant::now() < deadline {
                if path.is_file() {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        if path.is_file() {
            return Ok(());
        }
    }
    Err(Error::Store(format!(
        "{} is evicted in iCloud Drive (not downloaded to this Mac) — \
         open the backup folder in Finder to download it, then try again",
        path.display()
    )))
}

/// Settings keys (in the store) the Studio and panel read.
pub const KEY_LAST_TS: &str = "last_backup_ts";
pub const KEY_LAST_DIR: &str = "last_backup_dir";
pub const KEY_LAST_CURSOR: &str = "last_backup_cursor";
pub const KEY_LAST_ERROR: &str = "last_backup_error";
/// When the schedule last found nothing new to back up.
pub const KEY_LAST_CHECK_TS: &str = "last_backup_check_ts";

/// Scoped settings key for a specific backup destination (`<base_key>:export_dir`
/// or `<base_key>:icloud`), keeping independent incremental chains when switching
/// destinations.
pub fn dest_setting_key(base_key: &str, dest: BackupDestination) -> String {
    format!("{base_key}:{}", dest.as_str())
}

/// Recorded backup state for the currently active backup destination.
#[derive(Debug, Clone, Default)]
pub struct DestinationBackupState {
    pub last_ts: Option<i64>,
    pub last_dir: Option<String>,
    pub last_cursor: Option<BackupCursor>,
    pub last_check_ts: Option<i64>,
    pub last_error: Option<String>,
}

/// Read the backup state for `cfg`'s active destination (`export_dir` or `icloud`),
/// falling back cleanly to legacy unscoped keys only when they belong to the
/// active destination's base directory.
pub async fn destination_state(store: &Store, cfg: &Config) -> DestinationBackupState {
    let dest = cfg.backup.destination;
    let base = cfg.backup_base();

    let scoped_dir = store
        .get_setting(&dest_setting_key(KEY_LAST_DIR, dest))
        .await
        .ok()
        .flatten();
    let scoped_ts = store
        .get_setting(&dest_setting_key(KEY_LAST_TS, dest))
        .await
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok());
    let scoped_cursor = store
        .get_setting(&dest_setting_key(KEY_LAST_CURSOR, dest))
        .await
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str::<BackupCursor>(&v).ok());
    let scoped_check_ts = store
        .get_setting(&dest_setting_key(KEY_LAST_CHECK_TS, dest))
        .await
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok());
    let scoped_err_raw = store
        .get_setting(&dest_setting_key(KEY_LAST_ERROR, dest))
        .await
        .ok()
        .flatten();

    let dir_matches_base = |d: &str| {
        let p = Path::new(d);
        p.parent().is_some_and(|par| same_dir(par, &base))
            || (dest == BackupDestination::Icloud && is_icloud_path(p))
    };

    if let Some(dir) = scoped_dir {
        if dir_matches_base(&dir) {
            return DestinationBackupState {
                last_ts: scoped_ts,
                last_dir: Some(dir),
                last_cursor: scoped_cursor,
                last_check_ts: scoped_check_ts,
                last_error: scoped_err_raw.filter(|e| !e.is_empty()),
            };
        }
        return DestinationBackupState {
            last_error: scoped_err_raw.filter(|e| !e.is_empty()),
            ..Default::default()
        };
    }

    // Backwards compatibility for databases written before per-destination keys.
    let legacy_dir = store.get_setting(KEY_LAST_DIR).await.ok().flatten();
    if let Some(dir) = legacy_dir {
        if dir_matches_base(&dir) {
            let last_ts = store
                .get_setting(KEY_LAST_TS)
                .await
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i64>().ok());
            let last_cursor = store
                .get_setting(KEY_LAST_CURSOR)
                .await
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_str::<BackupCursor>(&v).ok());
            let last_check_ts = store
                .get_setting(KEY_LAST_CHECK_TS)
                .await
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i64>().ok());
            let last_error = match scoped_err_raw {
                Some(e) => (!e.is_empty()).then_some(e),
                None => store
                    .get_setting(KEY_LAST_ERROR)
                    .await
                    .ok()
                    .flatten()
                    .filter(|e| !e.is_empty()),
            };
            return DestinationBackupState {
                last_ts,
                last_dir: Some(dir),
                last_cursor,
                last_check_ts,
                last_error,
            };
        }
    }

    let last_error = match scoped_err_raw {
        Some(e) => (!e.is_empty()).then_some(e),
        None if dest == BackupDestination::ExportDir => store
            .get_setting(KEY_LAST_ERROR)
            .await
            .ok()
            .flatten()
            .filter(|e| !e.is_empty()),
        None => None,
    };
    DestinationBackupState {
        last_error,
        ..Default::default()
    }
}

fn resolve_dest_scope(
    cfg: &Config,
    out: Option<&Path>,
    base: &Path,
) -> Option<BackupDestination> {
    if out.is_none() {
        return Some(cfg.backup.destination);
    }
    if is_icloud_path(base) {
        return Some(BackupDestination::Icloud);
    }
    if same_dir(base, &cfg.export_base()) {
        return Some(BackupDestination::ExportDir);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Full,
    Incremental,
}

/// `manifest.json` in every backup folder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub format: u32,
    pub kind: Kind,
    pub created_ms: i64,
    pub saffev_version: String,
    /// Schema `user_version` of the database file(s). A chain never mixes
    /// schemas: an upgrade starts a new chain.
    pub schema: u32,
    /// What this link covers up to; the next incremental starts here.
    pub cursor: BackupCursor,
    /// The previous link's folder name (a sibling). `None` for a full backup.
    pub parent: Option<String>,
    /// Links since the full backup: 0 for full, 1 for the first incremental…
    pub depth: u32,
    /// The database file in this folder.
    pub db_file: String,
    pub db_bytes: u64,
}

/// What the caller wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Incremental when a usable chain exists, else full.
    Auto,
    /// Always start a new chain.
    Full,
}

/// What happened.
#[derive(Debug, Clone)]
pub enum Outcome {
    Written {
        dir: PathBuf,
        manifest: Manifest,
        /// Older chain folders removed under `keep_chains`.
        pruned: Vec<PathBuf>,
    },
    /// Nothing changed since the last backup, which is still current.
    Unchanged { dir: PathBuf },
}

impl Outcome {
    pub fn dir(&self) -> &Path {
        match self {
            Outcome::Written { dir, .. } | Outcome::Unchanged { dir } => dir,
        }
    }
}

/// One backup at a time per process (the button, the schedule and the API can
/// otherwise race). Separate processes stay safe: folder names are reserved
/// with an exclusive `create_dir`.
static RUNNING: AtomicBool = AtomicBool::new(false);

struct RunGuard;

impl RunGuard {
    fn acquire() -> Result<Self> {
        if RUNNING.swap(true, Ordering::AcqRel) {
            return Err(Error::Store("a backup is already running".into()));
        }
        Ok(RunGuard)
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

/// Backups are one-at-a-time per process, so every test that runs one (here
/// and in the Studio API tests) takes turns on this.
#[cfg(test)]
pub(crate) static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// RAII guard for overriding `SAFFEV_ICLOUD_DRIVE_ROOT` in tests.
/// Callers must hold [`TEST_SERIAL`] while this guard is alive.
#[cfg(test)]
pub(crate) struct IcloudEnvGuard {
    prev: Option<std::ffi::OsString>,
}

#[cfg(test)]
impl IcloudEnvGuard {
    pub(crate) fn set(path: &Path) -> Self {
        let prev = std::env::var_os(ICLOUD_DRIVE_ROOT_ENV);
        std::env::set_var(ICLOUD_DRIVE_ROOT_ENV, path);
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for IcloudEnvGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(ICLOUD_DRIVE_ROOT_ENV, v),
            None => std::env::remove_var(ICLOUD_DRIVE_ROOT_ENV),
        }
    }
}

/// Is a backup running in this process right now?
pub fn is_running() -> bool {
    RUNNING.load(Ordering::Acquire)
}

/// Back up the store into `out` (default: the configured backup destination).
///
/// Records the result in the store's settings (`last_backup_*` plus per-destination
/// scoped keys) so the Studio and panel can say "backed up · 3h ago" and offer
/// another backup only when something changed. A failure is recorded as
/// `last_backup_error`.
pub async fn run(
    store: &Store,
    cfg: &Config,
    out: Option<PathBuf>,
    req: Request,
) -> Result<Outcome> {
    let _guard = RunGuard::acquire()?;
    let base = out.clone().unwrap_or_else(|| cfg.backup_base());
    let dest_scope = resolve_dest_scope(cfg, out.as_deref(), &base);
    let result = run_locked(store, cfg, out, base, dest_scope, req).await;
    match &result {
        Ok(_) => {
            store.enqueue(WriteOp::Setting {
                key: KEY_LAST_ERROR.into(),
                value: String::new(),
            });
            if let Some(d) = dest_scope {
                store.enqueue(WriteOp::Setting {
                    key: dest_setting_key(KEY_LAST_ERROR, d),
                    value: String::new(),
                });
            }
        }
        Err(e) => {
            let msg = e.to_string();
            store.enqueue(WriteOp::Setting {
                key: KEY_LAST_ERROR.into(),
                value: msg.clone(),
            });
            if let Some(d) = dest_scope {
                store.enqueue(WriteOp::Setting {
                    key: dest_setting_key(KEY_LAST_ERROR, d),
                    value: msg,
                });
            }
        }
    }
    let _ = store.flush().await;
    result
}

async fn run_locked(
    store: &Store,
    cfg: &Config,
    out: Option<PathBuf>,
    base: PathBuf,
    dest_scope: Option<BackupDestination>,
    req: Request,
) -> Result<Outcome> {
    let use_icloud_dest = out.is_none() && cfg.backup.destination == BackupDestination::Icloud;
    let current_schema = crate::store::schema::target_version();
    let last_dir = match req {
        Request::Full => None,
        Request::Auto => {
            let scoped = match dest_scope {
                Some(d) => store
                    .get_setting(&dest_setting_key(KEY_LAST_DIR, d))
                    .await
                    .ok()
                    .flatten(),
                None => None,
            };
            match scoped {
                Some(d) => Some(d),
                None => store.get_setting(KEY_LAST_DIR).await.ok().flatten(),
            }
        }
    };
    let full_every = cfg.backup.full_every;

    // Destination mount checks and chain validation can hit slow USB/SMB/NAS
    // or iCloud Drive volumes; keep all synchronous filesystem I/O off the Tokio
    // worker pool.
    let base_for_check = base.clone();
    let mut previous = tokio::task::spawn_blocking(move || -> Result<Option<(PathBuf, Manifest)>> {
        if use_icloud_dest {
            ensure_icloud_backup_dir()?;
        } else if !base_for_check.is_dir() {
            return Err(Error::Store(format!(
                "the backup destination {} is not available (a missing folder or an unplugged drive) — \
                 nothing was written",
                base_for_check.display()
            )));
        }
        Ok(last_dir
            .map(PathBuf::from)
            .and_then(|d| usable_parent(&d, &base_for_check, current_schema, full_every)))
    })
    .await
    .map_err(|e| Error::Store(format!("backup precheck task failed: {e}")))??;

    if let Some((dir, m)) = &previous {
        let cur = store.backup_cursor().await?;
        if cur == m.cursor {
            let now = now_ms();
            store.enqueue(WriteOp::Setting {
                key: KEY_LAST_CHECK_TS.into(),
                value: now.to_string(),
            });
            if let Some(d) = dest_scope {
                store.enqueue(WriteOp::Setting {
                    key: dest_setting_key(KEY_LAST_CHECK_TS, d),
                    value: now.to_string(),
                });
            }
            return Ok(Outcome::Unchanged { dir: dir.clone() });
        }
        // If retention emptied a table and SQLite reset MAX(rowid), an
        // incremental delta would miss new rows or recycle IDs; start fresh.
        if cur.regressed_from(&m.cursor) {
            previous = None;
        }
    }

    let now = time::OffsetDateTime::now_utc();
    let stamp = format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let kind = if previous.is_some() {
        Kind::Incremental
    } else {
        Kind::Full
    };
    let name = match kind {
        Kind::Full => format!("{DIR_PREFIX}{stamp}"),
        Kind::Incremental => format!("{DIR_PREFIX}{stamp}-incr"),
    };
    let base_for_reserve = base.clone();
    let (staging, final_dir) =
        tokio::task::spawn_blocking(move || reserve(&base_for_reserve, &name))
            .await
            .map_err(|e| Error::Store(format!("backup reserve task failed: {e}")))??;

    let built = build_link(
        store,
        cfg,
        &staging,
        kind,
        previous.as_ref().map(|(d, m)| (d.as_path(), m)),
    )
    .await;
    let manifest = match built {
        Ok(m) => m,
        Err(e) => {
            let staging_cleanup = staging.clone();
            let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(&staging_cleanup))
                .await;
            return Err(e);
        }
    };

    let staging_for_rename = staging.clone();
    let final_for_rename = final_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Err(e) = std::fs::rename(&staging_for_rename, &final_for_rename) {
            let _ = std::fs::remove_dir_all(&staging_for_rename);
            return Err(translate_permission_err(e, &final_for_rename));
        }
        Ok(())
    })
    .await
    .map_err(|e| Error::Store(format!("backup finalize task failed: {e}")))??;

    let created_str = manifest.created_ms.to_string();
    let final_dir_str = final_dir.to_string_lossy().to_string();
    let cursor_str = serde_json::to_string(&manifest.cursor).unwrap_or_default();

    store.enqueue(WriteOp::Setting {
        key: KEY_LAST_TS.into(),
        value: created_str.clone(),
    });
    store.enqueue(WriteOp::Setting {
        key: KEY_LAST_DIR.into(),
        value: final_dir_str.clone(),
    });
    store.enqueue(WriteOp::Setting {
        key: KEY_LAST_CURSOR.into(),
        value: cursor_str.clone(),
    });
    if let Some(d) = dest_scope {
        store.enqueue(WriteOp::Setting {
            key: dest_setting_key(KEY_LAST_TS, d),
            value: created_str,
        });
        store.enqueue(WriteOp::Setting {
            key: dest_setting_key(KEY_LAST_DIR, d),
            value: final_dir_str,
        });
        store.enqueue(WriteOp::Setting {
            key: dest_setting_key(KEY_LAST_CURSOR, d),
            value: cursor_str,
        });
    }

    let pruned = if manifest.kind == Kind::Full && cfg.backup.keep_chains > 0 {
        let keep = cfg.backup.keep_chains as usize;
        let base_for_prune = base.clone();
        let final_for_prune = final_dir.clone();
        tokio::task::spawn_blocking(move || prune(&base_for_prune, keep, &final_for_prune))
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok(Outcome::Written {
        dir: final_dir,
        manifest,
        pruned,
    })
}

/// Write one link's files into `staging` and return its manifest.
async fn build_link(
    store: &Store,
    cfg: &Config,
    staging: &Path,
    kind: Kind,
    previous: Option<(&Path, &Manifest)>,
) -> Result<Manifest> {
    let (db_file, (schema, cursor), parent, depth) = match (kind, previous) {
        (Kind::Incremental, Some((pdir, pm))) => (
            DELTA_DB_FILE,
            store
                .backup_delta_to(staging.join(DELTA_DB_FILE), pm.cursor)
                .await?,
            pdir.file_name().map(|n| n.to_string_lossy().to_string()),
            pm.depth + 1,
        ),
        _ => (
            FULL_DB_FILE,
            store.backup_full_to(staging.join(FULL_DB_FILE)).await?,
            None,
            0,
        ),
    };

    let staging_owned = staging.to_path_buf();
    let cfg_path = cfg.active_config_path();
    let cfg_data_dir = cfg.data_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<Manifest> {
        let db_bytes = std::fs::metadata(staging_owned.join(db_file))
            .map(|m| m.len())
            .unwrap_or(0);
        let cfg_copied = std::fs::copy(&cfg_path, staging_owned.join("saffev.toml")).is_ok();

        let manifest = Manifest {
            format: FORMAT,
            kind: if parent.is_some() {
                Kind::Incremental
            } else {
                Kind::Full
            },
            created_ms: now_ms(),
            saffev_version: env!("CARGO_PKG_VERSION").to_string(),
            schema,
            cursor,
            parent,
            depth,
            db_file: db_file.to_string(),
            db_bytes,
        };
        let json =
            serde_json::to_vec_pretty(&manifest).map_err(|e| Error::Store(e.to_string()))?;
        let manifest_path = staging_owned.join(MANIFEST_FILE);
        std::fs::write(&manifest_path, json)
            .map_err(|e| translate_permission_err(e, &manifest_path))?;
        let is_icloud = is_icloud_path(&staging_owned);
        let readme_path = staging_owned.join("README.md");
        std::fs::write(
            &readme_path,
            readme(&manifest, cfg_copied, &cfg_data_dir, is_icloud),
        )
        .map_err(|e| translate_permission_err(e, &readme_path))?;
        Ok(manifest)
    })
    .await
    .map_err(|e| Error::Store(format!("backup write task failed: {e}")))?
}

/// Reserve a unique folder name: returns `(staging, final)`. The staging
/// folder is created exclusively, so two concurrent backups never share one.
/// When writing into iCloud Drive, uses a `.nosync` suffix so macOS `bird` /
/// File Provider skips half-written SQLCipher files until the atomic rename.
fn reserve(base: &Path, name: &str) -> Result<(PathBuf, PathBuf)> {
    let icloud = is_icloud_path(base);
    for n in 1..1000 {
        let candidate = if n == 1 {
            name.to_string()
        } else {
            format!("{name}-{n}")
        };
        let final_dir = base.join(&candidate);
        if final_dir.exists() || is_evicted_file(&final_dir) {
            continue;
        }
        let staging_name = if icloud {
            format!(".{candidate}.partial.nosync")
        } else {
            format!(".{candidate}.partial")
        };
        let staging = base.join(staging_name);
        match std::fs::create_dir(&staging) {
            Ok(()) => return Ok((staging, final_dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(translate_permission_err(e, &staging)),
        }
    }
    Err(Error::Store(format!(
        "could not find a free backup folder name in {}",
        base.display()
    )))
}

/// Read a folder's manifest, if it has one.
pub fn read_manifest(dir: &Path) -> Option<Manifest> {
    let bytes = std::fs::read(dir.join(MANIFEST_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Read a folder's manifest, materializing it first if evicted in iCloud Drive.
fn read_manifest_materializing(dir: &Path) -> Result<Option<Manifest>> {
    let mf = dir.join(MANIFEST_FILE);
    if is_evicted_file(&mf) {
        materialize_icloud_file(&mf)?;
    }
    Ok(read_manifest(dir))
}

/// The previous backup, if a new incremental link can build on it: it lives
/// in `base`, its chain is complete (accepting evicted `.icloud` ancestor DB
/// placeholders without force-downloading them), its schema matches this binary,
/// and the chain has room for another link.
fn usable_parent(
    dir: &Path,
    base: &Path,
    schema: u32,
    full_every: u32,
) -> Option<(PathBuf, Manifest)> {
    if !same_dir(dir.parent()?, base) {
        return None;
    }
    let m = read_manifest_materializing(dir).ok()??;
    if m.schema != schema || m.depth >= full_every {
        return None;
    }
    walk_chain(dir, false).ok()?;
    Some((dir.to_path_buf(), m))
}

fn same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Reject any manifest path field (`db_file` or `parent`) that is not a single
/// normal filename component — preventing `../` or absolute-path traversal.
fn validate_single_component(name: &str, label: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return Err(Error::Store(format!(
            "invalid {label} in backup manifest: {name:?}"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => Err(Error::Store(format!(
            "invalid {label} in backup manifest: {name:?}"
        ))),
    }
}

/// The files to replay for the backup in `dir`: the full copy, then every
/// delta after it, oldest first. A folder without a manifest is a backup from
/// before chains existed — a plain full copy.
///
/// Materializes any evicted iCloud Drive `manifest.json` or database files
/// before returning (or fails cleanly with an explicit iCloud eviction error).
pub fn resolve_chain(dir: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    walk_chain(dir, true)
}

fn walk_chain(dir: &Path, materialize_dbs: bool) -> Result<(PathBuf, Vec<PathBuf>)> {
    const MAX_CHAIN_DEPTH: usize = 1024;
    let Some(mut m) = read_manifest_materializing(dir)? else {
        let db = dir.join(FULL_DB_FILE);
        if materialize_dbs && is_evicted_file(&db) {
            materialize_icloud_file(&db)?;
        }
        if db.is_file() || (!materialize_dbs && is_evicted_file(&db)) {
            return Ok((db, Vec::new()));
        }
        return Err(Error::Store(format!(
            "{} is not a Saffev backup (no manifest.json or saffev.db)",
            dir.display()
        )));
    };
    let schema = m.schema;
    let mut cur = dir.to_path_buf();
    let mut deltas = Vec::new();
    let mut visited = std::collections::HashSet::new();
    loop {
        if deltas.len() >= MAX_CHAIN_DEPTH {
            return Err(Error::Store("backup chain exceeds maximum depth".into()));
        }
        let canon = cur.canonicalize().unwrap_or_else(|_| cur.clone());
        if !visited.insert(canon) {
            return Err(Error::Store(format!(
                "backup chain contains a cycle at {}",
                cur.display()
            )));
        }
        validate_single_component(&m.db_file, "db_file")?;
        let db = cur.join(&m.db_file);
        if materialize_dbs {
            if is_evicted_file(&db) {
                materialize_icloud_file(&db)?;
            }
            if !db.is_file() {
                return Err(Error::Store(format!(
                    "{} is missing from the backup chain",
                    db.display()
                )));
            }
        } else if !db.is_file() && !is_evicted_file(&db) {
            return Err(Error::Store(format!(
                "{} is missing from the backup chain",
                db.display()
            )));
        }
        if m.schema != schema {
            return Err(Error::Store(format!(
                "{} has schema v{} but the chain is v{schema}",
                cur.display(),
                m.schema
            )));
        }
        match (m.kind, m.parent.clone()) {
            (Kind::Full, _) => {
                deltas.reverse();
                return Ok((db, deltas));
            }
            (Kind::Incremental, Some(parent)) => {
                validate_single_component(&parent, "parent")?;
                let depth = m.depth;
                deltas.push(db);
                let parent_dir = cur
                    .parent()
                    .map(|p| p.join(&parent))
                    .ok_or_else(|| Error::Store("backup folder has no parent".into()))?;
                m = read_manifest_materializing(&parent_dir)?.ok_or_else(|| {
                    Error::Store(format!(
                        "{} (needed by {}) is missing or unreadable",
                        parent_dir.display(),
                        cur.display()
                    ))
                })?;
                if m.depth.checked_add(1) != Some(depth) {
                    return Err(Error::Store(format!(
                        "the backup chain at {} is out of order",
                        parent_dir.display()
                    )));
                }
                cur = parent_dir;
            }
            (Kind::Incremental, None) => {
                return Err(Error::Store(format!(
                    "{} is incremental but names no parent",
                    cur.display()
                )))
            }
        }
    }
}

/// Rebuild a database at `target` from the backup in `dir` (any link of a
/// chain). See [`crate::store::restore_backup_chain`].
pub fn restore(dir: &Path, target: &Path) -> Result<RestoreStats> {
    let (full, deltas) = resolve_chain(dir)?;
    crate::store::restore_backup_chain(&full, &deltas, target)
}

/// Delete chains older than the newest `keep`, never touching `current`'s
/// chain or any folder without our manifest. Returns what was removed.
fn prune(base: &Path, keep: usize, current: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    // (folder, manifest) for every backup folder of ours.
    let mut links: Vec<(PathBuf, Manifest)> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .map(|n| n.to_string_lossy().starts_with(DIR_PREFIX))
                    .unwrap_or(false)
        })
        .filter_map(|p| read_manifest(&p).map(|m| (p, m)))
        .collect();
    // Group each link under its chain's full backup (without force-downloading
    // evicted iCloud files just to prune old chains).
    let root_of = |dir: &Path| -> Option<PathBuf> {
        let (full, _) = walk_chain(dir, false).ok()?;
        full.parent().map(Path::to_path_buf)
    };
    let mut roots: Vec<(PathBuf, i64)> = links
        .iter()
        .filter(|(_, m)| m.kind == Kind::Full)
        .map(|(p, m)| (p.clone(), m.created_ms))
        .collect();
    let current_root = root_of(current);
    // Newest first, with the chain just written always counted first.
    roots.sort_by(|a, b| {
        let cur = |p: &PathBuf| current_root.as_ref() == Some(p);
        cur(&b.0).cmp(&cur(&a.0)).then(b.1.cmp(&a.1))
    });
    let keep_roots: Vec<PathBuf> = roots
        .iter()
        .take(keep.max(1))
        .map(|(p, _)| p.clone())
        .collect();
    let mut removed = Vec::new();
    links.sort_by_key(|l| std::cmp::Reverse(l.1.depth)); // children before parents
    for (dir, _) in &links {
        let Some(root) = root_of(dir) else { continue };
        if keep_roots.contains(&root) || current_root.as_ref() == Some(&root) {
            continue;
        }
        if std::fs::remove_dir_all(dir).is_ok() {
            removed.push(dir.clone());
        }
    }
    removed
}

fn readme(m: &Manifest, cfg_copied: bool, data_dir: &Path, is_icloud: bool) -> String {
    let created = time::OffsetDateTime::from_unix_timestamp(m.created_ms / 1000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default();
    let what = match m.kind {
        Kind::Full => format!(
            "- `{FULL_DB_FILE}` — a complete, consistent snapshot of the store (proxy\n\
             \x20 history, findings, preserved sessions, integrity chain).\n"
        ),
        Kind::Incremental => format!(
            "- `{DELTA_DB_FILE}` — an INCREMENTAL backup: only what changed since\n\
             \x20 `{}` (link {} of its chain). On its own it is not a\n\
             \x20 complete store — keep every folder of the chain together.\n",
            m.parent.as_deref().unwrap_or("?"),
            m.depth
        ),
    };
    let config_line = if cfg_copied {
        "- `saffev.toml` — the config file at backup time.\n"
    } else {
        "- (no config file existed at backup time — defaults were in use)\n"
    };
    let icloud_section = if is_icloud {
        "\n## iCloud Drive sync\n\n\
         This folder syncs automatically via iCloud Drive. Every database file is\n\
         SQLCipher-encrypted locally before iCloud uploads it — iCloud only stores\n\
         ciphertext.\n\n\
         Your encryption key stays in this Mac's Keychain and is NOT synced here.\n\
         Save a copy before you need to restore on another Mac:\n\n\
         \x20 `security find-generic-password -s saffev -a db-key -w`\n\n\
         If macOS offloads older files (Optimize Mac Storage), download this folder\n\
         in Finder before running `saffev restore`.\n"
    } else {
        ""
    };
    format!(
        "# Saffev backup — {created}\n\n\
         Created by Saffev v{version}, schema v{schema}. Contents:\n\n\
         {what}\
         - `manifest.json` — what this folder covers and which folder came before it.\n\
         {config_line}\n\
         Every database file here is SQLCipher-encrypted with the SAME key as the\n\
         source machine, and is useless without it.\n\
         {icloud_section}\n\
         ## The key — read this before you need it\n\n\
         The database key is deliberately NOT in this folder (a backup that\n\
         carries its own key is not encrypted in any meaningful sense). To\n\
         restore on another machine, bring the key yourself:\n\n\
         - macOS (on the source machine):\n\
         \x20 `security find-generic-password -s saffev -a db-key -w`\n\
         - Linux: the secret service entry with service `saffev`, user `db-key`\n\
         \x20 (e.g. `secret-tool lookup service saffev username db-key`).\n\
         - If you run Saffev with the `SAFFEV_DB_KEY` environment variable set,\n\
         \x20 that value IS the key.\n\n\
         ## Restore\n\n\
         1. Install Saffev on the new machine — but do NOT start it yet: a\n\
         \x20  first start would mint a fresh key that cannot open these files.\n\
         2. Put the key where Saffev looks: add it to the OS keychain (macOS:\n\
         \x20  `security add-generic-password -s saffev -a db-key -w '<key>'`)\n\
         \x20  or export `SAFFEV_DB_KEY` for every start.\n\
         3. Run `saffev restore \"<this folder>\"`. It replays the chain (the\n\
         \x20  full copy, then each incremental folder after it) into a new\n\
         \x20  database in the data directory ({data_dir}). Copy `saffev.toml`\n\
         \x20  into place too if you want the old settings.\n\
         4. `saffev start` — History, Agents, and the archive are exactly as\n\
         \x20  they were at the time of this backup.\n",
        version = m.saffev_version,
        schema = m.schema,
        data_dir = data_dir.display(),
    )
}

fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// Is an automatic backup due? `last_ms` is the newer of the last backup and
/// the last "nothing changed" check.
pub fn due(cfg: &Config, last_ms: Option<i64>, now_ms: i64) -> bool {
    if !cfg.backup.auto {
        return false;
    }
    let period = i64::from(cfg.backup.interval_hours.max(1)) * 3_600_000;
    match last_ms {
        None => true,
        Some(t) => now_ms.saturating_sub(t) >= period,
    }
}

#[cfg(test)]
// Tests take turns on TEST_SERIAL across awaits on purpose (one backup at a
// time per process); each test has its own runtime, so nothing deadlocks.
#[allow(clippy::await_holding_lock)]
mod tests {
    use super::*;
    use crate::store::{
        ArchivedMessage, ArchivedSession, RequestMeta, SourceConfidence, TokenSource,
    };

    use super::TEST_SERIAL as SERIAL;

    fn ensure_key() {
        if std::env::var(crate::store::keys::DB_KEY_ENV)
            .map(|v| v.is_empty())
            .unwrap_or(true)
        {
            std::env::set_var(
                crate::store::keys::DB_KEY_ENV,
                "test-db-key-0123456789abcdef",
            );
        }
    }

    struct Fixture {
        root: PathBuf,
        store: Store,
        cfg: Config,
        dest: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    async fn fixture() -> Fixture {
        ensure_key();
        let root =
            std::env::temp_dir().join(format!("saffev-backup-test-{}", uuid::Uuid::new_v4()));
        let data = root.join("data");
        let dest = root.join("dest");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        let cfg = Config {
            data_dir: data.clone(),
            export_dir: Some(dest.clone()),
            ..Config::default()
        };
        let store = Store::open(&data.join("saffev.db")).await.unwrap();
        Fixture {
            root,
            store,
            cfg,
            dest,
        }
    }

    fn session(id: &str, bodies: &[&str]) -> ArchivedSession {
        ArchivedSession {
            id: id.into(),
            tool: "claude_code".into(),
            source_id: id.into(),
            title: Some(format!("title {id}")),
            project: Some("/proj".into()),
            git_branch: None,
            model: None,
            started_ts: 1000,
            updated_ts: 2000 + bodies.len() as i64,
            message_count: bodies.len() as u32,
            tool_call_count: 0,
            input_tokens: 0,
            output_tokens: 0,
            cache_tokens: 0,
            source_path: None,
            content_hash: format!("h{}", bodies.len()),
            archived_ts: 3000,
            source_deleted: false,
            messages: bodies
                .iter()
                .map(|b| ArchivedMessage {
                    role: "user".into(),
                    kind: "text".into(),
                    content: (*b).into(),
                    ts: Some(1000),
                    tool_name: None,
                })
                .collect(),
        }
    }

    fn request(id: &str, ts: i64) -> RequestMeta {
        RequestMeta {
            id: id.into(),
            ts,
            source_app: Some("app".into()),
            source_confidence: SourceConfidence::Pid,
            engine: "ollama".into(),
            model: Some("llama3".into()),
            endpoint: "/api/chat".into(),
            stream: false,
            input_tokens: None,
            input_tokens_src: TokenSource::Estimated,
            latency_ms: Some(5),
            request_hash: String::new(),
            req_bytes: None,
            user_agent: None,
            content_type: None,
            temperature: None,
            top_p: None,
            max_tokens: None,
            msg_count: None,
            has_system: None,
            tool_count: None,
        }
    }

    fn written(o: Outcome) -> (PathBuf, Manifest) {
        match o {
            Outcome::Written { dir, manifest, .. } => (dir, manifest),
            Outcome::Unchanged { dir } => {
                panic!("expected a new backup, got unchanged {}", dir.display())
            }
        }
    }

    #[tokio::test]
    async fn full_then_incremental_then_restore_round_trips() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture().await;
        f.store.enqueue(WriteOp::ArchiveSession(Box::new(session(
            "a",
            &["alpha one", "alpha two"],
        ))));
        f.store.enqueue(WriteOp::Request(request("r1", 1_000)));
        f.store.flush().await.unwrap();

        let (full_dir, full) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(full.kind, Kind::Full);
        assert_eq!(full.depth, 0);
        assert!(full_dir.join(FULL_DB_FILE).is_file());
        assert!(full_dir.join("README.md").is_file());

        // Nothing new: the last backup is still current, no folder is written.
        let again = run(&f.store, &f.cfg, None, Request::Auto).await.unwrap();
        assert!(matches!(again, Outcome::Unchanged { ref dir } if *dir == full_dir));

        // New activity: a growing session, a new one, a new proxy request.
        f.store.enqueue(WriteOp::ArchiveSession(Box::new(session(
            "a",
            &["alpha one", "alpha two", "alpha three"],
        ))));
        f.store.enqueue(WriteOp::ArchiveSession(Box::new(session(
            "b",
            &["bravo zebracorn"],
        ))));
        f.store.enqueue(WriteOp::Request(request("r2", 2_000)));
        f.store.flush().await.unwrap();

        let (incr_dir, incr) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(incr.kind, Kind::Incremental);
        assert_eq!(incr.depth, 1);
        assert_eq!(
            incr.parent.as_deref(),
            full_dir.file_name().and_then(|n| n.to_str())
        );
        assert!(incr_dir.join(DELTA_DB_FILE).is_file());
        assert!(
            !incr_dir.join(FULL_DB_FILE).exists(),
            "an incremental link carries only the delta"
        );
        assert_ne!(incr.cursor, full.cursor);

        // Restoring the newest link replays full + delta.
        let target = f.root.join("restored").join("saffev.db");
        let stats = restore(&incr_dir, &target).unwrap();
        assert_eq!(stats.deltas_applied, 1);
        let restored = Store::open(&target).await.unwrap();
        let a = restored
            .archived_detail("a")
            .await
            .unwrap()
            .expect("a restored");
        assert_eq!(a.messages.len(), 3);
        assert_eq!(a.messages[2].content, "alpha three");
        assert!(restored.archived_detail("b").await.unwrap().is_some());
        let ids = restored.archived_ids().await.unwrap();
        assert_eq!(ids.len(), 2);
        let hist = restored
            .history(crate::store::HistoryQuery::default())
            .await
            .unwrap();
        let mut req_ids: Vec<String> = hist.iter().map(|h| h.request.id.clone()).collect();
        req_ids.sort();
        assert_eq!(req_ids, vec!["r1".to_string(), "r2".to_string()]);
        assert!(
            restored.verify_archive().await.unwrap().intact,
            "the chain survives a restore"
        );
        let hits = restored.search_archive("zebracorn", 10).await.unwrap();
        assert_eq!(
            hits.len(),
            1,
            "full-text search is rebuilt for restored messages"
        );

        // Restoring the full link alone gives the earlier state.
        let early = f.root.join("early.db");
        restore(&full_dir, &early).unwrap();
        let early = Store::open(&early).await.unwrap();
        assert_eq!(
            early
                .archived_detail("a")
                .await
                .unwrap()
                .unwrap()
                .messages
                .len(),
            2
        );
        assert!(early.archived_detail("b").await.unwrap().is_none());

        // Never overwrites.
        assert!(restore(&incr_dir, &target).is_err());
        // The settings say where the latest backup is.
        assert_eq!(
            f.store
                .get_setting(KEY_LAST_DIR)
                .await
                .unwrap()
                .map(PathBuf::from),
            Some(incr_dir)
        );
    }

    #[tokio::test]
    async fn missing_destination_writes_nothing_and_records_the_error() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture().await;
        let gone = f.root.join("unplugged-drive");
        let err = run(&f.store, &f.cfg, Some(gone.clone()), Request::Auto)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not available"), "{err}");
        assert!(
            !gone.exists(),
            "an unplugged drive's path must not be recreated"
        );
        let recorded = f
            .store
            .get_setting(KEY_LAST_ERROR)
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(recorded.contains("not available"));
    }

    #[tokio::test]
    async fn full_every_starts_a_new_chain_and_keep_chains_prunes_old_ones() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = fixture().await;
        f.cfg.backup.full_every = 1;
        f.cfg.backup.keep_chains = 1;
        // Not ours: must survive any pruning.
        let stranger = f.dest.join(format!("{DIR_PREFIX}handmade"));
        std::fs::create_dir_all(&stranger).unwrap();

        let mut dirs = Vec::new();
        for i in 0..3 {
            f.store
                .enqueue(WriteOp::Request(request(&format!("r{i}"), 1_000 + i)));
            f.store.flush().await.unwrap();
            let (dir, m) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
            dirs.push((dir, m.kind));
        }
        assert_eq!(
            dirs.iter().map(|(_, k)| *k).collect::<Vec<_>>(),
            vec![Kind::Full, Kind::Incremental, Kind::Full],
            "one incremental link per chain, then a fresh full copy"
        );
        assert!(
            !dirs[0].0.exists() && !dirs[1].0.exists(),
            "the older chain was pruned"
        );
        assert!(dirs[2].0.exists(), "the current chain is kept");
        assert!(
            stranger.exists(),
            "folders without our manifest are never deleted"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&f.dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
            .collect();
        assert!(leftovers.is_empty(), "no staging folders left behind");
    }

    #[tokio::test]
    async fn explicit_full_and_same_second_names_never_collide() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture().await;
        let (a, _) = written(run(&f.store, &f.cfg, None, Request::Full).await.unwrap());
        let (b, mb) = written(run(&f.store, &f.cfg, None, Request::Full).await.unwrap());
        assert_eq!(mb.kind, Kind::Full);
        assert_ne!(a, b, "two backups in the same second get distinct folders");
        let (s1, d1) = reserve(&f.dest, "Saffev-Backup-x").unwrap();
        let (s2, d2) = reserve(&f.dest, "Saffev-Backup-x").unwrap();
        assert_ne!(s1, s2);
        assert_ne!(d1, d2);
    }

    #[tokio::test]
    async fn a_broken_chain_falls_back_to_a_full_backup() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture().await;
        let (full_dir, _) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        f.store.enqueue(WriteOp::Request(request("r1", 1_000)));
        f.store.flush().await.unwrap();
        let (incr_dir, _) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        // The full copy disappears (deleted by hand, a failed sync…).
        std::fs::remove_dir_all(&full_dir).unwrap();
        assert!(
            resolve_chain(&incr_dir).is_err(),
            "a chain without its base cannot restore"
        );
        f.store.enqueue(WriteOp::Request(request("r2", 2_000)));
        f.store.flush().await.unwrap();
        let (_, m) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(
            m.kind,
            Kind::Full,
            "never build on a chain that cannot be restored"
        );
    }

    #[test]
    fn schedule_due_logic() {
        let mut cfg = Config::default();
        assert!(!due(&cfg, None, 0), "off by default");
        cfg.backup.auto = true;
        cfg.backup.interval_hours = 6;
        assert!(due(&cfg, None, 0), "never backed up");
        let h = 3_600_000;
        assert!(!due(&cfg, Some(10 * h), 15 * h));
        assert!(due(&cfg, Some(10 * h), 16 * h));
        cfg.backup.interval_hours = 0;
        assert!(due(&cfg, Some(10 * h), 11 * h), "0 is clamped to 1 hour");
    }

    #[test]
    fn resolve_chain_rejects_path_traversal_and_depth_overflow() {
        let dir = std::env::temp_dir().join(format!("saffev-bk-trav-{}", uuid::Uuid::new_v4()));
        let link = dir.join("Saffev-Backup-bad");
        std::fs::create_dir_all(&link).unwrap();
        std::fs::write(link.join("saffev.db"), b"fake").unwrap();

        let mut m = Manifest {
            format: FORMAT,
            kind: Kind::Full,
            created_ms: 1,
            saffev_version: "0.9.0".into(),
            schema: 11,
            cursor: crate::store::BackupCursor::default(),
            parent: None,
            depth: 0,
            db_file: "../escape.db".into(),
            db_bytes: 0,
        };
        std::fs::write(link.join(MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(resolve_chain(&link).is_err(), "db_file traversal must fail");

        m.db_file = FULL_DB_FILE.into();
        m.kind = Kind::Incremental;
        m.parent = Some("../outside".into());
        m.depth = 1;
        std::fs::write(link.join(MANIFEST_FILE), serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(resolve_chain(&link).is_err(), "parent traversal must fail");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn regressed_cursor_forces_full_backup() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let f = fixture().await;
        f.store.enqueue(WriteOp::Request(request("r1", 1_000)));
        f.store.flush().await.unwrap();
        let (_, m1) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(m1.kind, Kind::Full);

        // Simulate retention emptying requests (rowid resets from 1 -> 0).
        f.store
            .enforce_retention(crate::config::Retention::Age { days: 0 })
            .await
            .unwrap();
        let (_, m2) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(
            m2.kind,
            Kind::Full,
            "regressed cursor must start a fresh full chain instead of writing an empty delta"
        );
    }

    #[test]
    fn icloud_status_and_ensure_dir_never_fabricates_missing_root() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let tmp =
            std::env::temp_dir().join(format!("saffev-icloud-status-{}", uuid::Uuid::new_v4()));
        let missing_root = tmp.join("CloudDocs");
        let _env = IcloudEnvGuard::set(&missing_root);

        let st = icloud_status();
        assert!(!st.available, "missing root is not available");
        assert_eq!(st.root_path.as_deref(), Some(missing_root.as_path()));
        assert_eq!(
            st.backup_dir.as_deref(),
            Some(missing_root.join(ICLOUD_SUBFOLDER).as_path())
        );
        assert!(st.reason.is_some(), "missing root explains why");

        let err = ensure_icloud_backup_dir().unwrap_err();
        assert!(err.to_string().contains("not available"), "{err}");
        assert!(
            !missing_root.exists(),
            "must never fabricate missing iCloud Drive root"
        );

        // Once the root exists, status flips available and ensure creates `Saffev`.
        std::fs::create_dir_all(&missing_root).unwrap();
        let st2 = icloud_status();
        assert!(st2.available);
        assert!(st2.reason.is_none());
        let ensured = ensure_icloud_backup_dir().unwrap();
        assert_eq!(ensured, missing_root.join(ICLOUD_SUBFOLDER));
        assert!(ensured.is_dir());
        assert!(is_icloud_path(&ensured));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn icloud_nosync_staging_and_readme_note() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = fixture().await;
        let icloud_root = f.root.join("CloudDocs");
        std::fs::create_dir_all(&icloud_root).unwrap();
        let _env = IcloudEnvGuard::set(&icloud_root);

        // Verify `.nosync` staging suffix on iCloud vs plain `.partial` on local folder.
        let icloud_sub = ensure_icloud_backup_dir().unwrap();
        let (ic_staging, _) = reserve(&icloud_sub, "Saffev-Backup-test").unwrap();
        assert!(
            ic_staging
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".partial.nosync"),
            "iCloud staging must end with .partial.nosync: {}",
            ic_staging.display()
        );
        let _ = std::fs::remove_dir_all(&ic_staging);

        let (local_staging, _) = reserve(&f.dest, "Saffev-Backup-test").unwrap();
        assert!(
            local_staging
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".partial"),
            "local staging keeps .partial: {}",
            local_staging.display()
        );
        let _ = std::fs::remove_dir_all(&local_staging);

        // Run an actual backup with destination = Icloud.
        f.cfg.backup.destination = BackupDestination::Icloud;
        f.store.enqueue(WriteOp::Request(request("ic-1", 1_000)));
        f.store.flush().await.unwrap();
        let (dir, m) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(m.kind, Kind::Full);
        assert_eq!(dir.parent(), Some(icloud_sub.as_path()));
        let readme_text = std::fs::read_to_string(dir.join("README.md")).unwrap();
        assert!(
            readme_text.contains("iCloud Drive"),
            "iCloud backup README should explain iCloud Drive sync"
        );
        assert!(
            readme_text.contains("security find-generic-password -s saffev -a db-key -w"),
            "iCloud backup README should remind user how to export key"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&icloud_sub)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".partial") || n.ends_with(".nosync")
            })
            .collect();
        assert!(leftovers.is_empty(), "no staging folders left behind");
    }

    #[tokio::test]
    async fn evicted_icloud_ancestor_db_allows_incremental_but_blocks_restore() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = fixture().await;
        let icloud_root = f.root.join("CloudDocs");
        std::fs::create_dir_all(&icloud_root).unwrap();
        let _env = IcloudEnvGuard::set(&icloud_root);
        f.cfg.backup.destination = BackupDestination::Icloud;

        f.store.enqueue(WriteOp::Request(request("ev-1", 1_000)));
        f.store.flush().await.unwrap();
        let (full_dir, full_m) =
            written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(full_m.kind, Kind::Full);

        // Simulate macOS Optimize Mac Storage evicting full_dir/saffev.db.
        let full_db = full_dir.join(FULL_DB_FILE);
        let stashed_db = f.root.join("stashed-saffev.db");
        std::fs::rename(&full_db, &stashed_db).unwrap();
        let placeholder = icloud_placeholder_path(&full_db).unwrap();
        std::fs::write(&placeholder, b"bplist-evicted-placeholder").unwrap();
        assert!(is_evicted_file(&full_db));

        // Incremental backup MUST succeed without downloading the evicted ancestor DB.
        f.store.enqueue(WriteOp::Request(request("ev-2", 2_000)));
        f.store.flush().await.unwrap();
        let (incr_dir, incr_m) =
            written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(
            incr_m.kind,
            Kind::Incremental,
            "evicted ancestor DB must keep incremental chain intact"
        );
        assert_eq!(incr_m.depth, 1);
        assert_eq!(
            incr_m.parent.as_deref(),
            full_dir.file_name().and_then(|n| n.to_str())
        );

        // Restore (via resolve_chain) MUST fail with an explicit eviction error while evicted.
        let target = f.root.join("restored").join("saffev.db");
        let err = restore(&incr_dir, &target).unwrap_err();
        assert!(
            err.to_string().contains("evicted in iCloud Drive"),
            "expected explicit eviction error, got: {err}"
        );

        // Once the file is downloaded back, restore succeeds cleanly.
        std::fs::remove_file(&placeholder).unwrap();
        std::fs::rename(&stashed_db, &full_db).unwrap();
        let stats = restore(&incr_dir, &target).unwrap();
        assert_eq!(stats.deltas_applied, 1);
    }

    #[tokio::test]
    async fn switching_destinations_preserves_independent_chains() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = fixture().await;
        let icloud_root = f.root.join("CloudDocs");
        std::fs::create_dir_all(&icloud_root).unwrap();
        let _env = IcloudEnvGuard::set(&icloud_root);

        // 1. Back up to local ExportDir (full).
        f.store.enqueue(WriteOp::Request(request("sw-1", 1_000)));
        f.store.flush().await.unwrap();
        let (local_full, m1) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(m1.kind, Kind::Full);
        assert_eq!(local_full.parent(), Some(f.dest.as_path()));

        // 2. Switch to iCloud — fresh destination has no prior backup state.
        f.cfg.backup.destination = BackupDestination::Icloud;
        let ic_state_before = destination_state(&f.store, &f.cfg).await;
        assert!(ic_state_before.last_dir.is_none());
        assert!(ic_state_before.last_ts.is_none());

        let (ic_full, m2) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(m2.kind, Kind::Full);
        assert!(is_icloud_path(&ic_full));

        f.store.enqueue(WriteOp::Request(request("sw-2", 2_000)));
        f.store.flush().await.unwrap();
        let (ic_incr, m3) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(m3.kind, Kind::Incremental);
        assert_eq!(
            m3.parent.as_deref(),
            ic_full.file_name().and_then(|n| n.to_str())
        );
        assert!(is_icloud_path(&ic_incr));

        // 3. Switch back to ExportDir — its chain is preserved and continues incrementally!
        f.cfg.backup.destination = BackupDestination::ExportDir;
        let local_state = destination_state(&f.store, &f.cfg).await;
        assert_eq!(
            local_state.last_dir.as_deref(),
            Some(local_full.to_string_lossy().as_ref())
        );
        let (local_incr, m4) = written(run(&f.store, &f.cfg, None, Request::Auto).await.unwrap());
        assert_eq!(m4.kind, Kind::Incremental);
        assert_eq!(m4.depth, 1);
        assert_eq!(
            m4.parent.as_deref(),
            local_full.file_name().and_then(|n| n.to_str())
        );
        assert_eq!(local_incr.parent(), Some(f.dest.as_path()));
    }
}
