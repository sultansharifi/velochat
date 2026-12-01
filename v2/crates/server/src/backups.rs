//! Encrypted backup storage (Phase 3, SR-C09).
//!
//! * `PUT /v1/backup`     store this account's backup, replacing the last (bearer)
//! * `GET /v1/backup`     fetch it, e.g. on a newly signed-in phone (bearer)
//! * `DELETE /v1/backup`  delete it (bearer)
//!
//! Clients seal the backup with a key derived from the user's 256-bit
//! recovery key, which never reaches the server (`velochat-client-store`,
//! `backup.rs`). The server keeps one opaque file per account, named by the
//! account id, and checks only the 5-byte format header and the size.
//!
//! A backup the client stops refreshing is deleted after the retention time
//! (default 90 days) by an hourly sweep and on any read after that time.
//! Deleting the account deletes its backup (`passkey_api.rs`).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use axum::Router;
use http_body_util::BodyExt;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::app::AppState;
use crate::error::ApiError;
use crate::session_api::principal;

/// Largest backup accepted: 64 MiB, the client's `MAX_BACKUP`.
pub const MAX_BACKUP: usize = 64 * 1024 * 1024;
/// `"VCBK"` and format version 1, as written by the client.
const HEADER: &[u8; 5] = b"VCBK\x01";
/// Header, 12-byte nonce, 16-byte tag.
const MIN_BACKUP: usize = 5 + 12 + 16;
const STALE_TMP: Duration = Duration::from_secs(3600);

#[derive(Debug)]
pub struct BackupStore {
    dir: PathBuf,
    ttl: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum PutError {
    #[error("backup too large")]
    TooLarge,
    #[error("not a Velochat backup")]
    BadFormat,
    #[error("upload interrupted")]
    Body,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("no randomness available")]
    Random,
}

/// File names are account ids in hyphenated lower-case form; nothing else
/// reaches the file system.
fn file_name(account: Uuid) -> String {
    account.hyphenated().to_string()
}

fn is_backup_name(name: &str) -> bool {
    Uuid::try_parse(name).is_ok_and(|u| file_name(u) == name)
}

impl BackupStore {
    pub fn new(dir: PathBuf, ttl: Duration) -> Self {
        Self { dir, ttl }
    }

    fn path(&self, account: Uuid) -> PathBuf {
        self.dir.join(file_name(account))
    }

    async fn ensure_dir(&self) -> std::io::Result<()> {
        tokio::fs::create_dir_all(&self.dir).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700)).await?;
        }
        Ok(())
    }

    /// Stream `body` to the account's backup. The old backup is replaced
    /// atomically only once the new one is complete and well-formed.
    pub async fn put(&self, account: Uuid, body: Body) -> Result<(), PutError> {
        self.ensure_dir().await?;
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| PutError::Random)?;
        let tmp = self.dir.join(format!(".tmp-{}", hex::encode(raw)));
        match write_tmp(&tmp, body).await {
            Ok(()) => {
                tokio::fs::rename(&tmp, self.path(account)).await?;
                Ok(())
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Err(e)
            }
        }
    }

    /// Open the account's backup. Missing and expired are both `None`; an
    /// expired backup is deleted.
    pub async fn get(&self, account: Uuid) -> std::io::Result<Option<(tokio::fs::File, u64)>> {
        let path = self.path(account);
        let meta = match tokio::fs::metadata(&path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !meta.is_file() {
            return Ok(None);
        }
        if meta.modified()? + self.ttl <= SystemTime::now() {
            let _ = tokio::fs::remove_file(&path).await;
            return Ok(None);
        }
        let file = tokio::fs::File::open(&path).await?;
        Ok(Some((file, meta.len())))
    }

    /// Size and last upload time (Unix seconds) of the account's backup,
    /// for the data export. `None` if there is none or it has expired.
    pub async fn info(&self, account: Uuid) -> std::io::Result<Option<(u64, u64)>> {
        let Some((file, len)) = self.get(account).await? else {
            return Ok(None);
        };
        let modified = file.metadata().await?.modified()?;
        let secs = modified
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(Some((len, secs)))
    }

    /// Delete the account's backup. Returns whether one existed.
    pub async fn delete(&self, account: Uuid) -> std::io::Result<bool> {
        match tokio::fs::remove_file(self.path(account)).await {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Delete expired backups and abandoned partial uploads.
    pub async fn sweep(&self, now: SystemTime) -> std::io::Result<usize> {
        let mut dir = match tokio::fs::read_dir(&self.dir).await {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let mut removed = 0;
        while let Some(entry) = dir.next_entry().await? {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let meta = entry.metadata().await?;
            if !meta.is_file() {
                continue;
            }
            let modified = meta.modified()?;
            let stale = if name.starts_with(".tmp-") {
                modified + STALE_TMP <= now
            } else {
                is_backup_name(&name) && modified + self.ttl <= now
            };
            if stale && tokio::fs::remove_file(entry.path()).await.is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

async fn write_tmp(tmp: &Path, mut body: Body) -> Result<(), PutError> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(tmp).await?;
    let mut len = 0usize;
    let mut head = Vec::with_capacity(HEADER.len());
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| {
            // The router's body limit ends the stream with a length error.
            let mut src: Option<&(dyn std::error::Error + 'static)> = Some(&e);
            while let Some(err) = src {
                if err.is::<http_body_util::LengthLimitError>() {
                    return PutError::TooLarge;
                }
                src = err.source();
            }
            PutError::Body
        })?;
        if let Ok(data) = frame.into_data() {
            if head.len() < HEADER.len() {
                let take = (HEADER.len() - head.len()).min(data.len());
                head.extend_from_slice(&data[..take]);
                if !HEADER.starts_with(&head) {
                    return Err(PutError::BadFormat);
                }
            }
            len += data.len();
            if len > MAX_BACKUP {
                return Err(PutError::TooLarge);
            }
            file.write_all(&data).await?;
        }
    }
    if len < MIN_BACKUP || head != HEADER {
        return Err(PutError::BadFormat);
    }
    file.sync_all().await?;
    Ok(())
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/backup", put(upload).get(download).delete(remove))
}

fn store(state: &AppState) -> Result<&BackupStore, ApiError> {
    state.backups.as_deref().ok_or(ApiError::Unavailable)
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    store.put(p.account_id, body).await.map_err(|e| match e {
        PutError::TooLarge => ApiError::PayloadTooLarge,
        PutError::BadFormat | PutError::Body => ApiError::BadRequest,
        PutError::Io(_) | PutError::Random => {
            tracing::error!(error = %e, "backup upload failed");
            ApiError::Internal
        }
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn download(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let (file, len) = store
        .get(p.account_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "backup read failed");
            ApiError::Internal
        })?
        .ok_or(ApiError::NotFound)?;
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(file));
    let mut res = (StatusCode::OK, body).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    Ok(res)
}

async fn remove(State(state): State<AppState>, headers: HeaderMap) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    store.delete(p.account_id).await.map_err(|e| {
        tracing::error!(error = %e, "backup delete failed");
        ApiError::Internal
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn backup(n: usize, fill: u8) -> Vec<u8> {
        let mut v = HEADER.to_vec();
        v.resize(n, fill);
        v
    }

    async fn read(store: &BackupStore, a: Uuid) -> Option<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let (mut f, _) = store.get(a).await.unwrap()?;
        let mut v = Vec::new();
        f.read_to_end(&mut v).await.unwrap();
        Some(v)
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[tokio::test]
    async fn put_replace_get_delete_and_bad_uploads() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("b");
        let store = BackupStore::new(dir.clone(), Duration::from_secs(3600));
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(read(&store, a).await.is_none());

        store.put(a, Body::from(backup(100, 1))).await.unwrap();
        store.put(b, Body::from(backup(200, 2))).await.unwrap();
        store.put(a, Body::from(backup(300, 3))).await.unwrap();
        assert_eq!(read(&store, a).await.unwrap(), backup(300, 3));
        assert_eq!(read(&store, b).await.unwrap(), backup(200, 2));

        // Refused uploads leave the previous backup and no temporary file.
        for (bad, why) in [
            (
                b"VCBK\x02rest-of-it-is-long-enough-xxxxxxxx".to_vec(),
                "version",
            ),
            (
                b"PK\x03\x04 a zip file, not a backup.....".to_vec(),
                "magic",
            ),
            (b"VCBK\x01short".to_vec(), "too short"),
            (Vec::new(), "empty"),
        ] {
            assert!(
                matches!(
                    store.put(a, Body::from(bad)).await,
                    Err(PutError::BadFormat)
                ),
                "{why}"
            );
        }
        assert!(matches!(
            store.put(a, Body::from(backup(MAX_BACKUP + 1, 0))).await,
            Err(PutError::TooLarge)
        ));
        assert_eq!(read(&store, a).await.unwrap(), backup(300, 3));
        let mut names = vec![file_name(a), file_name(b)];
        names.sort();
        assert_eq!(entries(&dir), names);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&dir.join(file_name(a))), 0o600);
        }

        assert!(store.delete(a).await.unwrap());
        assert!(!store.delete(a).await.unwrap());
        assert!(read(&store, a).await.is_none());
        assert_eq!(entries(&dir), vec![file_name(b)]);
    }

    #[tokio::test]
    async fn expired_backups_are_not_served_and_are_swept() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let store = BackupStore::new(dir.clone(), Duration::from_secs(3600));
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        store.put(a, Body::from(backup(64, 1))).await.unwrap();
        store.put(b, Body::from(backup(64, 2))).await.unwrap();
        std::fs::write(dir.join(".tmp-abandoned"), b"x").unwrap();
        std::fs::write(dir.join("not-a-backup"), b"x").unwrap();

        let now = SystemTime::now();
        assert_eq!(store.sweep(now).await.unwrap(), 0, "nothing is old yet");
        // Two hours on: both backups and the abandoned upload are past their time.
        assert_eq!(
            store.sweep(now + Duration::from_secs(7200)).await.unwrap(),
            3
        );
        assert_eq!(entries(&dir), vec!["not-a-backup".to_owned()]);

        // A read after the retention time deletes the file.
        let short = BackupStore::new(dir.clone(), Duration::ZERO);
        short.put(a, Body::from(backup(64, 1))).await.unwrap();
        assert!(read(&short, a).await.is_none());
        assert!(!dir.join(file_name(a)).exists());
    }

    #[test]
    fn only_account_ids_name_files() {
        let a = Uuid::new_v4();
        assert!(is_backup_name(&file_name(a)));
        for bad in [
            "../etc/passwd",
            ".tmp-x",
            "",
            &a.simple().to_string(),
            &file_name(a).to_uppercase(),
        ] {
            assert!(!is_backup_name(bad), "{bad}");
        }
    }
}
