//! Encrypted attachment blobs (Phase 2).
//!
//! * `POST /v1/attachments`       upload a blob (bearer), returns its id
//! * `GET /v1/attachments/{id}`   download it (anonymous)
//!
//! Clients encrypt each file under its own key (`velochat-attachment`) and
//! send the key, digest and size inside the end-to-end encrypted message.
//! The server stores the ciphertext as a file named by a random 128-bit id
//! and records nothing else: no uploader, no recipients, no database row.
//! The id is the capability to download, so downloads need no account and
//! the server does not learn who fetched what. Blobs are deleted after the
//! retention time (default 30 days, as Signal), by an hourly sweep and on
//! any read after that time.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::{Path as UrlPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde::Serialize;
use tokio::io::AsyncWriteExt;

use crate::app::AppState;
use crate::error::ApiError;
use crate::session_api::principal;

pub use velochat_attachment::MAX_BLOB;

/// Nonce and tag around the padded plaintext.
const OVERHEAD: usize = 12 + 16;
/// Unfinished uploads older than this are removed by the sweep.
const STALE_TMP: Duration = Duration::from_secs(3600);

#[derive(Debug)]
pub struct AttachmentStore {
    dir: PathBuf,
    ttl: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum PutError {
    #[error("blob too large")]
    TooLarge,
    #[error("blob size is not a padded attachment size")]
    BadSize,
    #[error("upload interrupted")]
    Body,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("no randomness available")]
    Random,
}

/// A blob has the size of a padded attachment plus nonce and tag, so the
/// server holds nothing but well-formed ciphertexts' sizes.
pub fn valid_blob_len(n: usize) -> bool {
    (OVERHEAD..=MAX_BLOB).contains(&n)
        && velochat_attachment::padded_len(n - OVERHEAD) == n - OVERHEAD
}

/// Ids are exactly 32 lowercase hex characters: nothing else can reach the
/// file system.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl AttachmentStore {
    pub fn new(dir: PathBuf, ttl: Duration) -> Self {
        Self { dir, ttl }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(id)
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

    /// Stream `body` to a new blob. Returns its id.
    pub async fn put(&self, body: Body) -> Result<String, PutError> {
        self.ensure_dir().await?;
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| PutError::Random)?;
        let id = hex::encode(raw);
        let tmp = self.dir.join(format!(".tmp-{id}"));
        let res = self.write_tmp(&tmp, body).await;
        match res {
            Ok(()) => {
                tokio::fs::rename(&tmp, self.path(&id)).await?;
                Ok(id)
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Err(e)
            }
        }
    }

    async fn write_tmp(&self, tmp: &Path, mut body: Body) -> Result<(), PutError> {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(tmp).await?;
        let mut len = 0usize;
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
                len += data.len();
                if len > MAX_BLOB {
                    return Err(PutError::TooLarge);
                }
                file.write_all(&data).await?;
            }
        }
        if !valid_blob_len(len) {
            return Err(PutError::BadSize);
        }
        file.sync_all().await?;
        Ok(())
    }

    fn expired(&self, modified: SystemTime, now: SystemTime) -> bool {
        modified + self.ttl <= now
    }

    /// Open a blob for reading. Unknown, malformed and expired ids are all
    /// `None`; an expired blob is deleted.
    pub async fn get(&self, id: &str) -> std::io::Result<Option<(tokio::fs::File, u64)>> {
        if !valid_id(id) {
            return Ok(None);
        }
        let path = self.path(id);
        let meta = match tokio::fs::metadata(&path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !meta.is_file() {
            return Ok(None);
        }
        if self.expired(meta.modified()?, SystemTime::now()) {
            let _ = tokio::fs::remove_file(&path).await;
            return Ok(None);
        }
        let file = tokio::fs::File::open(&path).await?;
        Ok(Some((file, meta.len())))
    }

    /// Delete expired blobs and abandoned partial uploads.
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
                valid_id(&name) && self.expired(modified, now)
            };
            if stale && tokio::fs::remove_file(entry.path()).await.is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/attachments", post(upload))
        .route("/v1/attachments/{id}", get(download))
}

fn store(state: &AppState) -> Result<&AttachmentStore, ApiError> {
    state.attachments.as_deref().ok_or(ApiError::Unavailable)
}

#[derive(Serialize)]
struct Uploaded {
    id: String,
    /// Seconds the blob is kept.
    ttl_secs: u64,
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<Uploaded>), ApiError> {
    let store = store(&state)?;
    // Uploads need an account (abuse control); the account is not recorded.
    principal(&state, &headers).await?;
    let id = store.put(body).await.map_err(|e| match e {
        PutError::TooLarge => ApiError::PayloadTooLarge,
        PutError::BadSize | PutError::Body => ApiError::BadRequest,
        PutError::Io(_) | PutError::Random => {
            tracing::error!(error = %e, "attachment upload failed");
            ApiError::Internal
        }
    })?;
    Ok((
        StatusCode::CREATED,
        Json(Uploaded {
            id,
            ttl_secs: store.ttl().as_secs(),
        }),
    ))
}

async fn download(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let store = store(&state)?;
    let (file, len) = store
        .get(&id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "attachment read failed");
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn blob(n: usize) -> Body {
        Body::from(vec![7u8; n])
    }

    #[test]
    fn sizes_and_ids() {
        let ok = velochat_attachment::padded_len(0) + OVERHEAD;
        assert!(valid_blob_len(ok));
        assert!(!valid_blob_len(ok - 1) && !valid_blob_len(ok + 1));
        assert!(!valid_blob_len(0) && !valid_blob_len(MAX_BLOB + 1));
        assert!(valid_blob_len(MAX_BLOB));
        assert!(valid_id("0123456789abcdef0123456789abcdef"));
        for bad in [
            "",
            "../../etc/passwd",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            ".tmp-0123456789abcdef0123456789ab",
            "0123456789abcdef/123456789abcdef",
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn put_get_expire_and_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let store = AttachmentStore::new(dir.path().join("blobs"), Duration::from_secs(3600));
        let n = velochat_attachment::padded_len(1000) + OVERHEAD;
        let id = store.put(blob(n)).await.unwrap();
        assert!(valid_id(&id));
        let id2 = store.put(blob(n)).await.unwrap();
        assert_ne!(id, id2);
        let (_, len) = store.get(&id).await.unwrap().unwrap();
        assert_eq!(len as usize, n);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir.path().join("blobs")), 0o700);
            assert_eq!(mode(&dir.path().join("blobs").join(&id)), 0o600);
        }

        // Wrong sizes and oversize uploads leave nothing behind.
        assert!(matches!(
            store.put(blob(n + 1)).await,
            Err(PutError::BadSize)
        ));
        assert!(matches!(
            store.put(blob(MAX_BLOB + 1)).await,
            Err(PutError::TooLarge)
        ));
        assert_eq!(
            std::fs::read_dir(dir.path().join("blobs")).unwrap().count(),
            2
        );

        // Unknown and malformed ids.
        assert!(store.get(&"0".repeat(32)).await.unwrap().is_none());
        assert!(store.get("../blobs").await.unwrap().is_none());

        // Age one blob past the retention time: reads miss and delete it.
        let old = SystemTime::now() - Duration::from_secs(3601);
        std::fs::File::options()
            .write(true)
            .open(dir.path().join("blobs").join(&id))
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(store.get(&id).await.unwrap().is_none());
        assert!(!dir.path().join("blobs").join(&id).exists());

        // Sweep: removes expired blobs and stale partial uploads only.
        let tmp = dir.path().join("blobs").join(".tmp-abandoned");
        std::fs::write(&tmp, b"x").unwrap();
        let later = SystemTime::now() + Duration::from_secs(3601);
        assert_eq!(store.sweep(SystemTime::now()).await.unwrap(), 0);
        assert_eq!(store.sweep(later).await.unwrap(), 2);
        assert_eq!(
            std::fs::read_dir(dir.path().join("blobs")).unwrap().count(),
            0
        );
    }
}
