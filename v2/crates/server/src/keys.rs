//! Prekey directory store (migration 0005), running as `keys_svc`.
//!
//! Only public key material passes through here. Signatures over prekeys are
//! checked by the fetching client (libsignal refuses unsigned or forged
//! prekeys), so the server bounds sizes and counts only.

use sqlx::postgres::PgPool;
use sqlx::Row;
use uuid::Uuid;

use crate::sessions::{connect_pool, StoreError};

#[derive(Clone)]
pub struct KeyStore {
    pool: PgPool,
}

pub struct SignedKey {
    pub key_id: i32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

pub struct OneTimeKey {
    pub key_id: i32,
    pub public_key: Vec<u8>,
}

#[derive(Default)]
pub struct Upload {
    pub signed_prekey: Option<SignedKey>,
    pub kyber_last_resort: Option<SignedKey>,
    pub one_time: Vec<OneTimeKey>,
    pub kyber_one_time: Vec<SignedKey>,
}

pub struct DeviceBundle {
    pub device_id: Uuid,
    /// libsignal device id (1..=127) within the account.
    pub device_number: i16,
    pub identity_key: Vec<u8>,
    pub registration_id: i32,
    pub signed_prekey: SignedKey,
    pub kyber_prekey: SignedKey,
    pub one_time_prekey: Option<OneTimeKey>,
}

/// One device's MLS KeyPackage with the data that vouches for it.
pub struct MlsMember {
    pub device_id: Uuid,
    pub device_number: i16,
    pub identity_key: Vec<u8>,
    /// Ed25519 MLS signature public key, signed by `identity_key`.
    pub signature_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub key_package: Vec<u8>,
}

/// An encrypted profile upload. Ciphertexts are AES-256-GCM under the
/// profile key, padded by the client; the server checks sizes only.
pub struct Profile {
    /// zkgroup ProfileKeyVersion (32 bytes).
    pub version: Vec<u8>,
    /// zkgroup ProfileKeyCommitment, serialized.
    pub commitment: Vec<u8>,
    pub name: Vec<u8>,
    pub about: Option<Vec<u8>>,
    pub about_emoji: Option<Vec<u8>>,
}

pub struct EncryptedProfile {
    pub name: Vec<u8>,
    pub about: Option<Vec<u8>>,
    pub about_emoji: Option<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("device is not active")]
    DeviceInactive,
    #[error("a key id was already uploaded")]
    DuplicateKeyId,
    #[error("rejected: bad sizes or too many keys")]
    Invalid,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl KeyStore {
    pub fn connect_lazy(url: &str, role: Option<String>) -> Result<Self, StoreError> {
        Ok(Self {
            pool: connect_pool(url, role)?,
        })
    }

    pub async fn upload(&self, device: Uuid, u: &Upload) -> Result<(), UploadError> {
        let (spk_id, spk, spk_sig) = split(u.signed_prekey.as_ref());
        let (kem_id, kem, kem_sig) = split(u.kyber_last_resort.as_ref());
        let otp_ids: Vec<i32> = u.one_time.iter().map(|k| k.key_id).collect();
        let otps: Vec<Vec<u8>> = u.one_time.iter().map(|k| k.public_key.clone()).collect();
        let okem_ids: Vec<i32> = u.kyber_one_time.iter().map(|k| k.key_id).collect();
        let okems: Vec<Vec<u8>> = u
            .kyber_one_time
            .iter()
            .map(|k| k.public_key.clone())
            .collect();
        let okem_sigs: Vec<Vec<u8>> = u
            .kyber_one_time
            .iter()
            .map(|k| k.signature.clone())
            .collect();
        let res =
            sqlx::query("select keys.upload($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)")
                .bind(device)
                .bind(spk_id)
                .bind(spk)
                .bind(spk_sig)
                .bind(kem_id)
                .bind(kem)
                .bind(kem_sig)
                .bind(&otp_ids)
                .bind(&otps)
                .bind(&okem_ids)
                .bind(&okems)
                .bind(&okem_sigs)
                .execute(&self.pool)
                .await;
        match res {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(e)) => match e.code().as_deref() {
                Some("28000") => Err(UploadError::DeviceInactive),
                Some("23505") => Err(UploadError::DuplicateKeyId),
                Some("23514") | Some("22023") | Some("54000") => Err(UploadError::Invalid),
                _ => Err(StoreError::from(sqlx::Error::Database(e)).into()),
            },
            Err(e) => Err(StoreError::from(e).into()),
        }
    }

    pub async fn counts(&self, device: Uuid) -> Result<(i64, i64), StoreError> {
        let row = sqlx::query("select ec, kem from keys.counts($1)")
            .bind(device)
            .fetch_one(&self.pool)
            .await?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    }

    pub async fn fetch_bundles(&self, account: Uuid) -> Result<Vec<DeviceBundle>, StoreError> {
        let rows = sqlx::query(
            "select b.device_id, b.identity_key, b.registration_id, b.spk_id, b.spk, b.spk_sig, \
             b.kem_id, b.kem, b.kem_sig, b.otp_id, b.otp, d.device_number \
             from keys.fetch_bundles($1) b join devices.devices d on d.id = b.device_id",
        )
        .bind(account)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                let otp_id: Option<i32> = r.try_get(9)?;
                let otp: Option<Vec<u8>> = r.try_get(10)?;
                Ok(DeviceBundle {
                    device_id: r.try_get(0)?,
                    device_number: r.try_get(11)?,
                    identity_key: r.try_get(1)?,
                    registration_id: r.try_get(2)?,
                    signed_prekey: SignedKey {
                        key_id: r.try_get(3)?,
                        public_key: r.try_get(4)?,
                        signature: r.try_get(5)?,
                    },
                    kyber_prekey: SignedKey {
                        key_id: r.try_get(6)?,
                        public_key: r.try_get(7)?,
                        signature: r.try_get(8)?,
                    },
                    one_time_prekey: otp_id
                        .zip(otp)
                        .map(|(key_id, public_key)| OneTimeKey { key_id, public_key }),
                })
            })
            .collect()
    }

    /// (account, device number, identity key) of an active device, for a
    /// sender certificate.
    pub async fn sender_identity(
        &self,
        device: Uuid,
    ) -> Result<Option<(Uuid, i16, Vec<u8>)>, StoreError> {
        let row = sqlx::query(
            "select account_id, device_number, identity_key from devices.devices \
             where id = $1 and revoked_at is null",
        )
        .bind(device)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?)))
            .transpose()
            .map_err(|e: sqlx::Error| StoreError::from(e))
    }
    /// MLS: set the vouched signature key and/or add KeyPackages.
    pub async fn upload_mls(
        &self,
        device: Uuid,
        identity: Option<(&[u8], &[u8])>,
        last_resort: Option<&[u8]>,
        key_packages: &[Vec<u8>],
    ) -> Result<(), UploadError> {
        let res = sqlx::query("select keys.upload_mls($1, $2, $3, $4, $5)")
            .bind(device)
            .bind(identity.map(|i| i.0))
            .bind(identity.map(|i| i.1))
            .bind(last_resort)
            .bind(key_packages)
            .execute(&self.pool)
            .await;
        match res {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(e)) => match e.code().as_deref() {
                Some("28000") => Err(UploadError::DeviceInactive),
                Some("23514") | Some("22023") | Some("54000") => Err(UploadError::Invalid),
                _ => Err(StoreError::from(sqlx::Error::Database(e)).into()),
            },
            Err(e) => Err(StoreError::from(e).into()),
        }
    }

    pub async fn key_package_count(&self, device: Uuid) -> Result<i64, StoreError> {
        let row = sqlx::query("select keys.key_package_count($1)")
            .bind(device)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    pub async fn claim_key_packages(&self, account: Uuid) -> Result<Vec<MlsMember>, StoreError> {
        let rows = sqlx::query(
            "select device_id, device_number, identity_key, signature_key, signature, key_package \
             from keys.claim_key_packages($1)",
        )
        .bind(account)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(MlsMember {
                    device_id: r.try_get(0)?,
                    device_number: r.try_get(1)?,
                    identity_key: r.try_get(2)?,
                    signature_key: r.try_get(3)?,
                    signature: r.try_get(4)?,
                    key_package: r.try_get(5)?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(StoreError::from)
    }

    /// Set the calling device's account profile (migration 0011).
    pub async fn set_profile(&self, device: Uuid, p: &Profile) -> Result<(), UploadError> {
        let res = sqlx::query("select keys.set_profile($1, $2, $3, $4, $5, $6)")
            .bind(device)
            .bind(&p.version)
            .bind(&p.commitment)
            .bind(&p.name)
            .bind(p.about.as_deref())
            .bind(p.about_emoji.as_deref())
            .execute(&self.pool)
            .await;
        match res {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(e)) => match e.code().as_deref() {
                Some("28000") => Err(UploadError::DeviceInactive),
                Some("23514") | Some("22023") => Err(UploadError::Invalid),
                _ => Err(StoreError::from(sqlx::Error::Database(e)).into()),
            },
            Err(e) => Err(StoreError::from(e).into()),
        }
    }

    /// The profile ciphertexts, if `version` is the account's current one.
    pub async fn get_profile(
        &self,
        account: Uuid,
        version: &[u8],
    ) -> Result<Option<EncryptedProfile>, StoreError> {
        let row = sqlx::query("select name, about, about_emoji from keys.get_profile($1, $2)")
            .bind(account)
            .bind(version)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| {
            Ok(EncryptedProfile {
                name: r.try_get(0)?,
                about: r.try_get(1)?,
                about_emoji: r.try_get(2)?,
            })
        })
        .transpose()
        .map_err(|e: sqlx::Error| StoreError::from(e))
    }
}

fn split(k: Option<&SignedKey>) -> (Option<i32>, Option<&[u8]>, Option<&[u8]>) {
    match k {
        Some(k) => (Some(k.key_id), Some(&k.public_key), Some(&k.signature)),
        None => (None, None, None),
    }
}
