//! The message-event model (docs/FEATURE_DEPENDENCY_MAP.md, F1).
//!
//! Every conversation item travels as one encrypted [`Event`]. The server
//! sees only padded ciphertext, so replies, edits, deletions and reactions
//! never need server-readable columns.

use serde::{Deserialize, Serialize};

/// Current event schema version.
pub const VERSION: u8 = 1;
/// Longest text body, in bytes.
pub const MAX_TEXT: usize = 4096;
/// Plaintext is padded to a multiple of this many bytes before encryption,
/// so the ciphertext length reveals only a coarse size class.
pub const PAD_BLOCK: usize = 160;
const MAX_EMOJI: usize = 32;
/// Longest group name, in bytes.
pub const MAX_GROUP_NAME: usize = 64;

pub type MessageId = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub v: u8,
    #[serde(with = "hex16")]
    pub id: MessageId,
    /// Sender's clock, display only; never trusted for authorisation.
    pub sent_at: i64,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Kind {
    Text {
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_hex16")]
        reply_to: Option<MessageId>,
    },
    Edit {
        #[serde(with = "hex16")]
        target: MessageId,
        body: String,
    },
    Delete {
        #[serde(with = "hex16")]
        target: MessageId,
    },
    Reaction {
        #[serde(with = "hex16")]
        target: MessageId,
        /// Empty string removes this sender's reaction.
        emoji: String,
    },
    /// Group settings, sent inside the group (MLS) only: on creation, on
    /// rename and after adding members so newcomers learn the name.
    GroupInfo { name: String },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EventError {
    #[error("malformed event")]
    Malformed,
    #[error("unsupported event version {0}")]
    Version(u8),
    #[error("text too long")]
    TooLong,
}

impl Event {
    pub fn validate(&self) -> Result<(), EventError> {
        if self.v != VERSION {
            return Err(EventError::Version(self.v));
        }
        match &self.kind {
            Kind::Text { body, .. } | Kind::Edit { body, .. } => {
                if body.len() > MAX_TEXT {
                    return Err(EventError::TooLong);
                }
                if body.trim().is_empty() {
                    return Err(EventError::Malformed);
                }
            }
            Kind::Reaction { emoji, .. } => {
                if emoji.len() > MAX_EMOJI {
                    return Err(EventError::Malformed);
                }
            }
            Kind::Delete { .. } => {}
            Kind::GroupInfo { name } => {
                if name.trim().is_empty() || name.len() > MAX_GROUP_NAME {
                    return Err(EventError::Malformed);
                }
            }
        }
        Ok(())
    }

    /// Serialize and pad (ISO/IEC 7816-4: 0x80 then zeros).
    pub fn seal(&self) -> Result<Vec<u8>, EventError> {
        self.validate()?;
        let mut out = serde_json::to_vec(self).map_err(|_| EventError::Malformed)?;
        out.push(0x80);
        let padded = out.len().div_ceil(PAD_BLOCK) * PAD_BLOCK;
        out.resize(padded, 0);
        Ok(out)
    }

    pub fn open(padded: &[u8]) -> Result<Self, EventError> {
        let end = padded
            .iter()
            .rposition(|&b| b != 0)
            .filter(|&i| padded[i] == 0x80)
            .ok_or(EventError::Malformed)?;
        let e: Event = serde_json::from_slice(&padded[..end]).map_err(|_| EventError::Malformed)?;
        e.validate()?;
        Ok(e)
    }
}

/// What a stored message looks like after all events were applied. This is
/// the `body` column of the encrypted store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBody {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_hex16")]
    pub reply_to: Option<MessageId>,
    #[serde(default)]
    pub edits: u32,
    #[serde(default)]
    pub deleted: bool,
    /// (sender address, emoji), one per sender.
    #[serde(default)]
    pub reactions: Vec<(String, String)>,
}

mod hex16 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(s).map_err(serde::de::Error::custom)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("id is not 16 bytes"))
    }
}

mod opt_hex16 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<[u8; 16]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => super::hex16::serialize(v, s),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 16]>, D::Error> {
        let s: Option<String> = Option::deserialize(d)?;
        s.map(|s| {
            let v = hex::decode(s).map_err(serde::de::Error::custom)?;
            v.try_into()
                .map_err(|_| serde::de::Error::custom("id is not 16 bytes"))
        })
        .transpose()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn text(body: &str) -> Event {
        Event {
            v: VERSION,
            id: [1; 16],
            sent_at: 5,
            kind: Kind::Text {
                body: body.into(),
                reply_to: Some([2; 16]),
            },
        }
    }

    #[test]
    fn round_trip_and_padding() {
        let e = text("hello");
        let p = e.seal().unwrap();
        assert_eq!(p.len() % PAD_BLOCK, 0);
        assert_eq!(Event::open(&p).unwrap(), e);
        // Short and slightly longer messages land in the same size class.
        assert_eq!(
            text("hi").seal().unwrap().len(),
            text("hello there").seal().unwrap().len()
        );
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            text(&"x".repeat(MAX_TEXT + 1)).seal(),
            Err(EventError::TooLong)
        );
        assert_eq!(text("   ").seal(), Err(EventError::Malformed));
        let mut e = text("hi");
        e.v = 9;
        assert_eq!(e.seal(), Err(EventError::Version(9)));
        assert_eq!(Event::open(b"no padding"), Err(EventError::Malformed));
        assert_eq!(Event::open(&[0; 160]), Err(EventError::Malformed));
        let mut p = text("hi").seal().unwrap();
        p[3] ^= 1;
        assert!(Event::open(&p).is_err());
    }
}
