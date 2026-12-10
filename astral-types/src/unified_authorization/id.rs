//! UUID byte and wire representation shared with DarkStar's unified model.

use std::{fmt, str::FromStr};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// A 16-byte object identifier in UUID network byte order.
///
/// Every byte sequence is representable. Existence, ownership and lifecycle
/// validity must be established separately by the authoritative owner.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AuthorizationId([u8; 16]);

impl AuthorizationId {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub const fn into_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// A requested identity-card/user-card pair, not a verified session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateIdentity {
    pub user_id: AuthorizationId,
    pub identity_card_id: AuthorizationId,
    pub user_card_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("expected a lowercase hyphenated UUID")]
pub struct ParseAuthorizationIdError;

impl FromStr for AuthorizationId {
    type Err = ParseAuthorizationIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let bytes = value.as_bytes();
        if bytes.len() != 36
            || !bytes.iter().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    *byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
                }
            })
        {
            return Err(ParseAuthorizationIdError);
        }
        Uuid::parse_str(value)
            .map(|uuid| Self(*uuid.as_bytes()))
            .map_err(|_| ParseAuthorizationIdError)
    }
}

impl fmt::Display for AuthorizationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Uuid::from_bytes(self.0).hyphenated().fmt(f)
    }
}

impl Serialize for AuthorizationId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AuthorizationId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_text_and_database_bytes_preserve_the_same_identity() {
        let bytes = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let text = "00112233-4455-6677-8899-aabbccddeeff";
        let id: AuthorizationId = text.parse().unwrap();
        assert_eq!(id.into_bytes(), bytes);
        assert_eq!(AuthorizationId::from_bytes(bytes).to_string(), text);
        assert_eq!(serde_json::to_string(&id).unwrap(), format!("\"{text}\""));
        assert_eq!(
            serde_json::from_str::<AuthorizationId>(&format!("\"{text}\"")).unwrap(),
            id
        );
    }

    #[test]
    fn noncanonical_and_numeric_identifiers_are_rejected() {
        for text in [
            "00112233-4455-6677-8899-AABBCCDDEEFF",
            "00112233445566778899aabbccddeeff",
            "{00112233-4455-6677-8899-aabbccddeeff}",
            "00112233-4455-6677-8899-aabbccddeefg",
            "42",
        ] {
            assert!(text.parse::<AuthorizationId>().is_err(), "{text}");
        }
        assert!(serde_json::from_str::<AuthorizationId>("42").is_err());
    }
}
