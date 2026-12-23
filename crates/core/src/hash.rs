//! Типы хешей с hex-представлением.
//!
//! В бинарных форматах (MessagePack, SQLite `BLOB`) хранятся сырые байты,
//! в человекочитаемых (JSON/TOML-экспорт отчёта) — строкой в нижнем регистре.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashParseError {
    #[error("{p}{expected}, {g}{got}", p = crate::i18n::t("ожидалось hex-символов: ", "expected hex characters: "), g = crate::i18n::t("получено ", "got "))]
    Length { expected: usize, got: usize },
    #[error("{p}{0:?}", p = crate::i18n::t("недопустимый hex-символ ", "invalid hex character "))]
    InvalidChar(char),
}

fn decode_hex<const N: usize>(s: &str) -> Result<[u8; N], HashParseError> {
    let s = s.trim();
    if s.len() != N * 2 {
        return Err(HashParseError::Length { expected: N * 2, got: s.len() });
    }
    let nibble = |c: u8| -> Result<u8, HashParseError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(HashParseError::InvalidChar(c as char)),
        }
    };
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Ok(out)
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

macro_rules! hash_type {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            pub const LEN: usize = $len;

            pub fn from_slice(bytes: &[u8]) -> Option<Self> {
                <[u8; $len]>::try_from(bytes).ok().map(Self)
            }

            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_hex(f, &self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "("))?;
                write_hex(f, &self.0)?;
                write!(f, ")")
            }
        }

        impl FromStr for $name {
            type Err = HashParseError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                decode_hex::<$len>(s).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.collect_str(self)
                } else {
                    s.serialize_bytes(&self.0)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                use serde::de::Error;
                if d.is_human_readable() {
                    let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                    s.parse().map_err(D::Error::custom)
                } else {
                    let b = <serde_bytes_compat::ByteBuf>::deserialize(d)?;
                    Self::from_slice(&b.0).ok_or_else(|| D::Error::invalid_length(b.0.len(), &stringify!($len)))
                }
            }
        }
    };
}

hash_type!(
    /// SHA-256 — основной идентификатор файла во всех модулях.
    Sha256, 32
);
hash_type!(
    /// MD5 — только для совместимости с фидами, которые публикуют лишь MD5
    /// (например, VirusShare). Никогда не используется как самостоятельный вердикт.
    Md5, 16
);

/// Минимальный аналог `serde_bytes::ByteBuf`, чтобы не тянуть зависимость:
/// принимает и `bytes`, и последовательность `u8` (как пишет rmp-serde).
mod serde_bytes_compat {
    use serde::de::{Deserialize, Deserializer, SeqAccess, Visitor};
    use std::fmt;

    pub struct ByteBuf(pub Vec<u8>);

    impl<'de> Deserialize<'de> for ByteBuf {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = ByteBuf;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("byte array")
                }
                fn visit_bytes<E>(self, v: &[u8]) -> Result<ByteBuf, E> {
                    Ok(ByteBuf(v.to_vec()))
                }
                fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<ByteBuf, E> {
                    Ok(ByteBuf(v))
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ByteBuf, A::Error> {
                    let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(32).min(64));
                    while let Some(b) = seq.next_element::<u8>()? {
                        out.push(b);
                    }
                    Ok(ByteBuf(out))
                }
            }
            d.deserialize_bytes(V)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn sha256_hex_roundtrip() {
        let h: Sha256 = EMPTY_SHA256.parse().unwrap();
        assert_eq!(h.to_string(), EMPTY_SHA256);
        assert_eq!(EMPTY_SHA256.to_uppercase().parse::<Sha256>().unwrap(), h);
    }

    #[test]
    fn sha256_rejects_garbage() {
        assert!(matches!("abc".parse::<Sha256>(), Err(HashParseError::Length { .. })));
        let bad = format!("{}zz", &EMPTY_SHA256[..62]);
        assert!(matches!(bad.parse::<Sha256>(), Err(HashParseError::InvalidChar('z'))));
    }

    #[test]
    fn sha256_serde_both_forms() {
        let h: Sha256 = EMPTY_SHA256.parse().unwrap();
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(json, format!("\"{EMPTY_SHA256}\""));
        assert_eq!(serde_json::from_str::<Sha256>(&json).unwrap(), h);

        let mp = rmp_serde::to_vec(&h).unwrap();
        assert!(mp.len() < 40, "в бинарном виде — сырые 32 байта");
        assert_eq!(rmp_serde::from_slice::<Sha256>(&mp).unwrap(), h);
    }
}
