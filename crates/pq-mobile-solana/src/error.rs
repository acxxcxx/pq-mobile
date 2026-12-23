use core::fmt;

/// Why a derivation, parse or signature failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The bytes end before the structure does.
    Truncated,
    /// Bytes remain after the end of the structure.
    TrailingBytes,
    /// The first byte is not the v2 version byte (130).
    UnsupportedVersion(u8),
    /// A typed signature names a scheme this crate does not know.
    UnknownScheme(u8),
    /// The message breaks a rule of the format; the text says which.
    InvalidMessage(&'static str),
    /// A public key or signature has the wrong length.
    BadLength,
    /// No bump gives an off-curve address, or the given bump does not.
    AddressOnCurve,
    /// The signer's address is not among the message's required signers.
    NotASigner,
    /// The number of signatures differs from the number of required signers.
    SignatureCount,
    /// The signature does not verify for this address and message.
    BadSignature,
    /// The underlying ML-DSA operation failed.
    Crypto(pq_mobile_core::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input is truncated"),
            Self::TrailingBytes => f.write_str("trailing bytes after the end"),
            Self::UnsupportedVersion(v) => write!(f, "version byte {v} is not a v2 message"),
            Self::UnknownScheme(s) => write!(f, "unknown signature scheme {s}"),
            Self::InvalidMessage(why) => write!(f, "invalid message: {why}"),
            Self::BadLength => f.write_str("public key or signature has the wrong length"),
            Self::AddressOnCurve => f.write_str("typed signer address is on the curve"),
            Self::NotASigner => f.write_str("address is not a required signer of the message"),
            Self::SignatureCount => f.write_str("wrong number of signatures"),
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::Crypto(e) => write!(f, "ML-DSA operation failed: {e}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<pq_mobile_core::Error> for Error {
    fn from(e: pq_mobile_core::Error) -> Self {
        Self::Crypto(e)
    }
}
