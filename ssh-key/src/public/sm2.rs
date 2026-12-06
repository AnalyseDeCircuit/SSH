//! SM2 public keys as encoded by openEuler OpenSSH.

use crate::{Algorithm, Error, Result, Signature};
use encoding::{CheckedSum, Decode, Decoder, Encode, Reader, Writer};
use signature::Verifier;
use sm2::{dsa, elliptic_curve::sec1::ToSec1Point};

const SM2_CURVE: &str = "sm2";
pub(crate) const SM2_USER_ID: &str = "1234567812345678";

/// Public key on the SM2 curve (`sm2p256v1`).
#[derive(Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct Sm2PublicKey([u8; 65]);

impl Sm2PublicKey {
    /// Parse an uncompressed SEC1 point on the SM2 curve.
    ///
    /// # Errors
    /// Returns [`Error::PublicKey`] if the point is invalid.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; 65] = bytes.try_into().map_err(|_| Error::PublicKey)?;
        if bytes[0] != 0x04 || sm2::PublicKey::from_sec1_bytes(&bytes).is_err() {
            return Err(Error::PublicKey);
        }
        Ok(Self(bytes))
    }

    /// Borrow the uncompressed SEC1 point.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.0
    }
}

impl From<sm2::PublicKey> for Sm2PublicKey {
    #[allow(
        clippy::missing_panics_doc,
        reason = "validated points encode to 65 bytes"
    )]
    fn from(key: sm2::PublicKey) -> Self {
        let point = key.as_affine().to_sec1_point(false);
        Self(point.as_bytes().try_into().expect("uncompressed SM2 point"))
    }
}

impl Decode for Sm2PublicKey {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        if reader.read_string(&mut [0; 3])? != SM2_CURVE {
            return Err(Error::FormatEncoding);
        }
        let mut bytes = [0u8; 65];
        reader.read_prefixed(|reader| reader.read(&mut bytes))?;
        Self::from_sec1_bytes(&bytes)
    }
}

impl Encode for Sm2PublicKey {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [SM2_CURVE.encoded_len()?, self.0.as_slice().encoded_len()?].checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        SM2_CURVE.encode(writer)?;
        self.0.as_slice().encode(writer)
    }
}

impl Verifier<Signature> for Sm2PublicKey {
    fn verify(&self, message: &[u8], signature: &Signature) -> signature::Result<()> {
        if signature.algorithm() != Algorithm::Sm2 {
            return Err(signature::Error::new());
        }
        let key = dsa::VerifyingKey::from_sec1_bytes(SM2_USER_ID, &self.0)?;
        key.verify(message, &dsa::Signature::from_der(signature.as_bytes())?)
    }
}
