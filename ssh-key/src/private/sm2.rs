//! SM2 private keys as encoded by openEuler OpenSSH.

use crate::{
    Algorithm, Error, Mpint, Result, Signature,
    public::{SM2_USER_ID, Sm2PublicKey},
};
use ctutils::{Choice, CtEq};
use encoding::{CheckedSum, Decode, Decoder, Encode, Reader, Writer};
use rand_core::CryptoRng;
use signature::Signer;
use sm2::{
    FieldBytes, Scalar, SecretKey, dsa,
    elliptic_curve::Generate,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// SM2 signing key and its corresponding public key.
#[derive(Clone, Debug)]
pub struct Sm2Keypair {
    public: Sm2PublicKey,
    private: SecretKey,
}

// The RustCrypto SecretKey zeroizes the private scalar on drop.
impl ZeroizeOnDrop for Sm2Keypair {}

impl Sm2Keypair {
    /// Generate an SM2 keypair.
    pub fn random(rng: &mut (impl CryptoRng + ?Sized)) -> Self {
        loop {
            if let Ok(key) = Self::try_from(SecretKey::generate_from_rng(rng)) {
                return key;
            }
        }
    }

    pub(super) fn private_bytes(&self) -> Zeroizing<FieldBytes> {
        Zeroizing::new(self.private.to_bytes())
    }

    fn private_mpint(&self) -> encoding::Result<Zeroizing<Mpint>> {
        Mpint::from_bytes(self.private_bytes().as_slice()).map(Zeroizing::new)
    }
}

impl TryFrom<SecretKey> for Sm2Keypair {
    type Error = Error;

    fn try_from(private: SecretKey) -> Result<Self> {
        // Signing requires the inverse of 1 + d modulo the curve order.
        if bool::from(private.as_scalar_value().is_zero())
            || *private.to_nonzero_scalar() == -Scalar::ONE
        {
            return Err(Error::Crypto);
        }
        Ok(Self {
            public: private.public_key().into(),
            private,
        })
    }
}

impl From<&Sm2Keypair> for Sm2PublicKey {
    fn from(keypair: &Sm2Keypair) -> Self {
        keypair.public.clone()
    }
}

impl CtEq for Sm2Keypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        // RustCrypto's SecretKey equality is constant-time.
        Choice::from(u8::from(self.private == other.private))
    }
}

impl PartialEq for Sm2Keypair {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Sm2Keypair {}

impl Decode for Sm2Keypair {
    type Error = Error;

    fn decode(reader: &mut Decoder<impl Reader>) -> Result<Self> {
        let public = Sm2PublicKey::decode(reader)?;
        let scalar = Zeroizing::new(Mpint::decode(reader)?);
        let bytes = scalar.as_bytes();
        if bytes.is_empty() {
            return Err(Error::Crypto);
        }
        let mut padded = Zeroizing::new(FieldBytes::default());
        let offset = padded.len().checked_sub(bytes.len()).ok_or(Error::Crypto)?;
        padded[offset..].copy_from_slice(bytes);
        let private = SecretKey::from_bytes(&padded).map_err(|_| Error::Crypto)?;
        let keypair = Self::try_from(private)?;
        if keypair.public != public {
            return Err(Error::PublicKey);
        }
        Ok(keypair)
    }
}

impl Encode for Sm2Keypair {
    fn encoded_len(&self) -> encoding::Result<usize> {
        [
            self.public.encoded_len()?,
            self.private_mpint()?.encoded_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.public.encode(writer)?;
        self.private_mpint()?.encode(writer)
    }
}

impl Signer<Signature> for Sm2Keypair {
    fn try_sign(&self, message: &[u8]) -> signature::Result<Signature> {
        let key = dsa::SigningKey::new(SM2_USER_ID, &self.private)?;
        let signature: dsa::Signature = key.try_sign(message)?;
        Ok(Signature::new(
            Algorithm::Sm2,
            signature.to_der().as_bytes(),
        )?)
    }
}
