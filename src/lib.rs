pub mod client;
mod device_info;
pub use device_info::DeviceInfo;
pub mod operation;
pub mod pairing;
mod reconcile;
pub mod store;
use Error::*;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use hpke::{Kem, Serializable, kem::X25519HkdfSha256};
use minicbor::{Decoder, Encoder};
use sha2::Sha256;
pub use tessera_wire as wire;
use tessera_wire::*;
use zeroize::Zeroizing;
fn public(sign: &SigningKey, kem: &Key) -> Keys {
    let (_, pk) = X25519HkdfSha256::derive_keypair(kem);
    Keys {
        sign: sign.verifying_key().to_bytes(),
        kem: pk.to_bytes().into(),
    }
}
pub struct Kit {
    origin: String,
    id: Key,
    generation: u64,
    secret: Zeroizing<Key>,
}
impl Kit {
    fn signing(&self) -> Result<SigningKey> {
        Ok(SigningKey::from_bytes(
            &*self.derive(b"QUiDDANCE-V1/recovery/sign")?,
        ))
    }
    fn derive(&self, label: &[u8]) -> Result<Zeroizing<Key>> {
        let mut seed = Zeroizing::new(ZERO);
        Hkdf::<Sha256>::new(Some(&hash(self.origin.as_bytes())), self.secret.as_ref())
            .expand(label, seed.as_mut())
            .map_err(|_| Invalid)?;
        Ok(seed)
    }
    fn keys(&self) -> Result<Keys> {
        Ok(public(
            &self.signing()?,
            &*self.derive(b"QUiDDANCE-V1/recovery/kem")?,
        ))
    }
    pub fn export(&self) -> Zeroizing<String> {
        let mut e = Encoder::new(Vec::with_capacity(1024));
        e.array(6)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(SUITE)
            .unwrap()
            .str(&self.origin)
            .unwrap()
            .bytes(&self.id)
            .unwrap()
            .u64(self.generation)
            .unwrap()
            .bytes(self.secret.as_ref())
            .unwrap();
        let mut body = Zeroizing::new(e.into_writer());
        let check = hash(&body);
        body.extend(check);
        Zeroizing::new(encode(&body))
    }
    pub fn parse(origin: &str, s: &str) -> Result<Self> {
        provider(origin)?;
        if !(128..=1024).contains(&s.len()) {
            return Err(Invalid);
        }
        let b = Zeroizing::new(decode(s)?);
        let (body, sum) = b.split_at(b.len().checked_sub(32).ok_or(Invalid)?);
        if hash(body) != sum {
            return Err(Invalid);
        }
        let mut d = Decoder::new(body);
        if d.array()? != Some(6) || d.u8()? != 1 || d.str()? != SUITE || d.str()? != origin {
            return Err(Invalid);
        }
        let k = Self {
            origin: origin.into(),
            id: bytes(&mut d)?,
            generation: d.u64()?,
            secret: Zeroizing::new(bytes(&mut d)?),
        };
        if !(1..=i64::MAX as u64).contains(&k.generation)
            || k.id == ZERO
            || k.export().as_str() != s
        {
            return Err(Invalid);
        }
        Ok(k)
    }
}
#[derive(Clone)]
struct Local {
    deferred: bool,
    checkpoint: Option<Chain>,
    device_name: Zeroizing<String>,
    peers: std::collections::BTreeMap<Key, DeviceInfo>,
    device: Key,
    sign: Zeroizing<Key>,
    kem: Zeroizing<Key>,
    id: Key,
    head: Key,
    revision: u64,
    pending: Vec<u8>,
}
// Display only. An empty name removes the override. No control or directional formatting.
fn valid_device_name(name: &str) -> bool {
    name.len() <= 96 && name == name.trim() && !name.chars().any(|c| c.is_control() ||
        matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

impl Local {
    fn fresh() -> Result<Self> {
        Ok(Self {
            checkpoint: None,
            deferred: false,
            device_name: Zeroizing::new(String::new()),
            peers: Default::default(),
            device: random()?,
            sign: Zeroizing::new(random()?),
            kem: Zeroizing::new(random()?),
            id: ZERO,
            head: ZERO,
            revision: 0,
            pending: vec![],
        })
    }
    fn signing(&self) -> SigningKey {
        SigningKey::from_bytes(&self.sign)
    }
    fn keys(&self) -> Keys {
        public(&self.signing(), &self.kem)
    }
    fn pin(&self) -> Option<(u64, Key)> {
        (self.revision > 0).then_some((self.revision, self.head))
    }
}
#[cfg(feature = "native")]
pub mod ffi;

#[cfg(test)]
mod tests;
