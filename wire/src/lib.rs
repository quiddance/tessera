#![forbid(unsafe_code)]
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use curve25519_dalek::{edwards::CompressedEdwardsY, montgomery::MontgomeryPoint};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(feature = "sync-preview")]
pub mod collections;
pub mod http;
#[cfg(feature = "pairing-preview")]
pub mod reservation;

pub type Key = [u8; 32];
pub const ZERO: Key = [0; 32];
pub const SUITE: &str = "QUiDDANCE-V1";
#[derive(thiserror::Error, Debug, PartialEq)]
pub enum Error {
    #[error("invalid message")]
    Invalid,
    #[error("authorization refused")]
    Denied,
    #[error("membership conflict")]
    Conflict,
    #[error("secure storage unavailable")]
    Storage,
    #[error("service unavailable")]
    Offline,
    #[error("entropy unavailable")]
    Entropy,
    #[error("capability unavailable")]
    Unsupported,
}
pub type Result<T> = std::result::Result<T, Error>;
use Error::*;
impl From<minicbor::decode::Error> for Error {
    fn from(_: minicbor::decode::Error) -> Self {
        Invalid
    }
}
pub fn random() -> Result<Key> {
    let mut v = ZERO;
    getrandom::fill(&mut v).map_err(|_| Entropy)?;
    Ok(v)
}
pub fn hash(b: &[u8]) -> Key {
    Sha256::digest(b).into()
}
pub fn encode(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}
pub fn decode(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Invalid)
}
pub fn key(s: &str) -> Result<Key> {
    decode(s)?.try_into().map_err(|_| Invalid)
}
pub fn bytes(d: &mut Decoder<'_>) -> Result<Key> {
    d.bytes()?.try_into().map_err(|_| Invalid)
}
pub fn provider(p: &str) -> Result<&str> {
    let host = p.strip_prefix("https://").ok_or(Invalid)?;
    if host.len() > 253
        || !host.contains('.')
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || !host.ends_with(|c: char| c.is_ascii_lowercase())
    {
        return Err(Invalid);
    }
    Ok(host)
}
/// HTTPS origins only. Never derive the signed audience from request headers.
#[derive(Clone, Debug)]
pub struct FolioOrigins {
    owner: String,
    viewer: String,
}

impl FolioOrigins {
    pub fn new(owner: &str, viewer: &str) -> Result<Self> {
        if owner == viewer {
            return Err(Invalid);
        }
        for origin in [owner, viewer] {
            let host = provider(origin)?;
            let suffix = host.rsplit('.').next().ok_or(Invalid)?;
            if matches!(
                suffix,
                "localhost" | "local" | "internal" | "invalid" | "onion"
            ) || suffix.len() < 2
                || !suffix.bytes().all(|b| b.is_ascii_lowercase())
            {
                return Err(Invalid);
            }
        }
        Ok(Self {
            owner: owner.into(),
            viewer: viewer.into(),
        })
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn viewer(&self) -> &str {
        &self.viewer
    }
}

#[test]
fn isolated_folio_origins() {
    let owner = "https://owner.folio.example";
    assert!(FolioOrigins::new(owner, "https://read.folio.example").is_ok());
    for bad in [
        "",
        owner,
        "http://read.example",
        "https://127.0.0.1",
        "https://[::1]",
        "https://identity.localhost",
        "https://reader.local",
        "https://user@read.example",
        "https://read.example:443",
        "https://read.example/",
        "https://read.example?foo",
        "https://read.example#foo",
        "https://READ.example",
        "https://0x7f.0xff",
    ] {
        assert!(FolioOrigins::new(owner, bad).is_err());
        assert!(FolioOrigins::new(bad, owner).is_err());
    }
}

pub fn verify(k: Key, msg: &[u8], sig: &[u8]) -> Result<()> {
    let pk = VerifyingKey::from_bytes(&k).map_err(|_| Invalid)?;
    pk.verify_strict(msg, &Signature::from_slice(sig).map_err(|_| Invalid)?)
        .map_err(|_| Denied)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    pub sign: Key,
    pub kem: Key,
}
impl Keys {
    pub const NONE: Self = Self {
        sign: ZERO,
        kem: ZERO,
    };
    fn check(self) -> Result<()> {
        let p = CompressedEdwardsY(self.sign).decompress().ok_or(Invalid)?;
        let mut modulus = [255; 32];
        modulus[31] = 127;
        modulus[0] = 237;
        if p.compress().to_bytes() != self.sign
            || p.is_small_order()
            || !p.is_torsion_free()
            || self.kem.iter().rev().ge(modulus.iter().rev())
            || MontgomeryPoint(self.kem).mul_clamped(ZERO).to_bytes() == ZERO
            || self.sign == self.kem
        {
            return Err(Invalid);
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub struct Device {
    pub keys: Keys,
    pub rights: u8,
}
#[derive(Clone, Debug)]
pub struct Event {
    pub origin: String,
    pub op: String,
    pub id: Key,
    pub prev: Key,
    pub revision: u64,
    pub actor: Key,
    pub target: Key,
    pub keys: Keys,
    pub rights: u8,
    pub recovery: Keys,
    pub generation: u64,
}
impl Event {
    pub fn inspect(record: &[u8]) -> Result<Self> {
        Self::parse(record).map(|(event, _)| event)
    }
    pub fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new(Vec::new());
        e.array(15)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(SUITE)
            .unwrap()
            .str(&self.origin)
            .unwrap()
            .str(&self.op)
            .unwrap()
            .bytes(&self.id)
            .unwrap()
            .bytes(&self.prev)
            .unwrap()
            .u64(self.revision)
            .unwrap()
            .bytes(&self.actor)
            .unwrap()
            .bytes(&self.target)
            .unwrap()
            .bytes(&self.keys.sign)
            .unwrap()
            .bytes(&self.keys.kem)
            .unwrap()
            .u8(self.rights)
            .unwrap()
            .bytes(&self.recovery.sign)
            .unwrap()
            .bytes(&self.recovery.kem)
            .unwrap()
            .u64(self.generation)
            .unwrap();
        e.into_writer()
    }
    pub fn sign(&self, sk: &SigningKey) -> Vec<u8> {
        let body = self.body();
        let mut e = Encoder::new(Vec::new());
        e.array(2)
            .unwrap()
            .bytes(&body)
            .unwrap()
            .bytes(&sk.sign(&body).to_bytes())
            .unwrap();
        e.into_writer()
    }
    fn parse(record: &[u8]) -> Result<(Self, &[u8])> {
        if record.len() > 2048 {
            return Err(Invalid);
        }
        let mut outer = Decoder::new(record);
        if outer.array()? != Some(2) {
            return Err(Invalid);
        }
        let body = outer.bytes()?;
        let sig = outer.bytes()?;
        let mut d = Decoder::new(body);
        if d.array()? != Some(15) || d.u8()? != 1 || d.str()? != SUITE {
            return Err(Invalid);
        }
        let event = Self {
            origin: d.str()?.into(),
            op: d.str()?.into(),
            id: bytes(&mut d)?,
            prev: bytes(&mut d)?,
            revision: d.u64()?,
            actor: bytes(&mut d)?,
            target: bytes(&mut d)?,
            keys: Keys {
                sign: bytes(&mut d)?,
                kem: bytes(&mut d)?,
            },
            rights: d.u8()?,
            recovery: Keys {
                sign: bytes(&mut d)?,
                kem: bytes(&mut d)?,
            },
            generation: d.u64()?,
        };
        let mut canonical = Encoder::new(Vec::new());
        canonical
            .array(2)
            .unwrap()
            .bytes(&event.body())
            .unwrap()
            .bytes(sig)
            .unwrap();
        if canonical.into_writer() != record || sig.len() != 64 || event.rights > 7 {
            return Err(Invalid);
        }
        Ok((event, sig))
    }
}
#[derive(Clone, Debug)]
pub struct Chain {
    pub id: Key,
    pub head: Key,
    pub revision: u64,
    pub recovery: Keys,
    pub generation: u64,
    pub devices: BTreeMap<Key, Device>,
    pub origin: String,
    used: std::collections::BTreeSet<Key>,
}
impl Chain {
    pub fn read(origin: &str, records: &[Vec<u8>], pin: Option<(u64, Key)>) -> Result<Self> {
        provider(origin)?;
        if records.is_empty() || records.len() > http::LEGACY_LIMIT {
            return Err(Invalid);
        }
        if let Some((n, h)) = pin
            && (n == 0 || n > records.len() as u64 || hash(&records[n as usize - 1]) != h)
        {
            return Err(Conflict);
        }
        let mut s = Self {
            id: ZERO,
            head: ZERO,
            revision: 0,
            recovery: Keys::NONE,
            generation: 0,
            devices: BTreeMap::new(),
            origin: origin.to_owned(),
            used: Default::default(),
        };
        for r in records {
            s.apply(r)?;
        }
        Ok(s)
    }
    pub fn next(&self, r: &[u8]) -> Result<Self> {
        self.clone().advance(r)
    }
    /// Consume the old state. A partially validated transition never escapes.
    pub fn advance(mut self, r: &[u8]) -> Result<Self> {
        self.apply(r)?;
        Ok(self)
    }
    /// Private local cache format. Never send this representation to a peer.
    pub fn checkpoint(&self) -> Vec<u8> {
        let mut e = Encoder::new(Vec::new());
        e.array(10)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(&self.origin)
            .unwrap()
            .bytes(&self.id)
            .unwrap()
            .u64(self.revision)
            .unwrap()
            .bytes(&self.head)
            .unwrap()
            .u64(self.generation)
            .unwrap()
            .bytes(&self.recovery.sign)
            .unwrap()
            .bytes(&self.recovery.kem)
            .unwrap()
            .array(self.devices.len() as u64)
            .unwrap();
        for (id, d) in &self.devices {
            e.array(4)
                .unwrap()
                .bytes(id)
                .unwrap()
                .bytes(&d.keys.sign)
                .unwrap()
                .bytes(&d.keys.kem)
                .unwrap()
                .u8(d.rights)
                .unwrap();
        }
        e.array(self.used.len() as u64).unwrap();
        for k in &self.used {
            e.bytes(k).unwrap();
        }
        e.into_writer()
    }
    /// Only for plaintext authenticated by the local store. Network histories must
    /// pass through read/advance, even when a server supplies a matching head.
    pub fn restore_local(origin: &str, input: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(input);
        if d.array()? != Some(10) || d.u8()? != 1 || d.str()? != origin {
            return Err(Invalid);
        }
        let id = bytes(&mut d)?;
        let revision = d.u64()?;
        let head = bytes(&mut d)?;
        let generation = d.u64()?;
        let recovery = Keys {
            sign: bytes(&mut d)?,
            kem: bytes(&mut d)?,
        };
        if revision == 0 || revision > i64::MAX as u64 || generation == 0 || generation > revision {
            return Err(Invalid);
        }
        let mut devices = BTreeMap::new();
        for _ in 0..d.array()?.ok_or(Invalid)? {
            if d.array()? != Some(4) {
                return Err(Invalid);
            }
            let device = bytes(&mut d)?;
            let keys = Keys {
                sign: bytes(&mut d)?,
                kem: bytes(&mut d)?,
            };
            let rights = d.u8()?;
            if rights > 7 || devices.insert(device, Device { keys, rights }).is_some() {
                return Err(Invalid);
            }
        }
        let mut used = std::collections::BTreeSet::new();
        for _ in 0..d.array()?.ok_or(Invalid)? {
            if !used.insert(bytes(&mut d)?) {
                return Err(Invalid);
            }
        }
        if d.position() != input.len()
            || !used.contains(&recovery.sign)
            || !used.contains(&recovery.kem)
            || devices.iter().any(|(id, device)| {
                !used.contains(id)
                    || !used.contains(&device.keys.sign)
                    || !used.contains(&device.keys.kem)
            })
        {
            return Err(Invalid);
        }
        Ok(Self {
            id,
            head,
            revision,
            recovery,
            generation,
            devices,
            used,
            origin: origin.into(),
        })
    }
    fn apply(&mut self, r: &[u8]) -> Result<()> {
        let (e, sig) = Event::parse(r)?;
        if self.revision >= i64::MAX as u64
            || e.id != self.id
            || e.origin != self.origin
            || e.prev != self.head
            || e.revision != self.revision + 1
        {
            return Err(Conflict);
        }
        let op = e.op.as_str();
        let signer = match op {
            "create" if self.revision == 0 && e.actor == ZERO => e.keys.sign,
            "recover" if self.revision > 0 && !self.devices.is_empty() && e.actor == ZERO => {
                self.recovery.sign
            }
            #[cfg(feature = "pairing-preview")]
            "enroll" => self.device(e.actor, 1)?.keys.sign,
            "rotate" | "revoke" | "permissions" | "close" => self.device(e.actor, 1)?.keys.sign,
            _ => return Err(Denied),
        };
        verify(signer, &e.body(), sig)?;
        if matches!(op, "create" | "rotate") {
            if e.generation != self.generation + 1 {
                return Err(Invalid);
            }
            e.recovery.check()?;
            if !self.used.insert(e.recovery.sign) || !self.used.insert(e.recovery.kem) {
                return Err(Invalid);
            }
            self.recovery = e.recovery;
            self.generation = e.generation;
        } else if e.recovery != self.recovery || e.generation != self.generation {
            return Err(Denied);
        }
        if matches!(op, "create" | "recover" | "enroll") {
            e.keys.check()?;
            if e.target == ZERO
                || e.rights != if op == "enroll" { 4 } else { 7 }
                || !self.used.insert(e.target)
                || !self.used.insert(e.keys.sign)
                || !self.used.insert(e.keys.kem)
            {
                return Err(Invalid);
            }
            if op != "enroll" {
                self.devices.clear();
            }
            self.devices.insert(
                e.target,
                Device {
                    keys: e.keys,
                    rights: e.rights,
                },
            );
        } else {
            if e.keys != Keys::NONE || (op != "permissions" && e.rights != 0) {
                return Err(Invalid);
            }
            match op {
                "revoke" => {
                    self.devices.remove(&e.target).ok_or(Denied)?;
                }
                "permissions" => self.devices.get_mut(&e.target).ok_or(Denied)?.rights = e.rights,
                "close" if e.target == ZERO => self.devices.clear(),
                "rotate" if e.target == ZERO => {}
                _ => return Err(Invalid),
            }
            if op != "close" && !self.devices.values().any(|d| d.rights & 1 == 1) {
                return Err(Denied);
            }
        }
        self.head = hash(r);
        self.revision += 1;
        if self.revision == 1 {
            self.id = self.head
        }
        Ok(())
    }
    pub fn device(&self, id: Key, mask: u8) -> Result<&Device> {
        self.devices
            .get(&id)
            .filter(|d| d.rights & mask == mask)
            .ok_or(Denied)
    }
}
pub fn proof(
    origin: &str,
    purpose: &str,
    id: Key,
    device: Key,
    challenge: Key,
    head: Key,
) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.array(8)
        .unwrap()
        .u8(1)
        .unwrap()
        .str(SUITE)
        .unwrap()
        .str(origin)
        .unwrap()
        .str(purpose)
        .unwrap()
        .bytes(&id)
        .unwrap()
        .bytes(&device)
        .unwrap()
        .bytes(&challenge)
        .unwrap()
        .bytes(&head)
        .unwrap();
    e.into_writer()
}
