//! Preview messages prove possession of a proposed signing key only.
use super::*;
use serde::{Deserialize, Serialize};

pub const TTL: u64 = 120;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub session: String,
    pub expires: u64,
    pub head: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join {
    pub offer: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub session: String,
    pub expires: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub offer: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    pub session: Key,
    pub expires: u64,
}
impl Ticket {
    pub fn check(self, now: u64) -> Result<Self> {
        if self.session == ZERO
            || self.expires > i64::MAX as u64
            || self.expires <= now
            || self.expires - now > TTL
        {
            return Err(Denied);
        }
        Ok(self)
    }
    pub fn receipt(self, offer: Option<String>) -> Receipt {
        Receipt {
            session: encode(&self.session),
            expires: self.expires,
            offer,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub device: Key,
    pub keys: Keys,
}
impl Peer {
    pub fn check(self) -> Result<Self> {
        if self.device == ZERO || self.device == self.keys.sign || self.device == self.keys.kem {
            return Err(Invalid);
        }
        self.keys.check()?;
        Ok(self)
    }
    pub fn check_new(self, chain: &Chain) -> Result<()> {
        self.check()?;
        if [self.device, self.keys.sign, self.keys.kem]
            .iter()
            .any(|k| chain.used.contains(k))
        {
            return Err(Conflict);
        }
        Ok(())
    }
}
fn body(origin: &str, t: Ticket, p: Peer) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.array(9)
        .unwrap()
        .u8(1)
        .unwrap()
        .str(SUITE)
        .unwrap()
        .str(origin)
        .unwrap()
        .str("pair-join")
        .unwrap()
        .bytes(&t.session)
        .unwrap()
        .u64(t.expires)
        .unwrap()
        .bytes(&p.device)
        .unwrap()
        .bytes(&p.keys.sign)
        .unwrap()
        .bytes(&p.keys.kem)
        .unwrap();
    e.into_writer()
}
fn wrap(body: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.array(2).unwrap().bytes(body).unwrap().bytes(sig).unwrap();
    e.into_writer()
}
pub fn sign_join(origin: &str, t: Ticket, peer: Peer, sk: &SigningKey) -> Result<Vec<u8>> {
    provider(origin)?;
    if sk.verifying_key().to_bytes() != peer.keys.sign {
        return Err(Invalid);
    }
    let b = body(origin, t, peer.check()?);
    Ok(wrap(&b, &sk.sign(&b).to_bytes()))
}
pub fn verify_join(origin: &str, raw: &[u8], now: u64) -> Result<(Ticket, Peer)> {
    provider(origin)?;
    if raw.len() > 768 {
        return Err(Invalid);
    }
    let mut outer = Decoder::new(raw);
    if outer.array()? != Some(2) {
        return Err(Invalid);
    }
    let b = outer.bytes()?;
    let sig = outer.bytes()?;
    let mut d = Decoder::new(b);
    if d.array()? != Some(9)
        || d.u8()? != 1
        || d.str()? != SUITE
        || d.str()? != origin
        || d.str()? != "pair-join"
    {
        return Err(Invalid);
    }
    let t = Ticket {
        session: bytes(&mut d)?,
        expires: d.u64()?,
    }
    .check(now)?;
    let peer = Peer {
        device: bytes(&mut d)?,
        keys: Keys {
            sign: bytes(&mut d)?,
            kem: bytes(&mut d)?,
        },
    }
    .check()?;
    if sig.len() != 64 || wrap(&body(origin, t, peer), sig) != raw {
        return Err(Invalid);
    }
    verify(peer.keys.sign, b, sig)?;
    Ok((t, peer))
}

/// Poll result for step 3 when the owner has already started the next round.
/// Never a valid confirmation (32 bytes), or a writable frame.
pub const RETRY_CODE: &[u8] = &[0];
pub const ROUND_SECONDS: u64 = 2;

fn initial_round(round: &u8) -> bool {
    *round == 0
}

/// Single-assignment mailbox per round. Even frames come from the joining device.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub session: String,
    pub expires: u64,
    #[serde(default, skip_serializing_if = "initial_round")]
    pub round: u8,
    pub step: u8,
    pub payload: String,
    pub record: Option<String>,
}

/// Optional encrypted peer metadata is padded to one fixed-size field.
pub const PROFILE_BYTES: usize = 256;
pub const PROFILE_READY_BYTES: usize = 32 + PROFILE_BYTES + 40;
