//! Preview collection grants. One signature covers the complete sorted
//! recipient set, the membership head and the encrypted checkpoint.
use super::*;
use serde::{Deserialize, Serialize};

pub const ROUTE: &str = "/v1/sync-keys";
pub const MAX_RECIPIENTS: usize = 32;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub profile: u32,
    pub schema: String,
    pub epoch: u64,
    pub revision: u64,
    pub head: String,
    pub author: String,
    pub previous: String,
    pub frontier: u32,
    pub before: String,
    pub after: String,
    pub commitment: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    pub device: String,
    pub writable: bool,
    pub enc: String,
    pub ciphertext: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub header: Header,
    pub recipients: Vec<Recipient>,
    pub signature: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Distribution {
    pub manifest: Manifest,
    pub checkpoint: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Operation {
    Publish { distribution: Box<Distribution> },
    Fetch { profile: u32 },
}

impl Header {
    pub fn context(&self, chain: &Chain) -> Result<Vec<u8>> {
        if self.profile == 0
            || self.epoch == 0
            || self.epoch > i64::MAX as u64
            || self.revision != chain.revision
            || key(&self.head)? != chain.head
            || self.schema.is_empty()
            || self.schema.len() > 96
            || !self
                .schema
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-./_".contains(&c))
            || (self.epoch == 1) != (key(&self.previous)? == ZERO)
            || (self.epoch == 1 && self.frontier != 0)
        {
            return Err(Invalid);
        }
        let author = key(&self.author)?;
        chain.device(author, 5)?;
        let mut out = Encoder::new(Vec::new());
        out.array(16)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(SUITE)
            .unwrap()
            .str(&chain.origin)
            .unwrap()
            .str("collection-grants")
            .unwrap()
            .bytes(&chain.id)
            .unwrap()
            .u32(self.profile)
            .unwrap()
            .str(&self.schema)
            .unwrap()
            .u64(self.epoch)
            .unwrap()
            .u64(self.revision)
            .unwrap()
            .bytes(&chain.head)
            .unwrap()
            .bytes(&author)
            .unwrap()
            .bytes(&key(&self.previous)?)
            .unwrap()
            .u32(self.frontier)
            .unwrap()
            .bytes(&key(&self.before)?)
            .unwrap()
            .bytes(&key(&self.after)?)
            .unwrap()
            .bytes(&key(&self.commitment)?)
            .unwrap();
        Ok(out.into_writer())
    }
}

pub fn envelope_context(header: &[u8], device: Key, writable: bool) -> Vec<u8> {
    let mut out = Encoder::new(Vec::new());
    out.array(4)
        .unwrap()
        .str("collection-envelope")
        .unwrap()
        .bytes(header)
        .unwrap()
        .bytes(&device)
        .unwrap()
        .bool(writable)
        .unwrap();
    out.into_writer()
}

impl Manifest {
    pub fn transcript(&self, chain: &Chain) -> Result<Vec<u8>> {
        if self.recipients.is_empty() || self.recipients.len() > MAX_RECIPIENTS {
            return Err(Invalid);
        }
        let header = self.header.context(chain)?;
        let mut out = Encoder::new(Vec::new());
        out.array(2)
            .unwrap()
            .bytes(&header)
            .unwrap()
            .array(self.recipients.len() as u64)
            .unwrap();
        let mut last = None;
        let mut includes_author = false;
        for recipient in &self.recipients {
            let id = key(&recipient.device)?;
            chain.device(id, 4)?;
            if last.is_some_and(|prev| prev >= id) {
                return Err(Invalid);
            }
            last = Some(id);
            if recipient.device == self.header.author && recipient.writable {
                includes_author = true;
            }
            let ciphertext = decode(&recipient.ciphertext)?;
            if ciphertext.len() != 48 {
                return Err(Invalid);
            }
            out.array(3)
                .unwrap()
                .bytes(&envelope_context(&header, id, recipient.writable))
                .unwrap()
                .bytes(&key(&recipient.enc)?)
                .unwrap()
                .bytes(&ciphertext)
                .unwrap();
        }
        if !includes_author {
            return Err(Denied);
        }
        Ok(out.into_writer())
    }

    pub fn verify(&self, chain: &Chain) -> Result<Key> {
        let message = self.transcript(chain)?;
        let sender = chain.device(key(&self.header.author)?, 5)?;
        verify(sender.keys.sign, &message, &decode(&self.signature)?)?;
        Ok(hash(&message))
    }
}

impl Distribution {
    pub fn verify(&self, chain: &Chain) -> Result<Key> {
        let id = self.manifest.verify(chain)?;
        if hash(&decode(&self.checkpoint)?) != key(&self.manifest.header.after)? {
            return Err(Invalid);
        }
        Ok(id)
    }
}
