//! Verification shared by ordinary catch-up, pre-upgrade clients and recovery.
use super::*;
use tessera_wire::http::{PAGE_SIZE, Page};

#[derive(Default)]
pub(crate) struct Replay {
    chain: Option<Chain>,
    pin: Option<(u64, Key)>,
    expected: Option<(u64, Key)>,
    pub superseded: bool,
}

impl Replay {
    pub fn new(local: &Local) -> Result<Self> {
        let expected = if local.pending.is_empty() {
            None
        } else {
            Some((
                Event::inspect(&local.pending)?.revision,
                hash(&local.pending),
            ))
        };
        Ok(Self {
            chain: local.checkpoint.clone(),
            pin: if local.checkpoint.is_none() {
                local.pin()
            } else {
                None
            },
            expected,
            superseded: false,
        })
    }

    #[cfg(feature = "pairing-preview")]
    pub fn chain_ref(&self) -> Result<&Chain> {
        self.chain.as_ref().ok_or(Invalid)
    }
    pub fn cursor(&self) -> (u64, Key) {
        self.chain
            .as_ref()
            .map_or((0, ZERO), |c| (c.revision, c.head))
    }

    pub fn append(&mut self, origin: &str, id: Key, page: Page) -> Result<()> {
        if page.token.is_some()
            || page.records.is_empty()
            || page.records.len() > PAGE_SIZE
            || (page.more && page.records.len() != PAGE_SIZE)
        {
            return Err(Invalid);
        }
        for item in page.records {
            if item.len() > 2731 {
                return Err(Invalid);
            }
            let r = decode(&item)?;
            let chain = match self.chain.take() {
                Some(previous) => previous.advance(&r)?,
                None => Chain::read(origin, &[r], None)?,
            };
            if chain.id != id {
                return Err(Conflict);
            }
            if let Some((rev, head)) = self.pin
                && chain.revision == rev
            {
                if chain.head != head {
                    return Err(Conflict);
                }
                self.pin = None;
            }
            if let Some((rev, head)) = self.expected
                && chain.revision == rev
            {
                self.superseded = chain.head != head;
            }
            self.chain = Some(chain);
        }
        Ok(())
    }
    pub fn finish(self) -> Result<Chain> {
        if self.pin.is_some() {
            return Err(Conflict);
        }
        self.chain.ok_or(Invalid)
    }
}
