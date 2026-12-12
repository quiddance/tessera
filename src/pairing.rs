//! Invitation parser and progress model only. There is no authorization path until PAKE review.
use super::*;
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Progress {
    Created,
    Waiting,
    Requested,
    Authenticating,
    Approval,
    Authorized,
    Completed,
    Cancelled,
    Expired,
    Failed,
}
pub struct Invitation {
    pub session: Key,
    pub expiry: u64,
}
impl Invitation {
    pub fn parse(origin: &str, link: &str, now: u64) -> Result<Self> {
        provider(origin)?;
        if link.len() > 512 {
            return Err(Invalid);
        }
        let rest = link
            .strip_prefix(&format!("aven://pair/v1#{}.", encode(origin.as_bytes())))
            .ok_or(Invalid)?;
        let (id, t) = rest.split_once('.').ok_or(Invalid)?;
        let expiry = t.parse::<u64>().map_err(|_| Invalid)?;
        if expiry.to_string() != t || expiry <= now || expiry > now.saturating_add(120) {
            return Err(Invalid);
        }
        Ok(Self {
            session: key(id)?,
            expiry,
        })
    }
}
impl Progress {
    pub fn advance(self, next: Self) -> Result<Self> {
        use Progress::*;
        match (self, next) {
            (Created, Waiting) | (Waiting, Requested) | (Requested, Authenticating) => Ok(next),
            (
                Created | Waiting | Requested | Authenticating | Approval | Authorized,
                Cancelled | Expired | Failed,
            ) => Ok(next),
            (Authenticating, Approval) => Err(Unsupported),
            _ => Err(Denied),
        }
    }
}
