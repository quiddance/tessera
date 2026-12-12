//! Invitation parser and shared progress model. Public progress alone can never authorize a transition.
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
        Self::parse_for(origin, "aven", link, now)
    }
    pub(crate) fn prefix(origin: &str, scheme: &str) -> Result<String> {
        provider(origin)?;
        if scheme.len() > 32
            || !scheme.starts_with(|c: char| c.is_ascii_lowercase())
            || !scheme.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.')
            })
            || matches!(
                scheme,
                "https" | "http" | "file" | "javascript" | "data" | "blob"
            )
        {
            return Err(Invalid);
        }
        Ok(format!("{scheme}://pair/v1#{}.", encode(origin.as_bytes())))
    }
    /// The host supplies a trusted application scheme. Never derive it from the link.
    pub fn parse_for(origin: &str, scheme: &str, link: &str, now: u64) -> Result<Self> {
        if link.len() > 512 {
            return Err(Invalid);
        }
        let prefix = Self::prefix(origin, scheme)?;
        let rest = link.strip_prefix(&prefix).ok_or(Invalid)?;
        let (id, t) = rest.split_once('.').ok_or(Invalid)?;
        let invite = Self {
            session: key(id)?,
            expiry: t.parse::<u64>().map_err(|_| Invalid)?,
        };
        if invite.link_for(origin, scheme, now)? != link {
            return Err(Invalid);
        }
        Ok(invite)
    }
    pub fn link_for(&self, origin: &str, scheme: &str, now: u64) -> Result<String> {
        if self.session == ZERO
            || self.expiry <= now
            || self.expiry - now > 120
            || self.expiry > i64::MAX as u64
        {
            return Err(Invalid);
        }
        Ok(format!(
            "{}{}.{}",
            Self::prefix(origin, scheme)?,
            encode(&self.session),
            self.expiry
        ))
    }
}
impl Progress {
    pub fn advance(self, next: Self) -> Result<Self> {
        use Progress::*;
        match (self, next) {
            (Created, Waiting) | (Waiting, Requested) => Ok(next),
            (
                Created | Waiting | Requested | Authenticating | Approval | Authorized,
                Cancelled | Expired | Failed,
            ) => Ok(next),
            (Requested, Authenticating) | (Authenticating, Approval) => Err(Unsupported),
            _ => Err(Denied),
        }
    }
}
