//! Opt-in reservations and single-use enrollment.
pub mod enrollment;
use super::*;
use crate::pairing::{Invitation, Progress};
use tessera_wire::reservation::*;

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Invalid)
}
struct Attempt {
    ticket: Ticket,
    deadline: Instant,
    state: Progress,
}
impl Attempt {
    fn new(ticket: Ticket, state: Progress) -> Result<Self> {
        let started = Instant::now();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Invalid)?;
        ticket.check(wall.as_secs())?;
        Ok(Self {
            ticket,
            deadline: started + Duration::from_secs(ticket.expires).saturating_sub(wall),
            state,
        })
    }
    fn alive(&mut self) -> Result<()> {
        use Progress::*;
        if matches!(self.state, Cancelled | Expired | Failed) {
            return Err(Denied);
        }
        if Instant::now() >= self.deadline || now().and_then(|n| self.ticket.check(n)).is_err() {
            self.state = Expired;
            return Err(Denied);
        }
        Ok(())
    }
    fn remaining(&self) -> Duration {
        if matches!(
            self.state,
            Progress::Cancelled | Progress::Expired | Progress::Failed
        ) {
            return Duration::ZERO;
        }
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|now| Duration::from_secs(self.ticket.expires).saturating_sub(now))
            .unwrap_or_default();
        wall.min(self.deadline.saturating_duration_since(Instant::now()))
    }
    fn receipt(&mut self, reply: Result<Vec<u8>>) -> Result<Option<Vec<u8>>> {
        self.alive()?;
        if matches!(reply, Err(Offline)) {
            return Err(Offline);
        }
        let parsed = (|| {
            let raw = reply?;
            if raw.len() > 3200 {
                return Err(Invalid);
            }
            let r: Receipt = serde_json::from_slice(&raw).map_err(|_| Invalid)?;
            if key(&r.session)? != self.ticket.session || r.expires != self.ticket.expires {
                return Err(Conflict);
            }
            r.offer.as_deref().map(decode).transpose()
        })();
        if parsed.is_err() {
            self.state = Progress::Failed
        }
        parsed
    }
}

struct Scan {
    peer: Peer,
    secret: Zeroizing<Key>,
}
impl Scan {
    fn encode(&self, p: &str, t: Ticket) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::new(Vec::with_capacity(512));
        e.array(10)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(SUITE)
            .unwrap()
            .str(p)
            .unwrap()
            .str("pair-qr")
            .unwrap()
            .bytes(&t.session)
            .unwrap()
            .u64(t.expires)
            .unwrap()
            .bytes(&self.peer.device)
            .unwrap()
            .bytes(&self.peer.keys.sign)
            .unwrap()
            .bytes(&self.peer.keys.kem)
            .unwrap()
            .bytes(self.secret.as_ref())
            .unwrap();
        Zeroizing::new(e.into_writer())
    }
    fn parse(p: &str, raw: &[u8], n: u64) -> Result<(Ticket, Self)> {
        provider(p)?;
        if raw.len() > 512 {
            return Err(Invalid);
        }
        let mut d = Decoder::new(raw);
        if d.array()? != Some(10)
            || d.u8()? != 1
            || d.str()? != SUITE
            || d.str()? != p
            || d.str()? != "pair-qr"
        {
            return Err(Invalid);
        }
        let ticket = Ticket {
            session: bytes(&mut d)?,
            expires: d.u64()?,
        }
        .check(n)?;
        let peer = Peer {
            device: bytes(&mut d)?,
            keys: Keys {
                sign: bytes(&mut d)?,
                kem: bytes(&mut d)?,
            },
        }
        .check()?;
        let scan = Self {
            peer,
            secret: Zeroizing::new(bytes(&mut d)?),
        };
        if *scan.secret == ZERO || scan.encode(p, ticket).as_slice() != raw {
            return Err(Invalid);
        }
        Ok((ticket, scan))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Desktop,
    Mobile,
}

// Check untrusted scanner/link input before opening platform credentials or SQLite.
// The actual join repeats the checks to enforce expiry across storage delays.
#[cfg(all(feature = "native", tessera_platform))]
pub(crate) fn preflight(p: &str, scheme: &str, mode: u32, input: &[u8]) -> Result<()> {
    match mode {
        1 => {
            Invitation::prefix(p, scheme)?;
        }
        2 => {}
        3 => {
            Invitation::parse_for(
                p,
                scheme,
                std::str::from_utf8(input).map_err(|_| Invalid)?,
                now()?,
            )?;
        }
        4 => {
            Scan::parse(p, input, now()?)?;
        }
        _ => return Err(Invalid),
    }
    Ok(())
}

/// Borrows the connected client to pin its provider, session and verified head.
pub struct Reservation<'a, T> {
    owner: &'a Client<T>,
    attempt: Attempt,
    scan: Option<Scan>,
    proposed: Option<Peer>,
    body: Vec<u8>,
}
/// The proposed private keys and optional scan live only for this attempt.
pub struct Applicant<'a, T> {
    client: &'a Client<T>,
    attempt: Attempt,
    private: Option<(Local, Option<Scan>)>,
    body: Vec<u8>,
}
impl<T: Transport> Client<T> {
    pub fn reserve_pairing(&self, mode: Mode) -> Result<Reservation<'_, T>> {
        if self.state() != State::Connected || self.recovery_deferred() {
            return Err(Denied);
        }
        let c = self.membership().ok_or(Denied)?;
        let device = self.device().ok_or(Denied)?;
        let peer = Peer {
            device,
            keys: c.device(device, 1)?.keys,
        };
        let t = Ticket {
            session: random()?,
            expires: now()?.checked_add(TTL).ok_or(Invalid)?,
        };
        let scan = if mode == Mode::Mobile {
            let secret = Zeroizing::new(random()?);
            if *secret == ZERO {
                return Err(Entropy);
            }
            Some(Scan { peer, secret })
        } else {
            None
        };
        let body = serde_json::to_vec(&Slot {
            session: encode(&t.session),
            expires: t.expires,
            head: encode(&c.head),
        })
        .map_err(|_| Invalid)?;
        Ok(Reservation {
            owner: self,
            attempt: Attempt::new(t, Progress::Created)?,
            scan,
            proposed: None,
            body,
        })
    }
    pub fn join_desktop(&self, scheme: &str, link: &str) -> Result<Applicant<'_, T>> {
        let i = Invitation::parse_for(&self.p, scheme, link, now()?)?;
        self.applicant(
            Ticket {
                session: i.session,
                expires: i.expiry,
            },
            None,
        )
    }
    pub fn join_mobile(&self, raw: &[u8]) -> Result<Applicant<'_, T>> {
        let (ticket, scan) = Scan::parse(&self.p, raw, now()?)?;
        self.applicant(ticket, Some(scan))
    }
    fn applicant(&self, t: Ticket, scan: Option<Scan>) -> Result<Applicant<'_, T>> {
        if self.state() != State::Empty {
            return Err(Conflict);
        }
        let local = Local::fresh()?;
        let peer = Peer {
            device: local.device,
            keys: local.keys(),
        };
        let offer = encode(&sign_join(&self.p, t, peer, &local.signing())?);
        let body = serde_json::to_vec(&Join { offer }).map_err(|_| Invalid)?;
        Ok(Applicant {
            client: self,
            attempt: Attempt::new(t, Progress::Waiting)?,
            private: Some((local, scan)),
            body,
        })
    }
}

impl<T: Transport> Reservation<'_, T> {
    /// Local upper bound for this attempt. Always recheck progress before use.
    pub fn remaining(&mut self) -> Duration {
        self.progress();
        self.attempt.remaining()
    }
    pub fn progress(&mut self) -> Progress {
        if self.attempt.alive().is_err() {
            self.scan = None;
            self.proposed = None
        }
        self.attempt.state
    }
    pub fn desktop_link(&mut self, scheme: &str) -> Result<String> {
        if self.progress() != Progress::Waiting || self.scan.is_some() {
            return Err(Denied);
        }
        let t = self.attempt.ticket;
        Invitation {
            session: t.session,
            expiry: t.expires,
        }
        .link_for(&self.owner.p, scheme, now()?)
    }
    /// For a trusted, local QR renderer only. Drop the buffer immediately.
    pub fn qr_payload(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        if self.progress() != Progress::Waiting {
            return Err(Denied);
        }
        Ok(self
            .scan
            .as_ref()
            .ok_or(Denied)?
            .encode(&self.owner.p, self.attempt.ticket))
    }
    async fn send(&self, path: &str) -> Result<Vec<u8>> {
        let session = self.owner.session.as_ref().ok_or(Denied)?;
        let deadline = self.attempt.deadline.min(session.deadline());
        let expiry = if deadline == session.deadline() {
            Expiry::Session
        } else {
            Expiry::Pairing
        };
        operation::expiring(Stage::Pairing, expiry, deadline);
        self.owner
            .signed_with(path, self.body.clone(), session)
            .await
    }
    /// First call starts the slot. Subsequent calls poll only this initiator's slot.
    pub async fn refresh(&mut self) -> Result<Progress> {
        let state = self.progress();
        let path = match state {
            Progress::Created => "/v1/pair-start",
            Progress::Waiting | Progress::Requested => "/v1/pair-poll",
            _ => return Err(Denied),
        };
        let reply = self.send(path).await;
        let result = (|| {
            let raw = self.attempt.receipt(reply)?;
            match (state, raw) {
                (Progress::Created, None) => {
                    self.attempt.state = state.advance(Progress::Waiting)?
                }
                (Progress::Waiting, None) => {}
                (Progress::Waiting | Progress::Requested, Some(b)) => {
                    let (ticket, peer) = verify_join(&self.owner.p, &b, now()?)?;
                    peer.check_new(self.owner.membership().ok_or(Denied)?)?;
                    if ticket != self.attempt.ticket || self.proposed.is_some_and(|v| v != peer) {
                        return Err(Conflict);
                    }
                    self.proposed = Some(peer);
                    if state == Progress::Waiting {
                        self.attempt.state = state.advance(Progress::Requested)?
                    }
                }
                _ => return Err(Conflict),
            }
            Ok(self.attempt.state)
        })();
        if result.is_err() && !matches!(result, Err(Offline)) {
            if self.attempt.state != Progress::Expired {
                self.attempt.state = Progress::Failed
            }
            self.scan = None;
            self.proposed = None;
        }
        result
    }
    /// The local attempt ends before the first network wait.
    pub async fn cancel(&mut self) -> Result<()> {
        if self.progress() != Progress::Cancelled {
            self.attempt.state = self.attempt.state.advance(Progress::Cancelled)?;
            self.scan = None;
            self.proposed = None;
        }
        let raw = self.send("/v1/pair-cancel").await?;
        if raw.len() > 3200 {
            return Err(Invalid);
        }
        let r: Receipt = serde_json::from_slice(&raw).map_err(|_| Invalid)?;
        if r.offer.is_some()
            || r.expires != self.attempt.ticket.expires
            || key(&r.session)? != self.attempt.ticket.session
        {
            return Err(Conflict);
        }
        Ok(())
    }
}
impl<T: Transport> Applicant<'_, T> {
    /// Local upper bound for this attempt. Always recheck progress before use.
    pub fn remaining(&mut self) -> Duration {
        self.progress();
        self.attempt.remaining()
    }
    pub fn progress(&mut self) -> Progress {
        if self.attempt.alive().is_err() {
            self.private = None
        }
        self.attempt.state
    }
    pub fn cancel(&mut self) -> Result<()> {
        self.attempt.state = self.progress().advance(Progress::Cancelled)?;
        self.private = None;
        Ok(())
    }
    pub async fn submit(&mut self) -> Result<Progress> {
        match self.progress() {
            Progress::Waiting | Progress::Requested => {}
            _ => return Err(Denied),
        }
        operation::expiring(Stage::Pairing, Expiry::Pairing, self.attempt.deadline);
        let response = self
            .client
            .endpoint()
            .post("/v1/pair-join", self.body.clone())
            .await;
        match self.attempt.receipt(response) {
            Ok(None) => {
                if self.attempt.state == Progress::Waiting {
                    self.attempt.state = self.attempt.state.advance(Progress::Requested)?
                }
                Ok(self.attempt.state)
            }
            Err(Offline) => Err(Offline),
            other => {
                self.private = None;
                if self.attempt.state != Progress::Expired {
                    self.attempt.state = Progress::Failed
                }
                Err(other.err().unwrap_or(Invalid))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_attempt_cannot_restart_or_accept_late_reply() {
        let ticket = Ticket {
            session: random().unwrap(),
            expires: now().unwrap() + TTL,
        };
        let mut attempt = Attempt::new(ticket, Progress::Waiting).unwrap();
        assert!(!attempt.remaining().is_zero());
        assert!(attempt.remaining() <= Duration::from_secs(TTL));
        attempt.deadline = Instant::now();
        assert!(attempt.remaining().is_zero());
        assert!(
            attempt
                .receipt(Ok(serde_json::to_vec(&ticket.receipt(None)).unwrap()))
                .is_err()
        );
        assert_eq!(attempt.state, Progress::Expired);
        assert!(attempt.alive().is_err());
        let mut live = Attempt::new(ticket, Progress::Waiting).unwrap();
        let mut wrong = ticket.receipt(None);
        wrong.expires += 1;
        assert_eq!(
            live.receipt(Ok(serde_json::to_vec(&wrong).unwrap())),
            Err(Conflict)
        );
        assert_eq!(live.state, Progress::Failed);
        assert!(live.remaining().is_zero());
    }
    #[test]
    fn independent_reservation_fixtures() {
        let f: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/fixtures/v1.json")).unwrap();
        let get = |name: &str| decode(f[name].as_str().unwrap()).unwrap();
        let p = f["provider"].as_str().unwrap();
        let n = f["pair_expires"].as_u64().unwrap() - 120;
        let qr = get("pair_qr");
        let (t, s) = Scan::parse(p, &qr, n).unwrap();
        assert_eq!(t.session.as_slice(), get("pair_session"));
        assert_eq!(s.encode(p, t).as_slice(), qr);
        let raw = get("pair_offer");
        let (ticket, peer) = verify_join(p, &raw, n).unwrap();
        assert!(t == ticket && peer == s.peer);
        let sk = SigningKey::from_bytes(&std::array::from_fn(|i| i as u8 + 32));
        assert_eq!(sign_join(p, t, peer, &sk).unwrap(), raw);
        assert!(
            peer.check_new(&Chain::read(p, &[get("genesis")], None).unwrap())
                .is_err()
        );
        for invalid in [n - 1, n + 120, n + 121] {
            assert!(Scan::parse(p, &qr, invalid).is_err());
            assert!(verify_join(p, &raw, invalid).is_err());
        }
        assert!(Scan::parse("https://different.example", &qr, n).is_err());
        assert!(verify_join("https://different.example", &raw, n).is_err());
        assert!(Scan::parse(p, &[qr.as_slice(), &[0]].concat(), n).is_err());
        let mut changed = raw;
        *changed.last_mut().unwrap() ^= 1;
        assert!(verify_join(p, &changed, n).is_err());
    }
}
