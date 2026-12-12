//! Opt-in SPAKE2 enrollment. Each side consumes its reservation exactly once.
use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use pakery_core::crypto::CpaceGroup;
use pakery_crypto::{P256Group, Spake2P256};
use pakery_spake2::{PartyA, PartyB, Spake2Output};

const PROFILE: &str = "Tessera-pair-1/SPAKE2-P256-SHA256-HKDF-HMAC";
const ACCESS: u8 = 4;

/// Trusted host interaction. A wait must yield to the host timer (about 1 second).
/// A rejected prompt, closed view or cancellation returns Err(Denied).
pub enum Prompt<'a> {
    Wait,
    Display(&'a str),
    Enter,
    Approve { device: Key, rights: u8 },
    AwaitApproval,
}
pub enum Answer {
    Continue,
    Code(Zeroizing<String>),
    Approve(Key),
}
pub trait Interaction {
    fn respond(&mut self, prompt: Prompt<'_>) -> impl Future<Output = Result<Answer>>;
}

struct Profile {
    a: Vec<u8>,
    b: Vec<u8>,
    context: Key,
    w: Zeroizing<<P256Group as CpaceGroup>::Scalar>,
}
fn identity(role: &str, ctx: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.array(2).unwrap().str(role).unwrap().bytes(ctx).unwrap();
    e.into_writer()
}
impl Profile {
    fn new(p: &str, t: Ticket, a: Peer, b: Peer, secret: &[u8]) -> Result<Self> {
        let mode = match secret.len() {
            8 if secret.iter().all(u8::is_ascii_digit) => "desktop",
            32 if secret != ZERO => "qr",
            _ => return Err(Invalid),
        };
        let mut e = Encoder::new(Vec::new());
        e.array(14)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(SUITE)
            .unwrap()
            .str(p)
            .unwrap()
            .str(PROFILE)
            .unwrap()
            .str(mode)
            .unwrap()
            .bytes(&t.session)
            .unwrap()
            .u64(t.expires)
            .unwrap();
        for peer in [a, b] {
            e.bytes(&peer.device)
                .unwrap()
                .bytes(&peer.keys.sign)
                .unwrap()
                .bytes(&peer.keys.kem)
                .unwrap();
        }
        e.u8(ACCESS).unwrap();
        let ctx = e.into_writer();
        let context = hash(&ctx);
        let mut wide = Zeroizing::new([0u8; 64]);
        Hkdf::<Sha256>::new(Some(&context), secret)
            .expand(b"QUiDDANCE-V1/pair/w", wide.as_mut())
            .map_err(|_| Invalid)?;
        let w =
            Zeroizing::new(P256Group::scalar_from_wide_bytes(wide.as_ref()).map_err(|_| Invalid)?);
        if Zeroizing::new(P256Group::scalar_to_bytes(&w))
            .iter()
            .all(|b| *b == 0)
        {
            return Err(Invalid);
        }
        Ok(Self {
            a: identity("A", &ctx),
            b: identity("B", &ctx),
            context,
            w,
        })
    }
}
fn code() -> Result<Zeroizing<String>> {
    loop {
        let n = u32::from_be_bytes(random()?[..4].try_into().unwrap());
        if n < 4_200_000_000 {
            return Ok(Zeroizing::new(format!("{:08}", n % 100_000_000)));
        }
    }
}
fn point(bytes: &[u8]) -> Result<&[u8]> {
    if bytes.len() != 65 || bytes[0] != 4 {
        return Err(Invalid);
    }
    Ok(bytes)
}
struct Channel {
    key: Zeroizing<Key>,
    binding: Key,
}
impl Channel {
    fn confirm(
        out: &Spake2Output,
        peer: &[u8],
        context: Key,
        hello: &[u8],
        reply: &[u8],
    ) -> Result<Self> {
        out.verify_peer_confirmation(peer).map_err(|_| Denied)?;
        let binding = hash(&[&context[..], hello, reply].concat());
        let mut key = Zeroizing::new(ZERO);
        Hkdf::<Sha256>::new(Some(&binding), out.session_key.as_bytes())
            .expand(b"QUiDDANCE-V1/pair/receipt", key.as_mut())
            .map_err(|_| Invalid)?;
        Ok(Self { key, binding })
    }
    fn ready(&self) -> Result<Zeroizing<Key>> {
        let mut ready = Zeroizing::new(ZERO);
        Hkdf::<Sha256>::new(Some(&self.binding), self.key.as_ref())
            .expand(b"QUiDDANCE-V1/pair/ready", ready.as_mut())
            .map_err(|_| Invalid)?;
        Ok(ready)
    }
    fn seal(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let mut raw = random()?[..24].to_vec();
        let ct = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(
                raw.as_slice().into(),
                Payload {
                    msg,
                    aad: &self.binding,
                },
            )
            .map_err(|_| Invalid)?;
        raw.extend(ct);
        Ok(raw)
    }
    fn open(&self, raw: &[u8]) -> Result<Vec<u8>> {
        if !(40..=2088).contains(&raw.len()) {
            return Err(Invalid);
        }
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt(
                raw[..24].into(),
                Payload {
                    msg: &raw[24..],
                    aad: &self.binding,
                },
            )
            .map_err(|_| Denied)
    }
}

struct Mailbox<'a, T> {
    client: &'a Client<T>,
    attempt: &'a mut Attempt,
    owner: bool,
}
impl<T: Transport> Mailbox<'_, T> {
    async fn frame(
        &mut self,
        step: u8,
        data: &[u8],
        record: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.attempt.alive()?;
        let t = self.attempt.ticket;
        let body = serde_json::to_vec(&Frame {
            step,
            session: encode(&t.session),
            expires: t.expires,
            payload: encode(data),
            record: record.map(encode),
        })
        .map_err(|_| Invalid)?;
        operation::expiring(Stage::Pairing, Expiry::Pairing, self.attempt.deadline);
        let result = if self.owner {
            self.client
                .signed_with(
                    "/v1/pair-owner",
                    body,
                    self.client.session.as_ref().ok_or(Denied)?,
                )
                .await
        } else {
            self.client.endpoint().post("/v1/pair-guest", body).await
        };
        if let Some(r) = record {
            Client::<T>::check_ack(&result?, r)?;
            return Ok(None);
        }
        let value = self.attempt.receipt(result)?;
        if !data.is_empty() && value.is_some() {
            return Err(Conflict);
        }
        Ok(value)
    }
    async fn wait(&mut self, step: u8, ui: &mut impl Interaction) -> Result<Vec<u8>> {
        loop {
            if let Some(value) = self.frame(step, &[], None).await? {
                return Ok(value);
            }
            if !matches!(ui.respond(Prompt::Wait).await?, Answer::Continue) {
                return Err(Denied);
            }
        }
    }
}

#[cfg(all(test, feature = "native", tessera_platform))]
#[test]
fn reject_malformed_inputs_before_opening_storage() {
    let p = "https://identity.example";
    assert!(preflight(p, "https", 1, &[]).is_err());
    assert!(preflight(p, "example", 3, b"example://pair/v1#bad").is_err());
    assert!(preflight(p, "example", 4, b"invalid").is_err());
}

impl<T: Transport> Reservation<'_, T> {
    /// Returns the signed event hash. Refresh the initiating client to confirm inclusion.
    pub async fn enroll(mut self, ui: &mut impl Interaction) -> Result<Key> {
        if self.progress() != Progress::Requested {
            return Err(Denied);
        }
        self.attempt.state = Progress::Authenticating;
        let result = self.exchange(ui).await;
        if result.is_err() && self.attempt.state != Progress::Authorized {
            let _ = self.cancel().await;
        }
        result
    }
    async fn exchange(&mut self, ui: &mut impl Interaction) -> Result<Key> {
        let local = self.owner.local.as_ref().ok_or(Denied)?;
        let c = self.owner.membership().ok_or(Denied)?;
        let a = Peer {
            device: local.device,
            keys: c.device(local.device, 1)?.keys,
        };
        let b = self.proposed.ok_or(Denied)?;
        b.check_new(c)?;
        let digits = if self.scan.is_none() {
            Some(code()?)
        } else {
            None
        };
        let secret = match (&self.scan, &digits) {
            (Some(s), None) => s.secret.as_slice(),
            (None, Some(n)) => n.as_bytes(),
            _ => return Err(Invalid),
        };
        let profile = Profile::new(&self.owner.p, self.attempt.ticket, a, b, secret)?;
        self.scan = None;
        let (pa, state) = std::panic::catch_unwind(|| {
            PartyA::<Spake2P256>::start(
                &profile.w,
                &profile.a,
                &profile.b,
                &[],
                &mut rand_core::UnwrapErr(getrandom::SysRng),
            )
        })
        .map_err(|_| Entropy)?
        .map_err(|_| Invalid)?;
        let hello = [&a.device[..], &a.keys.sign, &a.keys.kem, point(&pa)?].concat();
        let mut relay = Mailbox {
            client: self.owner,
            attempt: &mut self.attempt,
            owner: true,
        };
        relay.frame(1, &hello, None).await?;
        if let Some(n) = digits
            && !matches!(ui.respond(Prompt::Display(&n)).await?, Answer::Continue)
        {
            return Err(Denied);
        }
        let reply = relay.wait(2, ui).await?;
        if reply.len() != 97 {
            return Err(Invalid);
        }
        let output = state.finish(point(&reply[..65])?).map_err(|_| Denied)?;
        let channel = Channel::confirm(&output, &reply[65..], profile.context, &hello, &reply)?;
        relay.frame(3, &output.confirmation_mac, None).await?;
        let ready = relay.wait(4, ui).await?;
        if ready.as_slice() != channel.ready()?.as_slice() {
            return Err(Denied);
        }
        relay.attempt.state = Progress::Approval;
        if !matches!(ui.respond(Prompt::Approve{device:b.device,rights:ACCESS}).await?,Answer::Approve(id) if id==b.device)
        {
            return Err(Denied);
        }
        relay.attempt.alive()?;
        let record = Event {
            origin: c.origin.clone(),
            op: "enroll".into(),
            id: c.id,
            prev: c.head,
            revision: c.revision + 1,
            actor: a.device,
            target: b.device,
            keys: b.keys,
            rights: ACCESS,
            recovery: c.recovery,
            generation: c.generation,
        }
        .sign(&local.signing());
        let next = c.next(&record)?;
        let sealed = channel.seal(&record)?;
        relay.attempt.state = Progress::Authorized;
        operation::reconcile();
        relay.frame(5, &sealed, Some(&record)).await?;
        Ok(next.head)
    }
}
/// Verified, opaque one-use enrollment. No device secrets leave the SDK.
pub struct Enrollment(Local);
impl<T: Transport> Applicant<'_, T> {
    pub async fn authenticate(mut self, ui: &mut impl Interaction) -> Result<Enrollment> {
        if self.progress() != Progress::Requested {
            return Err(Denied);
        }
        self.attempt.state = Progress::Authenticating;
        let (mut local, scan) = self.private.take().ok_or(Denied)?;
        let b = Peer {
            device: local.device,
            keys: local.keys(),
        };
        let mut relay = Mailbox {
            client: self.client,
            attempt: &mut self.attempt,
            owner: false,
        };
        let hello = relay.wait(1, ui).await?;
        if hello.len() != 161 {
            return Err(Invalid);
        }
        let a = Peer {
            device: hello[..32].try_into().unwrap(),
            keys: Keys {
                sign: hello[32..64].try_into().unwrap(),
                kem: hello[64..96].try_into().unwrap(),
            },
        }
        .check()?;
        let pa = point(&hello[96..])?;
        let p = &self.client.p;
        let ticket = relay.attempt.ticket;
        let profile = match scan {
            Some(scan) if scan.peer == a => Profile::new(p, ticket, a, b, scan.secret.as_ref())?,
            Some(_) => return Err(Conflict),
            None => {
                let Answer::Code(digits) = ui.respond(Prompt::Enter).await? else {
                    return Err(Denied);
                };
                if digits.len() != 8 {
                    return Err(Invalid);
                }
                Profile::new(p, ticket, a, b, digits.as_bytes())?
            }
        };
        relay.attempt.alive()?;
        let (pb, state) = std::panic::catch_unwind(|| {
            PartyB::<Spake2P256>::start(
                &profile.w,
                &profile.a,
                &profile.b,
                &[],
                &mut rand_core::UnwrapErr(getrandom::SysRng),
            )
        })
        .map_err(|_| Entropy)?
        .map_err(|_| Invalid)?;
        let output = state.finish(pa).map_err(|_| Denied)?;
        let reply = [point(&pb)?, &output.confirmation_mac].concat();
        relay.frame(2, &reply, None).await?;
        let mac = relay.wait(3, ui).await?;
        let channel = Channel::confirm(&output, &mac, profile.context, &hello, &reply)?;
        relay.frame(4, channel.ready()?.as_ref(), None).await?;
        if !matches!(ui.respond(Prompt::AwaitApproval).await?, Answer::Continue) {
            return Err(Denied);
        }
        let record = channel.open(&relay.wait(5, ui).await?)?;
        let event = Event::inspect(&record)?;
        if event.origin != *p
            || event.op != "enroll"
            || event.actor != a.device
            || event.target != b.device
            || event.keys != b.keys
            || event.rights != ACCESS
            || event.revision < 2
        {
            return Err(Conflict);
        }
        let mut replay = Replay::default();
        let sk = local.signing();
        let mut included = false;
        loop {
            relay.attempt.alive()?;
            let page = self
                .client
                .endpoint()
                .page(event.id, &sk, b.device, replay.cursor())
                .await?;
            relay.attempt.alive()?;
            let more = page.more;
            if page.records.is_empty()
                || page.records.len() > PAGE_SIZE
                || (more && page.records.len() != PAGE_SIZE)
                || page.token.is_some()
            {
                return Err(Invalid);
            }
            for item in page.records {
                if replay.cursor().0 + 1 == event.revision {
                    if decode(&item)? != record
                        || replay.chain_ref()?.device(a.device, 1)?.keys != a.keys
                    {
                        return Err(Conflict);
                    }
                    included = true;
                }
                replay.append(
                    p,
                    event.id,
                    Page {
                        records: vec![item],
                        more: false,
                        token: None,
                    },
                )?;
            }
            if !more {
                break;
            }
        }
        let chain = replay.finish()?;
        if !included
            || chain.device(b.device, 0)?.keys != b.keys
            || chain.device(b.device, 0)?.rights != ACCESS
        {
            return Err(Denied);
        }
        relay.attempt.alive()?;
        local.id = chain.id;
        local.head = chain.head;
        local.revision = chain.revision;
        local.checkpoint = Some(chain);
        Ok(Enrollment(local))
    }
}
impl<T: Transport> Client<T> {
    /// Commit only after full replay, then obtain a fresh device-bound session.
    pub async fn accept_enrollment(&mut self, enrollment: Enrollment) -> Result<()> {
        if self.state() != State::Empty
            || enrollment.0.checkpoint.as_ref().ok_or(Invalid)?.origin != self.p
        {
            return Err(Conflict);
        }
        operation::reconcile();
        self.store.save(&enrollment.0)?;
        self.local = Some(enrollment.0);
        self.resume().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_candidate_inputs_and_history() {
        let fixtures: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../tests/fixtures/v1.json")).unwrap();
        let enrollment: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../tests/fixtures/enrollment.json"))
                .unwrap();
        let p = fixtures["provider"].as_str().unwrap();
        let genesis = decode(fixtures["genesis"].as_str().unwrap()).unwrap();
        let c = Chain::read(p, &[genesis], None).unwrap();
        let ticket = Ticket {
            session: key(fixtures["pair_session"].as_str().unwrap()).unwrap(),
            expires: fixtures["pair_expires"].as_u64().unwrap(),
        };
        let r = decode(enrollment["event"].as_str().unwrap()).unwrap();
        let e = Event::inspect(&r).unwrap();
        let a = Peer {
            device: e.actor,
            keys: c.device(e.actor, 1).unwrap().keys,
        };
        let b = Peer {
            device: e.target,
            keys: e.keys,
        };
        let next = c.next(&r).unwrap();
        assert_eq!(next.device(b.device, 4).unwrap().rights, 4);
        assert_eq!(next.devices.len(), 2);
        assert!(next.next(&r).is_err());
        let signing = SigningKey::from_bytes(&std::array::from_fn(|i| i as u8 + 32));
        let mut altered = e;
        altered.rights = 7;
        assert!(c.next(&altered.sign(&signing)).is_err());
        for (mode, secret) in [("desktop", b"00012345".to_vec()), ("qr", (0..32).collect())] {
            let v = &enrollment[mode];
            let profile = Profile::new(p, ticket, a, b, &secret).unwrap();
            assert_eq!(encode(&profile.context), v["context"]);
            assert_eq!(encode(&P256Group::scalar_to_bytes(&profile.w)), v["w"]);
            assert_eq!(encode(&profile.a), v["a"]);
            assert_eq!(encode(&profile.b), v["b"]);
            assert_ne!(
                Profile::new(p, ticket, b, a, &secret).unwrap().context,
                profile.context
            );
        }
        for invalid in [&b"0012345"[..], b"0001234A", &ZERO] {
            assert!(Profile::new(p, ticket, a, b, invalid).is_err());
        }
    }
    #[test]
    fn receipt_requires_identical_transcript() {
        let mut ch = Channel {
            key: Zeroizing::new(random().unwrap()),
            binding: random().unwrap(),
        };
        let raw = ch.seal(b"fixture").unwrap();
        assert_eq!(ch.open(&raw).unwrap(), b"fixture");
        ch.binding[0] ^= 1;
        assert_eq!(ch.open(&raw), Err(Denied));
        assert_eq!(ch.open(&raw[..23]), Err(Invalid));
    }
}
