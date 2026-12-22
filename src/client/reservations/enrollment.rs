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
    InvalidCode,
    Approve { device: Key, rights: u8 },
    AwaitApproval,
}
pub enum Answer {
    Continue,
    Code(Zeroizing<String>),
    Approve(Key),
}
pub trait Interaction {
    /// Self-reported peer details. Approval must still return the exact device ID.
    fn review(&mut self, device: Key, _info: &DeviceInfo) -> impl Future<Output = Result<Answer>> {
        self.respond(Prompt::Approve {
            device,
            rights: ACCESS,
        })
    }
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
    fn new(p: &str, t: Ticket, a: Peer, b: Peer, secret: &[u8], round: u8) -> Result<Self> {
        let mode = match secret.len() {
            8 if secret.iter().all(u8::is_ascii_digit) => "desktop",
            32 if round == 0 && secret != ZERO => "qr",
            _ => return Err(Invalid),
        };
        let mut e = Encoder::new(Vec::new());
        e.array(if round == 0 { 14 } else { 15 })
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
        if round != 0 {
            e.u8(round).unwrap();
        }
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

// A fixed-size, authenticated extension of the existing receipt exchange.
// The reverse direction has a separate key. Neither field length nor cleartext
// crosses the relay. The legacy proof is only accepted on the legacy path.
impl Channel {
    fn applicant_channel(&self) -> Result<Self> {
        let mut key = Zeroizing::new(ZERO);
        Hkdf::<Sha256>::new(Some(&self.binding), self.key.as_ref())
            .expand(b"QUiDDANCE-V1/pair/applicant-info/v1", key.as_mut())
            .map_err(|_| Invalid)?;
        Ok(Self {
            key,
            binding: self.binding,
        })
    }
    fn with_info(&self, payload: &[u8], info: &DeviceInfo) -> Result<Vec<u8>> {
        if payload.len() + PROFILE_BYTES > 2048 {
            return Err(Invalid);
        }
        let mut e = Encoder::new(Vec::with_capacity(payload.len() + PROFILE_BYTES));
        e.writer_mut().extend_from_slice(payload);
        info.write(&mut e);
        let mut data = Zeroizing::new(e.into_writer());
        data.resize(payload.len() + PROFILE_BYTES, 0);
        self.seal(&data)
    }
    fn split_info(&self, sealed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, DeviceInfo)> {
        let mut data = Zeroizing::new(self.open(sealed)?);
        let n = data.len().checked_sub(PROFILE_BYTES).ok_or(Invalid)?;
        let mut d = Decoder::new(&data[n..]);
        let info = DeviceInfo::read(&mut d)?;
        let mut canonical = Encoder::new(Vec::with_capacity(PROFILE_BYTES));
        info.write(&mut canonical);
        let mut expected = Zeroizing::new(canonical.into_writer());
        expected.resize(PROFILE_BYTES, 0);
        if &data[n..] != expected.as_slice() {
            return Err(Invalid);
        }
        data[n..].fill(0);
        data.truncate(n);
        Ok((data, info))
    }
}

/// A verified enrollment acknowledgment. The owner must refresh before caching any labels.
pub struct PeerReceipt {
    head: Key,
    owner: Key,
    peer: Key,
    info: Option<DeviceInfo>,
}

struct Mailbox<'a, T> {
    client: &'a Client<T>,
    attempt: &'a mut Attempt,
    owner: bool,
    round: u8,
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
            round: self.round,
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
    pub async fn enroll(self, ui: &mut impl Interaction) -> Result<Key> {
        Ok(self.complete(ui, None).await?.head)
    }
    pub async fn enroll_with_info(
        self,
        ui: &mut impl Interaction,
        info: &DeviceInfo,
    ) -> Result<PeerReceipt> {
        self.complete(ui, Some(info)).await
    }
    pub(crate) async fn complete(
        mut self,
        ui: &mut impl Interaction,
        info: Option<&DeviceInfo>,
    ) -> Result<PeerReceipt> {
        if self.progress() != Progress::Requested {
            return Err(Denied);
        }
        self.attempt.state = Progress::Authenticating;
        let result = self.exchange(ui, info).await;
        if result.is_err() && self.attempt.state != Progress::Authorized {
            let _ = self.cancel().await;
        }
        result
    }
    async fn exchange(
        &mut self,
        ui: &mut impl Interaction,
        info: Option<&DeviceInfo>,
    ) -> Result<PeerReceipt> {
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
        let mut relay = Mailbox {
            client: self.owner,
            attempt: &mut self.attempt,
            owner: true,
            round: 0,
        };
        let (channel, confirmation) = loop {
            let profile = Profile::new(
                &self.owner.p,
                relay.attempt.ticket,
                a,
                b,
                secret,
                relay.round,
            )?;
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
            relay.frame(1, &hello, None).await?;
            let started = Instant::now();
            if relay.round == 0
                && let Some(n) = &digits
                && !matches!(ui.respond(Prompt::Display(n)).await?, Answer::Continue)
            {
                return Err(Denied);
            }
            let reply = relay.wait(2, ui).await?;
            if reply.len() != 97 {
                return Err(Invalid);
            }
            let output = state.finish(point(&reply[..65])?).map_err(|_| Denied)?;
            match Channel::confirm(&output, &reply[65..], profile.context, &hello, &reply) {
                Ok(channel) => break (channel, output.confirmation_mac.clone()),
                // Only a failed desktop confirmation can restart the exchange.
                Err(Denied) if digits.is_some() => {
                    while started.elapsed() < Duration::from_secs(ROUND_SECONDS) {
                        relay.attempt.alive()?;
                        if !matches!(ui.respond(Prompt::Wait).await?, Answer::Continue) {
                            return Err(Denied);
                        }
                    }
                    relay.round = relay.round.checked_add(1).ok_or(Denied)?;
                }
                Err(e) => return Err(e),
            }
        };
        drop(digits);
        self.scan = None;
        relay.frame(3, &confirmation, None).await?;
        let ready = relay.wait(4, ui).await?;
        let (proof, peer_info) = if info.is_some() {
            let (proof, details) = channel.applicant_channel()?.split_info(&ready)?;
            (proof, Some(details))
        } else {
            (Zeroizing::new(ready), None)
        };
        if proof.as_slice() != channel.ready()?.as_slice() {
            return Err(Denied);
        }
        relay.attempt.state = Progress::Approval;
        let answer = match &peer_info {
            Some(details) => ui.review(b.device, details).await?,
            None => {
                ui.respond(Prompt::Approve {
                    device: b.device,
                    rights: ACCESS,
                })
                .await?
            }
        };
        if !matches!(answer,Answer::Approve(id) if id==b.device) {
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
        let sealed = match info {
            Some(details) => channel.with_info(&record, details)?,
            None => channel.seal(&record)?,
        };
        relay.attempt.state = Progress::Authorized;
        operation::reconcile();
        relay.frame(5, &sealed, Some(&record)).await?;
        Ok(PeerReceipt {
            head: next.head,
            owner: a.device,
            peer: b.device,
            info: peer_info,
        })
    }
}
/// Verified, opaque one-use enrollment. No device secrets leave the SDK.
pub struct Enrollment(Local);
impl<T: Transport> Applicant<'_, T> {
    pub async fn authenticate(self, ui: &mut impl Interaction) -> Result<Enrollment> {
        self.complete(ui, None).await
    }
    pub async fn authenticate_with_info(
        self,
        ui: &mut impl Interaction,
        info: &DeviceInfo,
    ) -> Result<Enrollment> {
        self.complete(ui, Some(info)).await
    }
    async fn complete(
        mut self,
        ui: &mut impl Interaction,
        info: Option<&DeviceInfo>,
    ) -> Result<Enrollment> {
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
            round: 0,
        };
        let p = &self.client.p;
        let ticket = relay.attempt.ticket;
        let mut pinned = None;
        let (a, channel) = loop {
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
            if pinned.replace(a).is_some_and(|previous| previous != a) {
                return Err(Conflict);
            }
            let profile = match &scan {
                Some(scan) if scan.peer == a => {
                    Profile::new(p, ticket, a, b, scan.secret.as_ref(), relay.round)?
                }
                Some(_) => return Err(Conflict),
                None => {
                    let Answer::Code(digits) = ui
                        .respond(if relay.round == 0 {
                            Prompt::Enter
                        } else {
                            Prompt::InvalidCode
                        })
                        .await?
                    else {
                        return Err(Denied);
                    };
                    if digits.len() != 8 {
                        return Err(Invalid);
                    }
                    Profile::new(p, ticket, a, b, digits.as_bytes(), relay.round)?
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
            if scan.is_none() && mac == RETRY_CODE {
                relay.round = relay.round.checked_add(1).ok_or(Denied)?;
                continue;
            }
            break (
                a,
                Channel::confirm(&output, &mac, profile.context, &hello, &reply)?,
            );
        };
        drop(scan);
        let ready = channel.ready()?;
        if let Some(details) = info {
            let frame = channel
                .applicant_channel()?
                .with_info(ready.as_ref(), details)?;
            relay.frame(4, &frame, None).await?;
        } else {
            relay.frame(4, ready.as_ref(), None).await?;
        }
        if !matches!(ui.respond(Prompt::AwaitApproval).await?, Answer::Continue) {
            return Err(Denied);
        }
        let delivery = relay.wait(5, ui).await?;
        let (record, owner_info) = if info.is_some() {
            let (record, details) = channel.split_info(&delivery)?;
            (record, Some(details))
        } else {
            (Zeroizing::new(channel.open(&delivery)?), None)
        };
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
                    if decode(&item)? != *record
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
        if let Some(details) = owner_info
            && chain.devices.contains_key(&a.device)
        {
            local.peers.insert(a.device, details);
        }
        local.checkpoint = Some(chain);
        Ok(Enrollment(local))
    }
}
impl<T: Transport> Client<T> {
    /// Cache only after confirming this owner's exact signed enrollment in membership.
    pub async fn confirm_peer(&mut self, receipt: PeerReceipt) -> Result<()> {
        self.resume().await?;
        let chain = self.membership().ok_or(Denied)?;
        if self.device() != Some(receipt.owner)
            || chain.head != receipt.head
            || !chain.devices.contains_key(&receipt.peer)
        {
            return Err(Conflict);
        }
        if let Some(info) = receipt.info {
            let mut local = self.local.clone().ok_or(Denied)?;
            local.peers.insert(receipt.peer, info);
            self.store.save(&local)?;
            self.local = Some(local);
        }
        Ok(())
    }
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
            let profile = Profile::new(p, ticket, a, b, &secret, 0).unwrap();
            assert_eq!(encode(&profile.context), v["context"]);
            let retry = Profile::new(p, ticket, a, b, &secret, 1);
            if mode == "desktop" {
                let retry = retry.unwrap();
                let vector = &enrollment["retry"];
                assert_ne!(retry.context, profile.context);
                assert_eq!(encode(&retry.context), vector["context"]);
                assert_eq!(encode(&P256Group::scalar_to_bytes(&retry.w)), vector["w"]);
                assert_eq!(encode(&retry.a), vector["a"]);
                assert_eq!(encode(&retry.b), vector["b"]);
            } else {
                assert!(retry.is_err());
            }
            assert_eq!(encode(&P256Group::scalar_to_bytes(&profile.w)), v["w"]);
            assert_eq!(encode(&profile.a), v["a"]);
            assert_eq!(encode(&profile.b), v["b"]);
            assert_ne!(
                Profile::new(p, ticket, b, a, &secret, 0).unwrap().context,
                profile.context
            );
        }
        for invalid in [&b"0012345"[..], b"0001234A", &ZERO] {
            assert!(Profile::new(p, ticket, a, b, invalid, 0).is_err());
        }
    }
    #[test]
    fn encrypted_profiles_are_directional_padded_and_transcript_bound() {
        let mut channel = Channel {
            key: Zeroizing::new(random().unwrap()),
            binding: random().unwrap(),
        };
        let info = DeviceInfo::new("Synthetic laptop", "MacBook Pro", "macOS").unwrap();
        let other = DeviceInfo::new(&"é".repeat(48), &"M".repeat(80), &"S".repeat(24)).unwrap();
        let guest = channel.applicant_channel().unwrap();
        let proof = channel.ready().unwrap();
        let mut raw = guest.with_info(proof.as_ref(), &info).unwrap();
        assert_eq!(raw.len(), PROFILE_READY_BYTES);
        assert_eq!(
            raw.len(),
            guest.with_info(proof.as_ref(), &other).unwrap().len()
        );
        assert!(
            !raw.windows(info.name().len())
                .any(|v| v == info.name().as_bytes())
        );
        let (opened, label) = guest.split_info(&raw).unwrap();
        assert_eq!(&opened[..], proof.as_ref());
        assert_eq!(label.model(), info.model());
        assert!(channel.split_info(&raw).is_err());
        channel.binding[2] ^= 1;
        assert!(
            channel
                .applicant_channel()
                .unwrap()
                .split_info(&raw)
                .is_err()
        );
        raw[55] ^= 1;
        assert!(guest.split_info(&raw).is_err());
        assert!(
            guest
                .split_info(&guest.seal(&[0; PROFILE_BYTES]).unwrap())
                .is_err()
        );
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
