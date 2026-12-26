use super::*;
#[cfg(feature = "sync-preview")]
pub mod collections;
#[cfg(feature = "pairing-preview")]
pub mod reservations;
use crate::operation::{self, Expiry, Stage};
use crate::reconcile::Replay;
use serde_json::Value;
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};
use store::Store;
use tessera_wire::http::*;

/// Registration policy supplied by a trusted application protocol.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Enrollment {
    Existing,
    ResumePending,
    CreateIfMissing,
}

/// Implement in the consumer. PATH must be an application-owned endpoint
/// accepted by the wire format. Validate the exact bytes that will be signed.
pub trait ApplicationProtocol {
    const PATH: &'static str;
    const MAX_BYTES: usize;
    /// Required device capabilities, including the service permission (4).
    const REQUIRED_RIGHTS: u8;
    fn enrollment(body: &[u8]) -> Result<Enrollment>;
}

pub(crate) fn application_policy<P: ApplicationProtocol>(body: &[u8]) -> Result<Enrollment> {
    if body.is_empty()
        || body.len() > P::MAX_BYTES
        || !(4..=7).contains(&P::REQUIRED_RIGHTS)
        || !valid_path(P::PATH)
    {
        return Err(Invalid);
    }
    P::enrollment(body)
}

/// Trusted host transport. Use HTTPS with verified TLS 1.3 and no redirects. Never log headers or bodies.
pub trait Transport {
    fn post(
        &self,
        p: &str,
        path: &str,
        h: Headers,
        b: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send;
}
#[cfg(feature = "native")]
pub struct Https(reqwest::Client, Option<(&'static str, usize)>);
#[cfg(feature = "native")]
impl Https {
    pub fn for_application<P: ApplicationProtocol>() -> Result<Self> {
        let mut transport = Self::new()?;
        transport.1 = Some((P::PATH, P::MAX_BYTES));
        Ok(transport)
    }
    pub fn new() -> Result<Self> {
        let builder = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15));
        #[cfg(tessera_local_tls)]
        let builder = {
            // Only the dedicated local build trusts this CA. Keep the original
            // HTTPS authority, SNI and signature inputs when routing to loopback.
            let ca = reqwest::Certificate::from_pem(include_bytes!(concat!(
                env!("OUT_DIR"),
                "/loopback-ca.pem"
            )))
            .map_err(|_| Unsupported)?;
            let port = if let Some(port) = option_env!("TESSERA_DEV_PORT") {
                port.parse().map_err(|_| Invalid)?
            } else if option_env!("TESSERA_DEV_PAIR_LAB").is_some() {
                19443
            } else {
                18443
            };
            builder
                .no_proxy()
                .tls_built_in_root_certs(false)
                .add_root_certificate(ca)
                .resolve("identity.localhost", ([127, 0, 0, 1], port).into())
        };
        let c = builder.build().map_err(|_| Offline)?;
        Ok(Self(c, None))
    }
}
#[cfg(feature = "native")]
impl Transport for Https {
    async fn post(&self, p: &str, path: &str, h: Headers, b: Vec<u8>) -> Result<Vec<u8>> {
        #[cfg(tessera_local_tls)]
        if p != "https://identity.localhost" || !path.starts_with("/v1/") {
            return Err(Unsupported);
        }
        let mut req = self.0.post(format!("{p}{path}")).body(b);
        for (k, v) in h {
            req = req.header(k, v)
        }
        let mut response = req.send().await.map_err(|_| Offline)?;
        let limit = match self.1 {
            Some((endpoint, limit)) if endpoint == path => {
                if response.status().as_u16() == 409 {
                    return Err(Conflict);
                }
                limit
            }
            _ => 800_000,
        };
        operation::http_status(
            response.status().as_u16(),
            response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        )?;
        let mut bytes = vec![];
        while let Some(chunk) = response.chunk().await.map_err(|_| Offline)? {
            if bytes.len() + chunk.len() > limit {
                return Err(Invalid);
            }
            bytes.extend_from_slice(&chunk)
        }
        Ok(bytes)
    }
}
struct Endpoint<'a, T> {
    p: &'a str,
    io: &'a T,
}
impl<T: Transport> Endpoint<'_, T> {
    async fn post(&self, path: &str, b: Vec<u8>) -> Result<Vec<u8>> {
        self.io
            .post(
                self.p,
                path,
                vec![("content-type", "application/json".to_owned())],
                b,
            )
            .await
    }
    async fn challenge(&self) -> Result<Key> {
        let reply: Challenge =
            serde_json::from_slice(&self.post("/v1/challenge", b"{}".to_vec()).await?)
                .map_err(|_| Invalid)?;
        key(&reply.challenge)
    }
    async fn page(
        &self,
        id: Key,
        signer: &SigningKey,
        device: Key,
        (after, head): (u64, Key),
    ) -> Result<Page> {
        let nonce = self.challenge().await?;
        let msg = cursor_proof(self.p, id, device, nonce, after, head)?;
        let request = Cursor {
            id: encode(&id),
            device: encode(&device),
            challenge: encode(&nonce),
            signature: encode(&signer.sign(&msg).to_bytes()),
            after,
            head: encode(&head),
        };
        let bytes = self
            .post(
                "/v1/resolve",
                serde_json::to_vec(&request).map_err(|_| Invalid)?,
            )
            .await?;
        if bytes.len() > 180_000 {
            return Err(Invalid);
        }
        serde_json::from_slice(&bytes).map_err(|_| Invalid)
    }
}

/// A verified snapshot for user review. The head binds the decision to this exact history.
#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryPreview {
    pub generation: u64,
    pub revision: u64,
    pub device_count: usize,
    pub head: Key,
    /// Local eligibility only. The actual takeover always verifies the kit and history again.
    pub can_recover: bool,
}
impl RecoveryPreview {
    fn new(chain: Chain, can_recover: bool) -> Self {
        Self {
            generation: chain.generation,
            revision: chain.revision,
            device_count: chain.devices.len(),
            can_recover,
            head: chain.head,
        }
    }
}

impl Kit {
    /// Only for installations without saved evidence. Otherwise use Client::preview_recovery.
    pub async fn preview_new_device(&self, io: &impl Transport) -> Result<RecoveryPreview> {
        Ok(RecoveryPreview::new(
            self.verified_history(io, None).await?,
            true,
        ))
    }

    async fn verified_history(&self, io: &impl Transport, local: Option<&Local>) -> Result<Chain> {
        let endpoint = Endpoint {
            p: &self.origin,
            io,
        };
        let sk = self.signing()?;
        let mut replay = match local {
            Some(l) if l.id != self.id => return Err(Conflict),
            Some(l) => Replay::new(l)?,
            None => Replay::default(),
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            operation::expiring(Stage::RecoveryHistory, Expiry::History, deadline);
            operation::check_deadline(deadline)?;
            let page = endpoint.page(self.id, &sk, ZERO, replay.cursor()).await?;
            operation::check_deadline(deadline)?;
            if page.token.is_some() {
                return Err(Invalid);
            }
            if page.records.is_empty() && !page.more {
                break;
            }
            let more = page.more;
            replay.append(&self.origin, self.id, page)?;
            operation::verified_page();
            operation::check_deadline(deadline)?;
            if !more {
                break;
            }
        }
        let chain = replay.finish()?;
        if chain.devices.is_empty()
            || chain.recovery != self.keys()?
            || chain.generation != self.generation
        {
            return Err(Denied);
        }
        Ok(chain)
    }
}

pub struct Client<T> {
    p: String,
    io: T,
    store: Store,
    local: Option<Local>,
    session: Option<Session>,
    current: Option<Chain>,
}
struct Session {
    token: Zeroizing<Key>,
    started: Instant,
}
impl Session {
    fn new(raw: &str, started: Instant) -> Result<Self> {
        let token = Zeroizing::new(key(raw)?);
        if *token == ZERO {
            return Err(Invalid);
        }
        Ok(Self { token, started })
    }
    fn deadline(&self) -> Instant {
        self.started + Duration::from_secs(295)
    }
    fn current(&self) -> bool {
        Instant::now() < self.deadline()
    }
}

#[derive(PartialEq, Debug)]
pub enum State {
    Closed,
    RecoveryRequired,
    Empty,
    Pending,
    Locked,
    Connected,
}
pub struct Draft {
    kit: Kit,
    local: Local,
}
impl Draft {
    pub fn export(&self) -> Zeroizing<String> {
        self.kit.export()
    }
}
#[derive(Clone, Copy)]
pub enum ServiceRequest {
    Entitlements,
    Checkout,
    QuarterlyCheckout,
    AnnualCheckout,
    Portal,
}
// Only display data crosses the native interface. Never pass provider IDs,
// checkout URLs or unrelated fields through an offer.
#[cfg(any(test, all(feature = "native", tessera_platform)))]
pub(crate) fn subscription_offers(value: &Value) -> Result<Vec<Value>> {
    if value.is_null() {
        return Ok(vec![]);
    }
    let rows = value
        .as_array()
        .filter(|items| items.len() <= 3)
        .ok_or(Invalid)?;
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for row in rows {
        let months = row["months"]
            .as_u64()
            .filter(|m| matches!(m, 1 | 3 | 12))
            .ok_or(Invalid)?;
        let amount = row["amount"]
            .as_u64()
            .filter(|value| (1..=99_999_999).contains(value))
            .ok_or(Invalid)?;
        let currency = row["currency"]
            .as_str()
            .filter(|code| code.len() == 3 && code.bytes().all(|b| b.is_ascii_lowercase()))
            .ok_or(Invalid)?;
        if !seen.insert(months) {
            return Err(Invalid);
        }
        result.push(serde_json::json!({"months":months,"amount":amount,"currency":currency}));
    }
    Ok(result)
}
#[test]
fn native_offers_are_bounded_and_minimal() {
    let row = serde_json::json!({"months":3,"currency":"usd","amount":3000,"id":"ignored"});
    let offers = subscription_offers(&serde_json::json!([row])).unwrap();
    assert_eq!(
        offers[0],
        serde_json::json!({"months":3,"currency":"usd","amount":3000})
    );
    assert!(subscription_offers(&serde_json::json!([row, row])).is_err());
    assert!(
        subscription_offers(&serde_json::json!([{"months":4,"currency":"usd","amount":11000}]))
            .is_err()
    );
}
pub enum ServiceResponse {
    Entitlement { capability: String, active: bool },
    HostedUrl(String),
}
impl<T: Transport> Client<T> {
    pub fn open(origin: &str, io: T, mut store: Store) -> Result<Self> {
        provider(origin)?;
        let local = store.load(origin)?;
        Ok(Self {
            p: origin.to_string(),
            io,
            store,
            local,
            session: None,
            current: None,
        })
    }
    /// Remaining local use window, including the existing five-second safety margin.
    pub fn session_remaining(&self) -> Option<Duration> {
        self.session
            .as_ref()
            .map(|s| s.deadline().saturating_duration_since(Instant::now()))
    }
    pub fn state(&self) -> State {
        match &self.local {
            None => State::Empty,
            Some(l) if !l.pending.is_empty() => State::Pending,
            Some(l) if l.checkpoint.as_ref().is_some_and(|c| c.devices.is_empty()) => State::Closed,
            Some(l)
                if l.checkpoint
                    .as_ref()
                    .is_some_and(|c| !c.devices.contains_key(&l.device)) =>
            {
                State::RecoveryRequired
            }
            _ if self.session.as_ref().is_some_and(Session::current) => State::Connected,
            _ => State::Locked,
        }
    }
    /// A denied resume of this operation may require the active kit again.
    pub fn pending_recovery(&self) -> Result<bool> {
        match &self.local {
            Some(l) if !l.pending.is_empty() => Ok(Event::inspect(&l.pending)?.op == "recover"),
            _ => Ok(false),
        }
    }
    /// Discard the session and live view. Drop the client to release the local store.
    pub fn lock(&mut self) {
        self.session = None;
        self.current = None;
    }
    pub fn membership(&self) -> Option<&Chain> {
        self.current.as_ref()
    }
    pub fn device(&self) -> Option<Key> {
        self.local.as_ref().map(|l| l.device)
    }
    /// Installation-local display text. Never use this as device identity or authority.
    pub fn current_device_name(&self) -> Option<&str> {
        let local = self.local.as_ref()?;
        (self.state() == State::Connected && !local.device_name.is_empty())
            .then_some(local.device_name.as_str())
    }
    /// Last display details shared directly during enrollment, for a current verified peer.
    pub fn peer_info(&self, id: Key) -> Option<&DeviceInfo> {
        if self.state() != State::Connected {
            return None;
        }
        self.membership()?.devices.get(&id)?;
        self.local.as_ref()?.peers.get(&id)
    }
    pub fn recovery_deferred(&self) -> bool {
        self.local.as_ref().is_some_and(|l| l.deferred)
    }

    /// Send an application-defined request using the current device. Registration
    /// is never inferred from the payload by the identity library.
    pub async fn exchange<P: ApplicationProtocol>(&mut self, body: Vec<u8>) -> Result<Vec<u8>> {
        let enrollment = application_policy::<P>(&body)?;
        self.exchange_checked::<P>(body, enrollment).await
    }

    pub(crate) async fn exchange_checked<P: ApplicationProtocol>(
        &mut self,
        body: Vec<u8>,
        enrollment: Enrollment,
    ) -> Result<Vec<u8>> {
        if self.state() == State::Empty {
            if enrollment != Enrollment::CreateIfMissing {
                return Err(Denied);
            }
            let Draft { mut local, kit } = self.prepare()?;
            drop(kit);
            local.deferred = true;
            operation::stage(Stage::Storage);
            operation::reconcile();
            self.store.save(&local)?;
            self.local = Some(local);
        }
        if let Some(l) = self.local.as_ref().filter(|l| !l.pending.is_empty()) {
            // Only resume device-only creation. Never complete unrelated pending
            // changes or replay an earlier application request.
            let resuming = enrollment != Enrollment::Existing
                && l.deferred
                && Event::inspect(&l.pending)?.op == "create";
            if !resuming {
                return Err(Conflict);
            }
        }
        if self.state() != State::Connected {
            self.resume().await?;
        }
        self.membership()
            .ok_or(Denied)?
            .device(self.device().ok_or(Denied)?, P::REQUIRED_RIGHTS)?;
        let reply = self
            .signed_with(P::PATH, body, self.session.as_ref().ok_or(Denied)?)
            .await?;
        if reply.len() > P::MAX_BYTES {
            return Err(Invalid);
        }
        Ok(reply)
    }

    pub fn prepare(&self) -> Result<Draft> {
        if self.local.is_some() {
            return Err(Conflict);
        }
        let mut local = Local::fresh()?;
        let mut kit = Kit {
            origin: self.p.clone(),
            id: ZERO,
            generation: 1,
            secret: Zeroizing::new(random()?),
        };
        local.pending = Event {
            origin: self.p.clone(),
            op: "create".into(),
            id: ZERO,
            prev: ZERO,
            revision: 1,
            actor: ZERO,
            target: local.device,
            keys: local.keys(),
            rights: 7,
            recovery: kit.keys()?,
            generation: 1,
        }
        .sign(&local.signing());
        local.id = hash(&local.pending);
        kit.id = local.id;
        Ok(Draft { local, kit })
    }
    /// Call only after the user saves the offline file. Verify exact round-trip.
    pub fn commit_draft(&mut self, d: Draft, readback: &str) -> Result<()> {
        if self.local.is_some() || d.kit.origin != self.p || d.export().as_str() != readback {
            return Err(Conflict);
        }
        operation::stage(Stage::Storage);
        operation::reconcile();
        self.store.save(&d.local)?;
        self.local = Some(d.local);
        Ok(())
    }
    fn endpoint(&self) -> Endpoint<'_, T> {
        Endpoint {
            p: &self.p,
            io: &self.io,
        }
    }
    async fn submit(&self, purpose: &str, l: &Local, sk: &SigningKey) -> Result<Vec<u8>> {
        let nonce = self.endpoint().challenge().await?;
        let msg = proof(&self.p, purpose, l.id, l.device, nonce, hash(&l.pending));
        let body = Proof {
            id: encode(&l.id),
            device: encode(&l.device),
            challenge: encode(&nonce),
            signature: encode(&sk.sign(&msg).to_bytes()),
            record: Some(encode(&l.pending)),
        };
        self.endpoint()
            .post(
                &format!("/v1/{purpose}"),
                serde_json::to_vec(&body).map_err(|_| Invalid)?,
            )
            .await
    }
    fn install(&mut self, chain: Chain, session: Option<Session>) -> Result<()> {
        let l = self.local.as_ref().ok_or(Denied)?;
        if chain.id != l.id
            || (!chain.devices.is_empty() && chain.device(l.device, 0)?.keys != l.keys())
        {
            return Err(Conflict);
        }
        if chain.revision != l.revision || !l.pending.is_empty() || l.checkpoint.is_none() {
            let mut next = l.clone();
            // A verified rotation installs the first exported kit for a device-only identity.
            if chain.generation > 1 {
                next.deferred = false;
            }
            next.head = chain.head;
            next.revision = chain.revision;
            if chain.devices.is_empty() {
                next.device_name = Zeroizing::new(String::new());
            }
            next.peers.retain(|id, _| chain.devices.contains_key(id));
            next.checkpoint = Some(chain.clone());
            next.pending.clear();
            operation::stage(Stage::Storage);
            self.store.save(&next)?;
            self.local = Some(next);
        }
        self.session = session;
        self.current = Some(chain);
        Ok(())
    }
    fn check_ack(bytes: &[u8], pending: &[u8]) -> Result<()> {
        let ack: Mutation = serde_json::from_slice(bytes).map_err(|_| Invalid)?;
        if decode(&ack.record)? != pending {
            return Err(Conflict);
        }
        Ok(())
    }
    /// On a lost close reply the only permissible proof is for the exact signed
    /// tombstone. No server-provided state can close a device by itself.
    async fn confirm_closed(&mut self, deadline: Instant) -> Result<()> {
        operation::expiring(Stage::Membership, Expiry::History, deadline);
        operation::check_deadline(deadline)?;
        let l = self.local.as_ref().ok_or(Denied)?;
        let closed = l.checkpoint.as_ref().ok_or(Conflict)?.next(&l.pending)?;
        if !closed.devices.is_empty() {
            return Err(Conflict);
        }
        let page = self
            .endpoint()
            .page(l.id, &l.signing(), l.device, (closed.revision, closed.head))
            .await?;
        operation::check_deadline(deadline)?;
        if page.more || page.token.is_some() || !page.records.is_empty() {
            return Err(Invalid);
        }
        self.install(closed, None)
    }
    /// Explicit refresh also reconciles lost mutation replies and stale pins.
    /// A competing signed change is never silently rebased onto the new tip.
    pub async fn resume(&mut self) -> Result<()> {
        self.lock();
        if matches!(self.state(), State::Closed | State::RecoveryRequired) {
            return Err(Denied);
        }
        let l = self.local.as_ref().ok_or(Denied)?;
        let pending = if l.pending.is_empty() {
            None
        } else {
            Some(Event::inspect(&l.pending)?)
        };
        if pending.is_some() {
            operation::reconcile();
        }
        let op = pending.as_ref().map(|v| v.op.as_str());
        let sk = l.signing();
        if op == Some("create") {
            operation::stage(Stage::Register);
            let started = Instant::now();
            match self.submit("register", l, &sk).await {
                Ok(bytes) => {
                    let r: Reply = serde_json::from_slice(&bytes).map_err(|_| Invalid)?;
                    if r.records != [encode(&l.pending)] {
                        return Err(Conflict);
                    }
                    let chain = Chain::read(&self.p, std::slice::from_ref(&l.pending), None)?;
                    let session = Session::new(&r.token.ok_or(Invalid)?, started)?;
                    return self.install(chain, Some(session));
                }
                Err(Denied) => {} // a previously committed registration may already have advanced
                Err(e) => return Err(e),
            }
        }
        let mut replay = Replay::new(l)?;
        let mut attempted = None;
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            operation::expiring(Stage::Membership, Expiry::History, deadline);
            operation::check_deadline(deadline)?;
            let started = Instant::now();
            let page = match self
                .endpoint()
                .page(l.id, &sk, l.device, replay.cursor())
                .await
            {
                Err(Denied) if op == Some("close") => return self.confirm_closed(deadline).await,
                other => other?,
            };
            operation::check_deadline(deadline)?;
            if !page.records.is_empty() {
                replay.append(&self.p, l.id, page)?;
                operation::verified_page();
                continue;
            }
            if page.more {
                return Err(Invalid);
            }
            let session = Session::new(&page.token.ok_or(Invalid)?, started)?;
            let superseded = replay.superseded;
            let chain = replay.finish()?;
            if chain.device(l.device, 0)?.keys != l.keys() {
                return Err(Denied);
            }
            if superseded {
                self.install(chain, Some(session))?;
                return Err(Conflict);
            }
            if l.pending.is_empty() || chain.revision > l.revision {
                return self.install(chain, Some(session));
            }
            if let Some(error) = attempted {
                return Err(error);
            }
            if matches!(op, Some("create" | "recover")) {
                return Err(Conflict);
            }
            // Pending record must still be valid at this exact verified head.
            chain.next(&l.pending)?;
            let b = serde_json::to_vec(&Mutation {
                record: encode(&l.pending),
            })
            .map_err(|_| Invalid)?;
            if deadline <= session.deadline() {
                operation::expiring(Stage::Commit, Expiry::History, deadline);
            } else {
                operation::expiring(Stage::Commit, Expiry::Session, session.deadline());
            }
            operation::check_deadline(deadline)?;
            attempted = Some(match self.signed_with("/v1/commit", b, &session).await {
                Ok(ack) => {
                    Self::check_ack(&ack, &l.pending)?;
                    if op == Some("close") {
                        return self.confirm_closed(deadline).await;
                    }
                    Conflict
                }
                // A concurrent writer can invalidate the session after resolve.
                // Check once for a signed successor without resubmitting.
                Err(Denied) => Denied,
                Err(e) => return Err(e),
            });
            replay = Replay::new(l)?;
        }
    }
    async fn signed_with(&self, path: &str, body: Vec<u8>, session: &Session) -> Result<Vec<u8>> {
        let l = self.local.as_ref().ok_or(Denied)?;
        if !session.current() {
            return Err(Denied);
        }
        let token = *session.token;
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Invalid)?
            .as_secs();
        let headers = Request {
            origin: &self.p,
            path,
            token,
            device: l.device,
            body: &body,
        }
        .sign(&l.signing(), time)?;
        self.io.post(&self.p, path, headers, body).await
    }
    /// Current service-authorized membership, without exposing a session secret.
    #[cfg(feature = "sync-preview")]
    pub fn sync_identity(&self) -> Option<(&str, Key, Key, u64)> {
        let chain = self.membership()?;
        let device = self.device()?;
        chain.device(device, 4).ok()?;
        (self.state() == State::Connected).then_some((&self.p, chain.id, device, chain.revision))
    }

    /// Sign only the bounded sync operation for the account that owns this outbox.
    /// A transfer refusal must not sign the device out of unrelated services.
    #[cfg(feature = "sync-preview")]
    pub async fn sync_exchange(&self, owner: Key, payload: Vec<u8>) -> Result<Vec<u8>> {
        if payload.is_empty() || payload.len() > 16384 {
            return Err(Invalid);
        }
        let chain = self.membership().ok_or(Denied)?;
        if self.state() != State::Connected || chain.id != owner {
            return Err(Denied);
        }
        chain.device(self.device().ok_or(Denied)?, 4)?;
        self.signed_with(
            "/v1/sync-exchange",
            payload,
            self.session.as_ref().ok_or(Denied)?,
        )
        .await
    }

    pub async fn service(&mut self, request: ServiceRequest) -> Result<ServiceResponse> {
        if self.session.as_ref().is_some_and(|s| !s.current()) {
            self.resume().await?
        }
        if self.state() != State::Connected {
            return Err(Denied);
        }
        let stage = match request {
            ServiceRequest::Checkout
            | ServiceRequest::QuarterlyCheckout
            | ServiceRequest::AnnualCheckout => Stage::Checkout,
            ServiceRequest::Portal => Stage::Portal,
            ServiceRequest::Entitlements => Stage::Entitlements,
        };
        if self.recovery_deferred() && matches!(stage, Stage::Checkout) {
            return Err(Denied);
        }
        operation::expiring(
            stage,
            Expiry::Session,
            self.session.as_ref().ok_or(Denied)?.deadline(),
        );
        if !matches!(request, ServiceRequest::Entitlements) {
            operation::reconcile();
        }
        let (path, host) = match request {
            ServiceRequest::Checkout
            | ServiceRequest::QuarterlyCheckout
            | ServiceRequest::AnnualCheckout => ("/v1/checkout", "https://checkout.stripe.com/"),
            ServiceRequest::Portal => ("/v1/portal", "https://billing.stripe.com/"),
            ServiceRequest::Entitlements => ("/v1/entitlements", ""),
        };
        let payload: &[u8] = match request {
            ServiceRequest::QuarterlyCheckout => br#"{"months":3}"#,
            ServiceRequest::AnnualCheckout => br#"{"months":12}"#,
            _ => b"{}",
        };
        let result = self
            .signed_with(path, payload.to_vec(), self.session.as_ref().ok_or(Denied)?)
            .await;
        if matches!(result, Err(Denied)) {
            self.session = None;
            self.current = None;
        }
        let v: Value = serde_json::from_slice(&result?).map_err(|_| Invalid)?;
        if host.is_empty() {
            return Ok(ServiceResponse::Entitlement {
                capability: v["capability"].as_str().ok_or(Invalid)?.to_string(),
                active: v["active"].as_bool().ok_or(Invalid)?,
            });
        }
        let url = v["url"]
            .as_str()
            .filter(|s| s.starts_with(host))
            .ok_or(Invalid)?;
        Ok(ServiceResponse::HostedUrl(url.to_owned()))
    }
    pub fn replacement(&self) -> Result<Kit> {
        if self.state() != State::Connected {
            return Err(Denied);
        }
        let c = self.current.as_ref().ok_or(Denied)?;
        c.device(self.device().ok_or(Denied)?, 1)?;
        Ok(Kit {
            origin: self.p.clone(),
            id: c.id,
            generation: c.generation + 1,
            secret: Zeroizing::new(random()?),
        })
    }
    pub async fn rotate(&mut self, k: Kit, readback: &str) -> Result<()> {
        let c = self.current.as_ref().ok_or(Denied)?;
        if k.id != c.id
            || k.origin != self.p
            || k.generation != c.generation + 1
            || k.export().as_str() != readback
        {
            return Err(Conflict);
        }
        self.change("rotate", ZERO, 0, k.keys()?, k.generation)
            .await
    }
    pub async fn revoke(&mut self, target: Key) -> Result<()> {
        let c = self.current.as_ref().ok_or(Denied)?;
        self.change("revoke", target, 0, c.recovery, c.generation)
            .await
    }
    pub async fn set_permissions(&mut self, target: Key, rights: u8) -> Result<()> {
        let c = self.current.as_ref().ok_or(Denied)?;
        self.change("permissions", target, rights, c.recovery, c.generation)
            .await
    }
    /// User must confirm the exact identity. Does not remove payment records.
    pub async fn close_identity(&mut self, confirmed_id: Key) -> Result<()> {
        let c = self.current.as_ref().ok_or(Denied)?;
        if confirmed_id != c.id {
            return Err(Conflict);
        }
        self.change("close", ZERO, 0, c.recovery, c.generation)
            .await
    }
    async fn change(
        &mut self,
        op: &str,
        target: Key,
        rights: u8,
        recovery: Keys,
        generation: u64,
    ) -> Result<()> {
        if self.state() != State::Connected {
            return Err(Denied);
        }
        let c = self.current.as_ref().ok_or(Denied)?;
        let l = self.local.as_mut().ok_or(Denied)?;
        let r = Event {
            origin: self.p.clone(),
            op: op.into(),
            id: c.id,
            prev: c.head,
            revision: c.revision + 1,
            actor: l.device,
            target,
            keys: Keys::NONE,
            rights,
            recovery,
            generation,
        }
        .sign(&l.signing());
        c.next(&r)?;
        l.pending = r;
        operation::stage(Stage::Storage);
        operation::reconcile();
        if let Err(e) = self.store.save(l) {
            l.pending.clear();
            return Err(e);
        }
        self.session = None;
        self.resume().await
    }
    /// Check an offline backup against signed history without changing this client.
    /// This contacts the provider. Resolve pending changes separately first.
    pub async fn preview_recovery(&self, k: &Kit) -> Result<RecoveryPreview> {
        if k.origin != self.p {
            return Err(Denied);
        }
        let eligible = match self.state() {
            State::Closed => return Err(Denied),
            State::Pending => return Err(Conflict),
            State::Empty | State::RecoveryRequired => true,
            State::Locked | State::Connected => false,
        };
        Ok(RecoveryPreview::new(
            k.verified_history(&self.io, self.local.as_ref()).await?,
            eligible,
        ))
    }

    /// Start a new takeover only after the user confirms the exact preview.
    /// A changed history requires a new preview and a new decision.
    pub async fn recover_confirmed(&mut self, k: &Kit, confirmed_head: Key) -> Result<()> {
        self.recover_at(k, Some(confirmed_head)).await
    }

    pub async fn recover_and_revoke_all(&mut self, k: &Kit) -> Result<()> {
        self.recover_at(k, None).await
    }

    async fn recover_at(&mut self, k: &Kit, confirmed_head: Option<Key>) -> Result<()> {
        if k.origin != self.p {
            return Err(Denied);
        }
        if self.local.as_ref().is_some_and(|l| l.id != k.id) {
            return Err(Conflict);
        }
        let retry = match self.state() {
            State::Empty | State::RecoveryRequired => false,
            State::Pending if confirmed_head.is_none() && self.pending_recovery()? => {
                match self.resume().await {
                    Err(Denied) => true,
                    result => return result,
                }
            }
            _ => return Err(Conflict),
        };
        let c = k.verified_history(&self.io, self.local.as_ref()).await?;
        if confirmed_head.is_some_and(|head| head != c.head) {
            return Err(Conflict);
        }
        if retry {
            let mut l = self.local.clone().ok_or(Conflict)?;
            if c.revision > l.revision {
                // A lost reply, or another writer won. Never rebase a takeover.
                // If our new key is active, require fresh device proof on retry.
                if c.devices.contains_key(&l.device) {
                    return self.resume().await;
                }
                l.head = c.head;
                l.revision = c.revision;
                l.checkpoint = Some(c);
                l.pending.clear();
                self.store.save(&l)?;
                self.local = Some(l);
                return Err(Conflict);
            }
            c.next(&l.pending)?;
        } else {
            let mut l = Local::fresh()?;
            l.id = k.id;
            l.revision = c.revision;
            l.head = c.head;
            l.pending = Event {
                origin: self.p.clone(),
                op: "recover".into(),
                id: c.id,
                prev: c.head,
                revision: c.revision + 1,
                actor: ZERO,
                target: l.device,
                keys: l.keys(),
                rights: 7,
                recovery: c.recovery,
                generation: c.generation,
            }
            .sign(&k.signing()?);
            c.next(&l.pending)?;
            l.checkpoint = Some(c);
            operation::stage(Stage::Storage);
            operation::reconcile();
            self.store.save(&l)?;
            self.local = Some(l)
        }
        let l = self.local.as_ref().ok_or(Denied)?;
        operation::stage(Stage::Takeover);
        operation::reconcile();
        let ack = self.submit("takeover", l, &k.signing()?).await?;
        Self::check_ack(&ack, &l.pending)?;
        self.resume().await
    }
}

#[cfg(test)]
mod expiration_tests {
    use super::*;
    #[test]
    fn session_window_closes_at_the_local_safety_margin() {
        let token = encode(&[5; 32]);
        let now = Instant::now();
        let live = Session::new(&token, now).unwrap();
        assert_eq!(
            live.deadline().duration_since(now),
            Duration::from_secs(295)
        );
        let expired = Session::new(&token, now - Duration::from_secs(295)).unwrap();
        assert!(!expired.current());
    }
}
