use super::*;
#[cfg(feature = "pairing-preview")]
pub mod reservations;
use crate::reconcile::Replay;
use serde_json::Value;
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};
use store::Store;
use tessera_wire::http::*;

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
pub struct Https(reqwest::Client);
#[cfg(feature = "native")]
impl Https {
    pub fn new() -> Result<Self> {
        let c = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|_| Offline)?;
        Ok(Self(c))
    }
}
#[cfg(feature = "native")]
impl Transport for Https {
    async fn post(&self, p: &str, path: &str, h: Headers, b: Vec<u8>) -> Result<Vec<u8>> {
        let mut req = self.0.post(format!("{p}{path}")).body(b);
        for (k, v) in h {
            req = req.header(k, v)
        }
        let mut response = req.send().await.map_err(|_| Offline)?;
        match response.status().as_u16() {
            200 => {}
            401 => return Err(Denied),
            404 => return Err(Unsupported),
            _ => return Err(Offline),
        }
        let mut bytes = vec![];
        while let Some(chunk) = response.chunk().await.map_err(|_| Offline)? {
            if bytes.len() + chunk.len() > 800_000 {
                return Err(Invalid);
            }
            bytes.extend_from_slice(&chunk)
        }
        Ok(bytes)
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
    fn current(&self) -> bool {
        self.started.elapsed() < Duration::from_secs(295)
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
    Portal,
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
        self.store.save(&d.local)?;
        self.local = Some(d.local);
        Ok(())
    }
    async fn post(&self, path: &str, b: Vec<u8>) -> Result<Vec<u8>> {
        self.io
            .post(
                &self.p,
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
    async fn submit(&self, purpose: &str, l: &Local, sk: &SigningKey) -> Result<Vec<u8>> {
        let nonce = self.challenge().await?;
        let msg = proof(&self.p, purpose, l.id, l.device, nonce, hash(&l.pending));
        let body = Proof {
            id: encode(&l.id),
            device: encode(&l.device),
            challenge: encode(&nonce),
            signature: encode(&sk.sign(&msg).to_bytes()),
            record: Some(encode(&l.pending)),
        };
        self.post(
            &format!("/v1/{purpose}"),
            serde_json::to_vec(&body).map_err(|_| Invalid)?,
        )
        .await
    }
    async fn page(
        &self,
        l: &Local,
        signer: &SigningKey,
        device: Key,
        (after, head): (u64, Key),
    ) -> Result<Page> {
        let nonce = self.challenge().await?;
        let msg = cursor_proof(&self.p, l.id, device, nonce, after, head)?;
        let request = Cursor {
            id: encode(&l.id),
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
    async fn history(&self, l: &Local, k: &Kit) -> Result<Chain> {
        let sk = k.signing()?;
        let mut replay = Replay::new(l)?;
        let start = Instant::now();
        loop {
            if start.elapsed() >= Duration::from_secs(120) {
                return Err(Offline);
            }
            let page = self.page(l, &sk, ZERO, replay.cursor()).await?;
            if page.records.is_empty() && !page.more && page.token.is_none() {
                return replay.finish();
            }
            let more = page.more;
            replay.append(&self.p, l.id, page)?;
            if !more {
                return replay.finish();
            }
        }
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
            next.head = chain.head;
            next.revision = chain.revision;
            next.checkpoint = Some(chain.clone());
            next.pending.clear();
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
    async fn confirm_closed(&mut self) -> Result<()> {
        let l = self.local.as_ref().ok_or(Denied)?;
        let closed = l.checkpoint.as_ref().ok_or(Conflict)?.next(&l.pending)?;
        if !closed.devices.is_empty() {
            return Err(Conflict);
        }
        let page = self
            .page(l, &l.signing(), l.device, (closed.revision, closed.head))
            .await?;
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
        let op = pending.as_ref().map(|v| v.op.as_str());
        let sk = l.signing();
        if op == Some("create") {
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
        let start = Instant::now();
        loop {
            if start.elapsed() >= Duration::from_secs(120) {
                return Err(Offline);
            }
            let started = Instant::now();
            let page = match self.page(l, &sk, l.device, replay.cursor()).await {
                Err(Denied) if op == Some("close") => return self.confirm_closed().await,
                other => other?,
            };
            if !page.records.is_empty() {
                replay.append(&self.p, l.id, page)?;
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
            attempted = Some(match self.signed_with("/v1/commit", b, &session).await {
                Ok(ack) => {
                    Self::check_ack(&ack, &l.pending)?;
                    if op == Some("close") {
                        return self.confirm_closed().await;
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
    pub async fn service(&mut self, request: ServiceRequest) -> Result<ServiceResponse> {
        if self.session.as_ref().is_some_and(|s| !s.current()) {
            self.resume().await?
        }
        if self.state() != State::Connected {
            return Err(Denied);
        }
        let (path, host) = match request {
            ServiceRequest::Checkout => ("/v1/checkout", "https://checkout.stripe.com/"),
            ServiceRequest::Portal => ("/v1/portal", "https://billing.stripe.com/"),
            ServiceRequest::Entitlements => ("/v1/entitlements", ""),
        };
        let result = self
            .signed_with(path, b"{}".to_vec(), self.session.as_ref().ok_or(Denied)?)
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
        if let Err(e) = self.store.save(l) {
            l.pending.clear();
            return Err(e);
        }
        self.session = None;
        self.resume().await
    }
    pub async fn recover_and_revoke_all(&mut self, k: &Kit) -> Result<()> {
        if k.origin != self.p {
            return Err(Denied);
        }
        if self.local.as_ref().is_some_and(|l| l.id != k.id) {
            return Err(Conflict);
        }
        let retry = match self.state() {
            State::Empty | State::RecoveryRequired => false,
            State::Pending
                if Event::inspect(&self.local.as_ref().ok_or(Conflict)?.pending)?.op
                    == "recover" =>
            {
                match self.resume().await {
                    Err(Denied) => true,
                    result => return result,
                }
            }
            _ => return Err(Conflict),
        };
        let mut l = match &self.local {
            Some(old) => old.clone(),
            None => Local::fresh()?,
        };
        l.id = k.id;
        let c = self.history(&l, k).await?;
        if c.devices.is_empty() || c.recovery != k.keys()? || c.generation != k.generation {
            return Err(Denied);
        }
        if retry {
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
            if self.local.is_some() {
                l = Local::fresh()?;
                l.id = k.id;
            }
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
            self.store.save(&l)?;
            self.local = Some(l)
        }
        let l = self.local.as_ref().ok_or(Denied)?;
        let ack = self.submit("takeover", l, &k.signing()?).await?;
        Self::check_ack(&ack, &l.pending)?;
        self.resume().await
    }
}
