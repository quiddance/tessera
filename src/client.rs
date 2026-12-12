use super::*;
use serde_json::Value;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use store::Store;
use tessera_wire::http::*;

/// Trusted host transport. Production callers use Https. Keep responses and headers out of logs.
pub trait Transport {
    fn post(
        &self,
        p: &str,
        path: &str,
        h: Headers,
        b: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send;
}
pub struct Https(reqwest::Client);
impl Https {
    pub fn new() -> Result<Self> {
        let c = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| Offline)?;
        Ok(Self(c))
    }
}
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
    session: Option<Zeroizing<Key>>,
    current: Option<Chain>,
}
#[derive(PartialEq, Debug)]
pub enum State {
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
    pub fn open(origin: &str, io: T, store: Store) -> Result<Self> {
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
            _ if self.session.is_some() => State::Connected,
            _ => State::Locked,
        }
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
    async fn prove(&self, purpose: &str, l: &Local, sk: &SigningKey, head: Key) -> Result<Reply> {
        let challenge: Value =
            serde_json::from_slice(&self.post("/v1/challenge", b"{}".to_vec()).await?)
                .map_err(|_| Invalid)?;
        let nonce = key(challenge["challenge"].as_str().ok_or(Invalid)?)?;
        let device = if purpose == "history" { ZERO } else { l.device };
        let msg = proof(&self.p, purpose, l.id, device, nonce, head);
        let body = Proof {
            id: encode(&l.id),
            device: encode(&device),
            challenge: encode(&nonce),
            signature: encode(&sk.sign(&msg).to_bytes()),
            record: matches!(purpose, "register" | "recover").then(|| encode(&l.pending)),
        };
        let r = self
            .post(
                &format!("/v1/{purpose}"),
                serde_json::to_vec(&body).map_err(|_| Invalid)?,
            )
            .await?;
        serde_json::from_slice(&r).map_err(|_| Invalid)
    }
    fn validate(&self, r: &Reply, l: &Local) -> Result<Chain> {
        if r.records.len() > 256 {
            return Err(Invalid);
        }
        let records = r
            .records
            .iter()
            .map(|v| decode(v))
            .collect::<Result<Vec<_>>>()?;
        let chain = Chain::read(&self.p, &records, l.pin())?;
        if chain.id != l.id {
            return Err(Conflict);
        }
        Ok(chain)
    }
    fn accept(&mut self, r: Reply, expected: Key) -> Result<()> {
        let l = self.local.as_ref().ok_or(Denied)?;
        let c = self.validate(&r, l)?;
        if c.head != expected || c.device(l.device, 0)?.keys != l.keys() {
            return Err(Conflict);
        }
        let token = r.token.map(|v| key(&v)).transpose()?.map(Zeroizing::new);
        let l = self.local.as_mut().ok_or(Denied)?;
        let pending = std::mem::take(&mut l.pending);
        let old = (l.head, l.revision);
        l.head = c.head;
        l.revision = c.revision;
        if let Err(e) = self.store.save(l) {
            l.pending = pending;
            (l.head, l.revision) = old;
            return Err(e);
        }
        self.session = token;
        self.current = Some(c);
        Ok(())
    }
    /// Safe after a lost response. First check whether the pending head already committed.
    pub async fn resume(&mut self) -> Result<()> {
        let l = self.local.as_ref().ok_or(Denied)?;
        if l.pending.is_empty() {
            let r = self.prove("session", l, &l.signing(), l.head).await?;
            return self.accept(r, l.head);
        }
        let head = hash(&l.pending);
        let event = Event::inspect(&l.pending)?;
        if event.op == "create" {
            let r = self.prove("register", l, &l.signing(), head).await?;
            return self.accept(r, head);
        }
        match self.prove("session", l, &l.signing(), head).await {
            Ok(r) => return self.accept(r, head),
            Err(Denied) => {}
            Err(e) => return Err(e),
        }
        if event.op == "recover" {
            return Err(Denied);
        }
        let r = self.prove("session", l, &l.signing(), l.head).await?;
        if self.validate(&r, l)?.head != l.head {
            return Err(Conflict);
        }
        self.session = Some(Zeroizing::new(key(&r.token.ok_or(Denied)?)?));
        let b = serde_json::to_vec(&Mutation {
            record: encode(&l.pending),
        })
        .map_err(|_| Invalid)?;
        let r = self.signed("/v1/change", b).await?;
        self.accept(serde_json::from_slice(&r).map_err(|_| Invalid)?, head)?;
        let l = self.local.as_ref().ok_or(Denied)?;
        let r = self.prove("session", l, &l.signing(), head).await?;
        self.accept(r, head)
    }
    async fn signed(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        let l = self.local.as_ref().ok_or(Denied)?;
        let token = **self.session.as_ref().ok_or(Denied)?;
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
    pub async fn service(&self, request: ServiceRequest) -> Result<ServiceResponse> {
        if self.state() != State::Connected {
            return Err(Denied);
        }
        let (path, host) = match request {
            ServiceRequest::Checkout => ("/v1/checkout", "https://checkout.stripe.com/"),
            ServiceRequest::Portal => ("/v1/portal", "https://billing.stripe.com/"),
            ServiceRequest::Entitlements => ("/v1/entitlements", ""),
        };
        let v: Value = serde_json::from_slice(&self.signed(path, b"{}".to_vec()).await?)
            .map_err(|_| Invalid)?;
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
        self.change("rotate", ZERO, k.keys()?, k.generation).await
    }
    pub async fn revoke(&mut self, target: Key) -> Result<()> {
        let c = self.current.as_ref().ok_or(Denied)?;
        self.change("revoke", target, c.recovery, c.generation)
            .await
    }
    async fn change(
        &mut self,
        op: &str,
        target: Key,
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
            rights: 0,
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
        if let Some(l) = self.local.as_ref() {
            if l.id != k.id || l.pending.is_empty() || Event::inspect(&l.pending)?.op != "recover" {
                return Err(Conflict);
            }
            match self.resume().await {
                Err(Denied) => {}
                result => return result,
            }
        } else {
            let mut l = Local::fresh()?;
            l.id = k.id;
            let r = self.prove("history", &l, &k.signing()?, ZERO).await?;
            let c = self.validate(&r, &l)?;
            if c.recovery != k.keys()? || c.generation != k.generation {
                return Err(Denied);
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
            self.store.save(&l)?;
            self.local = Some(l)
        }
        let l = self.local.as_ref().ok_or(Denied)?;
        let head = hash(&l.pending);
        let r = self.prove("recover", l, &k.signing()?, head).await?;
        self.accept(r, head)
    }
}
