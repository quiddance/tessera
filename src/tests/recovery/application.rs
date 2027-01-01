//! Owner lifecycle with a single synthetic provider, no network or platform keychain.
use super::*;
use client::ServiceRequest;
use wire::http::Reply;

const INCREMENT: &[u8] = br#"{"increment":1}"#;
const READ: &[u8] = br#"{"read":true}"#;
const CANCEL: &[u8] = br#"{"cancel":true}"#;

struct Counter;
impl client::ApplicationProtocol for Counter {
    const PATH: &'static str = "/v1/counter";
    const REQUIRED_RIGHTS: u8 = 4;
    const MAX_BYTES: usize = 64;

    fn enrollment(body: &[u8]) -> Result<client::Enrollment> {
        match body {
            INCREMENT => Ok(client::Enrollment::CreateIfMissing),
            CANCEL => Ok(client::Enrollment::ResumePending),
            READ => Ok(client::Enrollment::Existing),
            _ => Err(Invalid),
        }
    }
}

#[derive(Default)]
pub(super) struct Exchange {
    lose_registration_reply: bool,
    requests: Vec<Vec<u8>>,
}

impl History {
    pub(super) fn register(&mut self, nonce: Key, body: Vec<u8>) -> Result<Vec<u8>> {
        let request: Proof = serde_json::from_slice(&body).unwrap();
        let record = request.record.unwrap();
        let bytes = decode(&record)?;
        let chain = Chain::read(P, std::slice::from_ref(&bytes), None)?;
        let device = key(&request.device)?;
        assert_eq!(key(&request.id)?, chain.id);
        assert_eq!(key(&request.challenge)?, nonce);
        verify(
            chain.device(device, 5)?.keys.sign,
            &proof(P, "register", chain.id, device, nonce, hash(&bytes)),
            &decode(&request.signature)?,
        )?;
        if !self.records.is_empty() {
            // A retry must reconcile the previously accepted genesis.
            assert_eq!(self.records[0], bytes);
            return Err(Denied);
        }
        self.records.push(bytes);
        if self.counter.lose_registration_reply {
            return Err(Offline);
        }
        Ok(serde_json::to_vec(&Reply {
            records: vec![record],
            token: Some(encode(&[9; 32])),
        })
        .unwrap())
    }

    pub(super) fn record_request(&mut self, headers: Headers, body: Vec<u8>) -> Result<Vec<u8>> {
        let chain = Chain::read(P, &self.records, None)?;
        assert_eq!(chain.devices.len(), 1);
        let device = *chain.devices.keys().next().unwrap();
        validate_request(
            "/v1/counter",
            device,
            chain.device(device, 4)?.keys.sign,
            &body,
            headers,
        )?;
        self.counter.requests.push(body);
        Ok(br#"{"ok":true}"#.to_vec())
    }
}

fn open(db: &Memory, keys: &mut KeysForTest, relay: &Relay) -> Client<Relay> {
    let store = Store::with_backend(db.clone(), P, keys).unwrap();
    Client::open(P, relay.clone(), store).unwrap()
}

#[test]
fn only_explicit_enrollment_can_activate_an_empty_store() {
    let db = Memory::default();
    let relay = Relay::default();
    let mut keys = KeysForTest::default();
    let mut c = open(&db, &mut keys, &relay);
    for body in [READ, CANCEL] {
        assert_eq!(run(c.exchange::<Counter>(body.to_vec())), Err(Denied));
    }
    for body in [vec![], b"{".to_vec(), vec![1; 65]] {
        assert_eq!(run(c.exchange::<Counter>(body)), Err(Invalid));
    }
    assert_eq!(c.state(), State::Empty);
    assert_eq!(c.device(), None);
    assert_eq!(db.0.lock().unwrap().as_ref().unwrap().version, 0);
    let h = relay.0.lock().unwrap();
    assert!(h.records.is_empty() && h.challenge.is_none() && h.counter.requests.is_empty());
}

#[test]
fn interrupted_first_request_reuses_the_pending_device_and_registration() {
    for after_commit in [false, true] {
        let db = Memory::default();
        let mut keys = KeysForTest::default();
        let relay = Relay::default();
        relay.0.lock().unwrap().offline = !after_commit;
        relay.0.lock().unwrap().counter.lose_registration_reply = after_commit;
        let mut c = open(&db, &mut keys, &relay);
        assert_eq!(run(c.exchange::<Counter>(INCREMENT.to_vec())), Err(Offline));
        assert_eq!(c.state(), State::Pending);
        let device = c.device().unwrap();
        drop(c);

        relay.0.lock().unwrap().offline = false;
        let mut c = open(&db, &mut keys, &relay);
        assert!(c.recovery_deferred());
        assert_eq!(run(c.exchange::<Counter>(READ.to_vec())), Err(Conflict));
        assert_eq!(
            relay.0.lock().unwrap().records.len(),
            usize::from(after_commit)
        );
        run(c.exchange::<Counter>(INCREMENT.to_vec())).unwrap();
        assert_eq!(c.device(), Some(device));
        let h = relay.0.lock().unwrap();
        assert_eq!(h.records.len(), 1);
        assert_eq!(c.membership().unwrap().id, hash(&h.records[0]));
        assert_eq!(h.counter.requests, [INCREMENT]);
    }
}

#[test]
fn cancel_after_interrupted_registration_never_resends_the_payload() {
    for after_commit in [false, true] {
        let db = Memory::default();
        let mut keys = KeysForTest::default();
        let relay = Relay::default();
        relay.0.lock().unwrap().offline = !after_commit;
        relay.0.lock().unwrap().counter.lose_registration_reply = after_commit;
        let mut c = open(&db, &mut keys, &relay);
        assert_eq!(run(c.exchange::<Counter>(INCREMENT.to_vec())), Err(Offline));
        let device = c.device().unwrap();
        drop(c);

        relay.0.lock().unwrap().offline = false;
        let mut c = open(&db, &mut keys, &relay);
        assert_eq!(run(c.exchange::<Counter>(READ.to_vec())), Err(Conflict));
        run(c.exchange::<Counter>(CANCEL.to_vec())).unwrap();
        assert_eq!(c.device(), Some(device));
        let h = relay.0.lock().unwrap();
        assert_eq!(h.records.len(), 1);
        assert_eq!(h.counter.requests, [CANCEL]);
    }
}

#[test]
fn device_only_identity_can_upgrade_to_verified_recovery() {
    let db = Memory::default();
    let relay = Relay::default();
    let mut keys = KeysForTest::default();
    let mut c = open(&db, &mut keys, &relay);
    run(c.exchange::<Counter>(INCREMENT.to_vec())).unwrap();
    let owner = c.membership().unwrap().id;
    let device = c.device().unwrap();
    assert!(c.recovery_deferred());
    drop(c);

    let mut c = open(&db, &mut keys, &relay);
    assert_eq!(c.state(), State::Locked);
    run(c.exchange::<Counter>(READ.to_vec())).unwrap();
    assert_eq!(c.membership().unwrap().id, owner);
    assert_eq!(c.device(), Some(device));
    assert!(matches!(c.prepare(), Err(Conflict)));
    assert!(matches!(
        run(c.service(ServiceRequest {
            path: "/v1/counter",
            body: b"{}",
            stage: crate::operation::Stage::ServiceAction,
            requires_recovery: true,
            changes_state: true,
        })),
        Err(Denied)
    ));
    #[cfg(feature = "pairing-preview")]
    assert!(matches!(
        c.reserve_pairing(client::reservations::Mode::Desktop),
        Err(Denied)
    ));
    assert_eq!(run(c.rotate(c.replacement().unwrap(), "")), Err(Conflict));
    assert!(c.recovery_deferred());

    let kit = c.replacement().unwrap();
    let saved = kit.export();
    relay.0.lock().unwrap().offline = true;
    assert_eq!(run(c.rotate(kit, &saved)), Err(Offline));
    drop(c);

    // An application request cannot finish interrupted recovery setup.
    relay.0.lock().unwrap().offline = false;
    let mut c = open(&db, &mut keys, &relay);
    assert_eq!(c.state(), State::Pending);
    assert_eq!(
        run(c.exchange::<Counter>(INCREMENT.to_vec())),
        Err(Conflict)
    );
    assert!(c.recovery_deferred());
    run(c.resume()).unwrap();
    assert!(!c.recovery_deferred());
    drop(c);

    let mut c = open(&db, &mut keys, &relay);
    assert!(!c.recovery_deferred());
    run(c.exchange::<Counter>(READ.to_vec())).unwrap();
    assert_eq!(c.device(), Some(device));
    assert_eq!(c.membership().unwrap().id, owner);
    assert_eq!(c.membership().unwrap().generation, 2);
    let verified = Kit::parse(P, &saved).unwrap();
    assert_eq!(verified.id, owner);
    drop(c);
    let mut restored = open(&Memory::default(), &mut KeysForTest::default(), &relay);
    let preview = run(restored.preview_recovery(&verified)).unwrap();
    assert!(preview.can_recover);
    run(restored.recover_confirmed(&verified, preview.head)).unwrap();
    assert_eq!(restored.membership().unwrap().id, owner);
    assert_ne!(restored.device(), Some(device));
    run(restored.exchange::<Counter>(READ.to_vec())).unwrap();
    assert_eq!(
        relay.0.lock().unwrap().counter.requests,
        [INCREMENT, READ, READ, READ]
    );
}

#[test]
fn application_cannot_resume_an_ordinary_pending_activation() {
    let db = Memory::default();
    let relay = Relay::default();
    let mut keys = KeysForTest::default();
    let mut c = open(&db, &mut keys, &relay);
    let draft = c.prepare().unwrap();
    let saved = draft.export();
    c.commit_draft(draft, &saved).unwrap();
    assert_eq!(
        run(c.exchange::<Counter>(INCREMENT.to_vec())),
        Err(Conflict)
    );
    assert!(!c.recovery_deferred());
    assert!(relay.0.lock().unwrap().records.is_empty());
    run(c.resume()).unwrap();
    run(c.exchange::<Counter>(INCREMENT.to_vec())).unwrap();
    assert_eq!(
        c.membership().unwrap().id,
        Kit::parse(P, &saved).unwrap().id
    );
    assert!(!c.recovery_deferred());
}

#[cfg(all(feature = "native", tessera_platform))]
#[test]
fn missing_device_key_never_replaces_a_saved_owner() {
    let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "application-{}.sqlite",
        encode(&Id::random().unwrap().0)
    ));
    let relay = Relay::default();
    let mut keys = KeysForTest::default();
    assert!(matches!(
        Store::open_existing(&path, P, &mut keys),
        Err(Storage)
    ));
    assert!(!path.exists() && keys.0.is_none());
    let store = Store::open(&path, P, &mut keys).unwrap();
    let mut c = Client::open(P, relay.clone(), store).unwrap();
    run(c.exchange::<Counter>(INCREMENT.to_vec())).unwrap();
    let owner = c.membership().unwrap().id;
    drop(c);

    let mut missing = KeysForTest::default();
    assert!(matches!(
        Store::open_existing(&path, P, &mut missing),
        Err(Storage)
    ));
    assert!(matches!(Store::open(&path, P, &mut missing), Err(Storage)));
    assert!(missing.0.is_none());
    let store = Store::open_existing(&path, P, &mut keys).unwrap();
    let mut c = Client::open(P, relay.clone(), store).unwrap();
    run(c.exchange::<Counter>(READ.to_vec())).unwrap();
    assert!(c.recovery_deferred());
    assert_eq!(c.membership().unwrap().id, owner);
    assert_eq!(relay.0.lock().unwrap().records.len(), 1);
    drop(c);
    std::fs::remove_file(path).unwrap();
}

mod session;

#[cfg(all(feature = "native", tessera_platform))]
mod cold;
