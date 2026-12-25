use super::*;
use client::{Client, State, Transport};
use wire::http::{Challenge, Cursor, Headers, Mutation, PAGE_SIZE, Page, Proof, cursor_proof};

#[cfg(feature = "folio-preview")]
mod folio;

// No runtime or socket is needed, even with the portable feature set.
fn run<F: Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("fixture unexpectedly suspended"),
    }
}
fn vector_kit() -> Kit {
    Kit::parse(P, fixture()["kit"].as_str().unwrap()).unwrap()
}
fn vector_record() -> Vec<u8> {
    decode(fixture()["genesis"].as_str().unwrap()).unwrap()
}
// The independent encoding vectors intentionally use an unrelated recipient key.
// For round trips bind both recovery keys and re-sign the synthetic genesis.
fn genesis() -> Vec<u8> {
    let mut event = Event::inspect(&vector_record()).unwrap();
    event.recovery = vector_kit().keys().unwrap();
    event.sign(&SigningKey::from_bytes(&std::array::from_fn(|i| {
        i as u8 + 32
    })))
}
fn kit() -> Kit {
    let mut k = vector_kit();
    k.id = hash(&genesis());
    Kit::parse(P, &k.export()).unwrap()
}

#[test]
fn matching_signer_without_matching_recovery_recipient_is_rejected() {
    let relay = Relay::default();
    relay.0.lock().unwrap().records.push(vector_record());
    assert_eq!(run(vector_kit().preview_new_device(&relay)), Err(Denied));
    assert_eq!(relay.0.lock().unwrap().takeovers, 0);
}

#[derive(Clone, Default)]
struct Relay(Arc<Mutex<History>>);

#[derive(Default)]
struct History {
    #[cfg(feature = "folio-preview")]
    folio: folio::Exchange,
    records: Vec<Vec<u8>>,
    challenge: Option<Key>,
    reads: usize,
    takeovers: usize,
    issue_unexpected_token: bool,
    offline: bool,
    lose_takeover_reply: bool,
    closing_signer: Option<(Key, Key)>,
}

impl Relay {
    fn fresh() -> Self {
        let relay = Self::default();
        relay.0.lock().unwrap().records.push(genesis());
        relay
    }
    fn change(&self, op: &str) {
        let mut h = self.0.lock().unwrap();
        let chain = Chain::read(P, &h.records[..1], None).unwrap();
        let actor = *chain.devices.keys().next().unwrap();
        let signer = SigningKey::from_bytes(&std::array::from_fn(|i| i as u8 + 32));
        let record = Event {
            origin: P.into(),
            op: op.into(),
            id: chain.id,
            prev: hash(h.records.last().unwrap()),
            revision: h.records.len() as u64 + 1,
            actor,
            target: if op == "close" { ZERO } else { actor },
            keys: Keys::NONE,
            rights: if op == "close" { 0 } else { 7 },
            recovery: chain.recovery,
            generation: chain.generation,
        }
        .sign(&signer);
        h.records.push(record);
    }
}
fn validate_request(
    path: &str,
    device: Key,
    signer: Key,
    body: &[u8],
    headers: Headers,
) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    wire::http::Request {
        origin: P,
        path,
        token: [9; 32],
        device,
        body,
    }
    .validate(signer, now, |name| {
        headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    })?;
    Ok(())
}
impl Transport for Relay {
    async fn post(
        &self,
        origin: &str,
        path: &str,
        headers: Headers,
        body: Vec<u8>,
    ) -> Result<Vec<u8>> {
        assert_eq!(origin, P);
        #[cfg(feature = "folio-preview")]
        if path == "/v1/folio" {
            return self.0.lock().unwrap().publish_or_read(headers, body);
        }
        if path == "/v1/commit" {
            let mut h = self.0.lock().unwrap();
            let chain = Chain::read(P, &h.records, None)?;
            let request: Mutation = serde_json::from_slice(&body).unwrap();
            let bytes = decode(&request.record)?;
            let actor = Event::inspect(&bytes)?.actor;
            let signer = chain.device(actor, 1)?.keys.sign;
            validate_request(path, actor, signer, &body, headers)?;
            if chain.next(&bytes)?.devices.is_empty() {
                h.closing_signer = Some((actor, signer));
            }
            h.records.push(bytes);
            return Ok(body);
        }
        assert_eq!(
            headers,
            vec![("content-type", "application/json".to_string())]
        );
        let mut h = self.0.lock().unwrap();
        if h.offline {
            return Err(Offline);
        }
        if path == "/v1/challenge" {
            assert_eq!(body, b"{}");
            let nonce = random()?;
            h.challenge = Some(nonce);
            return Ok(serde_json::to_vec(&Challenge {
                challenge: encode(&nonce),
            })
            .unwrap());
        }
        let nonce = h.challenge.take().unwrap();
        #[cfg(feature = "folio-preview")]
        if path == "/v1/register" {
            return h.register(nonce, body);
        }
        let chain = Chain::read(P, &h.records, None)?;
        match path {
            "/v1/resolve" => {
                h.reads += 1;
                let c: Cursor = serde_json::from_slice(&body).unwrap();
                assert_eq!(key(&c.challenge)?, nonce);
                let device = key(&c.device)?;
                let id = key(&c.id)?;
                let head = key(&c.head)?;
                let after = c.after as usize;
                let signer = if let Some((actor, signer)) = h.closing_signer {
                    if device != actor || head != chain.head || c.after != chain.revision {
                        return Err(Denied);
                    }
                    signer
                } else if device == ZERO {
                    chain.recovery.sign
                } else {
                    chain.device(device, 0)?.keys.sign
                };
                verify(
                    signer,
                    &cursor_proof(P, id, device, nonce, c.after, head)?,
                    &decode(&c.signature)?,
                )?;
                if id != chain.id
                    || after > h.records.len()
                    || (after > 0 && hash(&h.records[after - 1]) != head)
                {
                    return Err(Conflict);
                }
                let records = h.records[after..]
                    .iter()
                    .take(PAGE_SIZE)
                    .map(|r| encode(r))
                    .collect();
                let token = (h.issue_unexpected_token
                    || (h.closing_signer.is_none() && device != ZERO && after == h.records.len()))
                .then(|| encode(&[9; 32]));
                Ok(serde_json::to_vec(&Page {
                    records,
                    more: h.records.len() - after > PAGE_SIZE,
                    token,
                })
                .unwrap())
            }
            "/v1/takeover" => {
                let request: Proof = serde_json::from_slice(&body).unwrap();
                let record = request.record.unwrap();
                let bytes = decode(&record)?;
                let device = key(&request.device)?;
                assert_eq!(key(&request.challenge)?, nonce);
                assert_eq!(key(&request.id)?, chain.id);
                verify(
                    chain.recovery.sign,
                    &proof(P, "takeover", chain.id, device, nonce, hash(&bytes)),
                    &decode(&request.signature)?,
                )?;
                let next = chain.next(&bytes)?;
                assert!(next.devices.contains_key(&device));
                h.records.push(bytes);
                h.takeovers += 1;
                if h.lose_takeover_reply {
                    return Err(Offline);
                }
                Ok(serde_json::to_vec(&Mutation { record }).unwrap())
            }
            _ => panic!("unexpected endpoint during recovery"),
        }
    }
}

#[test]
fn preview_is_read_only_and_confirmation_requires_the_reviewed_head() {
    let relay = Relay::fresh();
    let k = kit();
    let preview = run(k.preview_new_device(&relay)).unwrap();
    assert_eq!(
        (preview.revision, preview.generation, preview.device_count),
        (1, 1, 1)
    );
    assert_eq!(preview.head, k.id);
    assert!(preview.can_recover);
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let open = |keys: &mut KeysForTest| {
        Client::open(
            P,
            relay.clone(),
            Store::with_backend(db.clone(), P, keys).unwrap(),
        )
        .unwrap()
    };
    let mut c = open(&mut keys);
    assert_eq!(run(c.preview_recovery(&k)).unwrap(), preview);
    relay.change("permissions");
    assert_eq!(run(c.recover_confirmed(&k, preview.head)), Err(Conflict));
    assert_eq!(c.state(), State::Empty);
    assert_eq!(db.0.lock().unwrap().as_ref().unwrap().version, 0);
    assert_eq!(relay.0.lock().unwrap().takeovers, 0);
    let next = run(c.preview_recovery(&k)).unwrap();
    assert_eq!(next.revision, 2);
    assert_eq!(c.session_remaining(), None);
    run(c.recover_confirmed(&k, next.head)).unwrap();
    let remaining = c.session_remaining().unwrap();
    assert!(!remaining.is_zero() && remaining <= std::time::Duration::from_secs(295));
    assert_eq!(c.state(), State::Connected);
    let revision = c.membership().unwrap().revision;
    assert_eq!(revision, 3);
    let version = db.0.lock().unwrap().as_ref().unwrap().version;
    let checked = run(c.preview_recovery(&k)).unwrap();
    assert_eq!(checked.revision, revision);
    assert!(!checked.can_recover);
    assert_eq!(c.state(), State::Connected);
    assert_eq!(run(c.recover_confirmed(&k, checked.head)), Err(Conflict));
    assert_eq!(relay.0.lock().unwrap().takeovers, 1);
    let reopened = open(&mut keys);
    assert_eq!(run(reopened.preview_recovery(&k)).unwrap(), checked);
    assert_eq!(reopened.state(), State::Locked);
    assert!(reopened.session_remaining().is_none());
    assert_eq!(db.0.lock().unwrap().as_ref().unwrap().version, version);
}

#[test]
fn recovery_preview_checks_pages_kit_and_explicit_absence_of_sessions() {
    let relay = Relay::fresh();
    let k = kit();
    for _ in 0..PAGE_SIZE {
        relay.change("permissions");
    }
    let (progress, check) = operation::observe(k.preview_new_device(&relay));
    let checked = run(check).unwrap();
    let view = progress.snapshot();
    assert_eq!(view.stage, operation::Stage::RecoveryHistory);
    assert_eq!(view.outcome, operation::Outcome::Complete);
    assert_eq!(view.verified_pages, 2);
    assert!(view.remaining.is_none());
    assert_eq!(checked.revision, PAGE_SIZE as u64 + 1);
    assert_eq!(relay.0.lock().unwrap().reads, 2);
    let mut wrong = kit();
    wrong.generation += 1;
    assert_eq!(run(wrong.preview_new_device(&relay)), Err(Denied));
    wrong.generation = i64::MAX as u64 + 1;
    assert!(Kit::parse(P, &wrong.export()).is_err());
    let mut wrong = kit();
    wrong.secret[0] ^= 1;
    assert_eq!(run(wrong.preview_new_device(&relay)), Err(Denied));
    relay.0.lock().unwrap().issue_unexpected_token = true;
    assert_eq!(run(k.preview_new_device(&relay)), Err(Invalid));
    relay.0.lock().unwrap().issue_unexpected_token = false;
    relay.change("close");
    assert_eq!(run(k.preview_new_device(&relay)), Err(Denied));
    relay.0.lock().unwrap().offline = true;
    assert_eq!(run(k.preview_new_device(&relay)), Err(Offline));
    assert_eq!(relay.0.lock().unwrap().takeovers, 0);
}

#[test]
fn preview_refuses_cross_identity_pending_and_rolled_back_pins() {
    let relay = Relay::fresh();
    let k = kit();
    let mut keys = KeysForTest::default();
    let db = Memory::default();
    let mut l = device_with_checkpoint();
    let mut check = |local: &Local| {
        let mut store = Store::with_backend(db.clone(), P, &mut keys).unwrap();
        store.save(local).unwrap();
        let c = Client::open(P, relay.clone(), store).unwrap();
        run(c.preview_recovery(&k))
    };
    assert_eq!(check(&l), Err(Conflict));
    l.pending = vec![1];
    assert_eq!(check(&l), Err(Conflict));
    assert_eq!(relay.0.lock().unwrap().reads, 0);
    l.pending.clear();
    l.id = k.id;
    l.checkpoint = None;
    l.revision = 2;
    assert_eq!(check(&l), Err(Conflict));
    assert_eq!(relay.0.lock().unwrap().reads, 1);
    assert_eq!(relay.0.lock().unwrap().takeovers, 0);
}

#[cfg(all(feature = "native", tessera_platform))]
#[test]
fn native_preview_never_creates_a_store_or_exposes_the_kit() {
    let path = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("tessera-review-{}.db", encode(&random().unwrap())));
    let relay = Relay::fresh();
    let mut keys = KeysForTest::default();
    let mut call = |head: Option<Key>| {
        let bytes = run(ffi::recovery_result(
            &path,
            kit(),
            head.map_or(ffi::RecoveryIntent::Preview, ffi::RecoveryIntent::Confirm),
            relay.clone(),
            &mut keys,
        ))
        .unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    };
    let id = kit().id;
    assert_eq!(
        call(None),
        serde_json::json!({"state":"recoveryPreview","revision":1,"generation":1,"deviceCount":1,"head":encode(&id),"canRecover":true})
    );
    assert!(!path.exists());
    assert_eq!(
        call(Some(id)),
        serde_json::json!({"state":"recovered","generation":1,"revision":2})
    );
    let before = std::fs::read(&path).unwrap();
    let checked = call(None);
    assert_eq!(checked["canRecover"], false);
    assert_eq!(checked["revision"], 2);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(relay.0.lock().unwrap().takeovers, 1);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn lost_confirmation_reply_requires_reconciliation_without_a_second_takeover() {
    let relay = Relay::fresh();
    let k = kit();
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let mut open = || {
        Client::open(
            P,
            relay.clone(),
            Store::with_backend(db.clone(), P, &mut keys).unwrap(),
        )
        .unwrap()
    };
    let mut client = open();
    let preview = run(client.preview_recovery(&k)).unwrap();
    relay.0.lock().unwrap().lose_takeover_reply = true;
    let (progress, confirm) = operation::observe(client.recover_confirmed(&k, preview.head));
    assert_eq!(run(confirm), Err(Offline));
    let outcome = progress.snapshot();
    assert_eq!(outcome.stage, operation::Stage::Takeover);
    assert_eq!(outcome.action, operation::Action::Refresh);
    assert_eq!(outcome.cause, operation::Cause::Offline);
    drop(client);
    let mut reopened = open();
    assert!(reopened.pending_recovery().unwrap());
    assert_eq!(run(reopened.preview_recovery(&k)), Err(Conflict));
    assert_eq!(
        run(reopened.recover_confirmed(&k, preview.head)),
        Err(Conflict)
    );
    run(reopened.resume()).unwrap();
    assert_eq!(reopened.state(), State::Connected);
    assert_eq!(reopened.membership().unwrap().revision, 2);
    assert_eq!(relay.0.lock().unwrap().takeovers, 1);
}

#[cfg(all(feature = "native", tessera_platform))]
#[test]
fn management_requires_fresh_confirmation_before_signing() {
    use ffi::management::{Change, apply};
    let relay = Relay::fresh();
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let mut open = || {
        Client::open(
            P,
            relay.clone(),
            Store::with_backend(db.clone(), P, &mut keys).unwrap(),
        )
        .unwrap()
    };
    let k = kit();
    let mut client = open();
    run(client.recover_confirmed(&k, k.id)).unwrap();
    let head = client.membership().unwrap().head;
    let me = client.device().unwrap();
    assert_eq!(
        run(apply(&mut open(), k.id, k.id, Change::Close)).err(),
        Some(Conflict)
    );
    assert_eq!(
        run(apply(&mut open(), me, head, Change::Close)).err(),
        Some(Conflict)
    );
    assert_eq!(
        run(apply(&mut open(), k.id, head, Change::Revoke(me))).err(),
        Some(Denied)
    );
    assert_eq!(
        run(apply(&mut open(), k.id, head, Change::Permissions(me, 0))).err(),
        Some(Denied)
    );
    assert_eq!(relay.0.lock().unwrap().records.len(), 2);
    let mut client = open();
    let result = run(apply(&mut client, k.id, head, Change::Permissions(me, 1))).unwrap();
    assert_eq!(&*result, br#"{"state":"permissionsChanged"}"#);
    let next = client.membership().unwrap();
    assert_eq!(next.device(me, 0).unwrap().rights, 1);
    assert_eq!(
        run(apply(&mut open(), k.id, head, Change::Close)).err(),
        Some(Conflict)
    );
    let result = run(apply(&mut open(), k.id, next.head, Change::Close)).unwrap();
    assert_eq!(&*result, br#"{"state":"closed"}"#);
    assert_eq!(open().state(), State::Closed);
    assert_eq!(relay.0.lock().unwrap().records.len(), 4);
}

#[cfg(all(feature = "native", tessera_platform))]
#[test]
fn recovery_retry_requires_an_existing_pending_takeover() {
    let path = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("tessera-retry-{}.db", encode(&random().unwrap())));
    let relay = Relay::fresh();
    let mut keys = KeysForTest::default();
    let mut call = |intent| {
        run(ffi::recovery_result(
            &path,
            kit(),
            intent,
            relay.clone(),
            &mut keys,
        ))
    };
    use ffi::RecoveryIntent::{Confirm, Resume};
    assert!(matches!(call(Resume), Err(Storage)));
    assert!(!path.exists());
    relay.0.lock().unwrap().lose_takeover_reply = true;
    assert!(matches!(call(Confirm(kit().id)), Err(Offline)));
    let result = call(Resume).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&result).unwrap()["state"],
        "recovered"
    );
    assert!(matches!(call(Resume), Err(Conflict)));
    assert_eq!(relay.0.lock().unwrap().takeovers, 1);
    std::fs::remove_file(path).unwrap();
}
