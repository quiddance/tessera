use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use pairing::{Invitation, Progress};
const P: &str = "https://identity.example";
fn fixture() -> serde_json::Value {
    serde_json::from_slice(include_bytes!("../tests/fixtures/v1.json")).unwrap()
}
#[test]
fn independent_vectors() {
    let f = fixture();
    let field = |k: &str| decode(f[k].as_str().unwrap()).unwrap();
    let g = field("genesis");
    let records = [g.clone()];
    let c = Chain::read(P, &records, None).unwrap();
    assert_eq!(c.id.as_slice(), field("principal"));
    let (&id, d) = c.devices.first_key_value().unwrap();
    let proof = proof(
        P,
        "register",
        c.id,
        id,
        std::array::from_fn(|i| i as u8),
        c.head,
    );
    assert_eq!(proof, field("proof"));
    verify(d.keys.sign, &proof, &field("signature")).unwrap();
    let challenge = std::array::from_fn(|i| i as u8);
    let cursor = http::cursor_proof(P, c.id, id, challenge, 1, c.head).unwrap();
    assert_eq!(cursor, field("cursor"));
    verify(d.keys.sign, &cursor, &field("cursor_signature")).unwrap();
    let changed = http::cursor_proof(P, c.id, id, challenge, 2, c.head).unwrap();
    assert!(verify(d.keys.sign, &changed, &field("cursor_signature")).is_err());
    assert!(http::cursor_proof(P, c.id, id, challenge, 0, c.head).is_err());
    assert!(http::cursor_proof(P, c.id, id, challenge, 1, ZERO).is_err());
    let k = Kit::parse(P, f["kit"].as_str().unwrap()).unwrap();
    assert_eq!(k.keys().unwrap().sign.as_slice(), field("recovery_sign"));
    let aead = XChaCha20Poly1305::new((&*k.secret).into());
    let n: [u8; 24] = std::array::from_fn(|i| i as u8);
    assert_eq!(
        aead.encrypt(
            (&n).into(),
            Payload {
                msg: b"synthetic",
                aad: b"context"
            }
        )
        .unwrap(),
        field("xchacha")
    );
    assert!(
        aead.decrypt(
            (&n).into(),
            Payload {
                msg: &field("xchacha"),
                aad: b"wrong"
            }
        )
        .is_err()
    );
    for item in f["invalid"].as_array().unwrap() {
        assert!(Chain::read(P, &[decode(item.as_str().unwrap()).unwrap()], None).is_err())
    }
    assert!(Chain::read("https://other.example", &records, None).is_err());
    assert!(Chain::read(P, &records, Some((2, c.head))).is_err());
    assert!(Chain::read(P, &records, Some((1, random().unwrap()))).is_err());
    assert!(Chain::read(P, &[g.clone(), g], None).is_err())
}
#[test]
fn malformed_kit_and_oversized_record() {
    let f = fixture();
    let mut b = decode(f["kit"].as_str().unwrap()).unwrap();
    for i in 0..b.len() {
        b[i] ^= 1;
        assert!(Kit::parse(P, &encode(&b)).is_err());
        b[i] ^= 1
    }
    for n in 0..2049 {
        let bytes = vec![n as u8; n];
        assert!(Event::inspect(&bytes).is_err());
        assert!(Kit::parse(P, &encode(&bytes)).is_err());
    }
}
#[test]
fn intercepted_invitation_never_authorizes() {
    let link = format!(
        "aven://pair/v1#{}.{}.120",
        encode(P.as_bytes()),
        encode(&random().unwrap())
    );
    assert!(Invitation::parse_for(P, "aven", &link, 0).is_ok());
    assert!(Invitation::parse_for(P, "aven", &link, 120).is_err());
    assert!(Invitation::parse_for("https://other.example", "aven", &link, 0).is_err());
    assert!(Invitation::parse_for(P, "other-app", &link, 0).is_err());
    for bad in [
        link.replace(".120", ".0120"),
        link.replace("pair/v1", "pair/v2"),
        format!("{link}?debug"),
        format!("{link}#more"),
        format!(
            "aven://pair/v1#{}.{}.120",
            encode(P.as_bytes()),
            encode(&ZERO)
        ),
    ] {
        assert!(Invitation::parse_for(P, "aven", &bad, 0).is_err())
    }
    let invitation = Invitation::parse_for(P, "aven", &link, 0).unwrap();
    assert!(invitation.link_for(P, "https", 0).is_err());
    assert!(invitation.link_for(P, "app://evil", 0).is_err());
    let private = invitation.link_for(P, "product-app", 0).unwrap();
    assert_eq!(
        Invitation::parse_for(P, "product-app", &private, 0)
            .unwrap()
            .session,
        invitation.session
    );
    use Progress::*;
    for state in [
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
    ] {
        for target in [Authenticating, Authorized, Approval, Completed] {
            assert!(state.advance(target).is_err())
        }
    }
}
#[test]
fn request_binding_and_expiry() {
    let sk = SigningKey::from_bytes(&random().unwrap());
    let pk = sk.verifying_key().to_bytes();
    let mut r = http::Request {
        origin: P,
        path: "/v1/membership",
        token: random().unwrap(),
        device: random().unwrap(),
        body: b"{}",
    };
    let headers = r.sign(&sk, 100).unwrap();
    let header = |key: &str| headers.iter().find(|v| v.0 == key).map(|v| v.1.as_str());
    assert!(r.validate(pk, 100, header).is_ok());
    assert!(r.validate(pk, 130, header).is_err());
    assert!(r.validate(pk, 94, header).is_err());
    r.origin = "https://other.example";
    assert!(r.validate(pk, 100, header).is_err());
    r.origin = P;
    r.device = random().unwrap();
    assert!(r.validate(pk, 100, header).is_err())
}
#[test]
fn signed_fork_and_downgrade() {
    let f = fixture();
    let r = decode(f["genesis"].as_str().unwrap()).unwrap();
    let c = Chain::read(P, std::slice::from_ref(&r), None).unwrap();
    let device = *c.devices.keys().next().unwrap();
    let signer = SigningKey::from_bytes(&std::array::from_fn(|i| i as u8 + 32));
    let mut event = Event {
        origin: P.into(),
        op: "permissions".into(),
        id: c.id,
        prev: c.head,
        revision: 2,
        actor: device,
        target: device,
        keys: Keys::NONE,
        rights: 1,
        recovery: c.recovery,
        generation: 1,
    };
    let a = event.sign(&signer);
    let new = c.next(&a).unwrap();
    event.rights = 5;
    let b = event.sign(&signer);
    assert!(c.next(&b).is_ok());
    assert!(Chain::read(P, &[r, b], Some((2, new.head))).is_err());
    assert!(new.next(&a).is_err());
    event.rights = 0;
    assert!(c.next(&event.sign(&signer)).is_err());
    event.op = "add".into();
    assert!(c.next(&event.sign(&signer)).is_err())
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn rfc9180_a_2_1_base() {
    use hpke::{
        Deserializable, OpModeR, aead::ChaCha20Poly1305, kdf::HkdfSha256, single_shot_open,
    };
    type K = X25519HkdfSha256;
    let (sk, pk) = K::derive_keypair(&unhex(
        "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
    ));
    assert_eq!(
        pk.to_bytes().as_slice(),
        unhex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
    );
    let enc = <K as Kem>::EncappedKey::from_bytes(&unhex(
        "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
    ))
    .unwrap();
    let mut ct = unhex(
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
    );
    let open = |data: &[u8]| {
        single_shot_open::<ChaCha20Poly1305, HkdfSha256, K>(
            &OpModeR::Base,
            &sk,
            &enc,
            b"Ode on a Grecian Urn",
            data,
            b"Count-0",
        )
    };
    assert_eq!(
        open(&ct).unwrap(),
        unhex("4265617574792069732074727574682c20747275746820626561757479")
    );
    ct[0] ^= 1;
    assert!(open(&ct).is_err())
}
#[test]
fn rfc8032_section_7_1_empty() {
    let pk = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        .try_into()
        .unwrap();
    let sig = unhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    verify(pk, b"", &sig).unwrap();
    assert!(verify(pk, b"x", &sig).is_err())
}
#[test]
fn replay_requires_signed_continuity_and_pin() {
    use crate::{
        reconcile::Replay,
        wire::http::{PAGE_SIZE, Page},
    };
    let f = fixture();
    let genesis = f["genesis"].as_str().unwrap();
    let c = Chain::read(P, &[decode(genesis).unwrap()], None).unwrap();
    let device = *c.devices.keys().next().unwrap();
    let sk = SigningKey::from_bytes(&std::array::from_fn(|i| i as u8 + 32));
    let mut change = Event {
        origin: P.into(),
        op: "permissions".into(),
        id: c.id,
        prev: c.head,
        revision: 2,
        actor: device,
        target: device,
        keys: Keys::NONE,
        rights: 1,
        recovery: c.recovery,
        generation: 1,
    };
    let r = change.sign(&sk);
    let mut local = Local::fresh().unwrap();
    local.id = c.id;
    local.revision = 2;
    local.head = hash(&r);
    let page = |records: Vec<String>| Page {
        records,
        more: false,
        token: None,
    };
    let mut old = Replay::new(&local).unwrap();
    old.append(P, c.id, page(vec![genesis.into()])).unwrap();
    assert!(matches!(old.finish(), Err(Conflict)));
    change.rights = 7;
    let fork = change.sign(&sk);
    let mut old = Replay::new(&local).unwrap();
    assert_eq!(
        old.append(P, c.id, page(vec![genesis.into(), encode(&fork)])),
        Err(Conflict)
    );
    let mut old = Replay::new(&local).unwrap();
    old.append(P, c.id, page(vec![genesis.into(), encode(&r)]))
        .unwrap();
    let restored = old.finish().unwrap();
    assert_eq!(restored.head, local.head);
    let bytes = restored.checkpoint();
    assert!(Chain::restore_local("https://other.example", &bytes).is_err());
    assert!(Chain::restore_local(P, &bytes[..bytes.len() - 1]).is_err());
    let restored = Chain::restore_local(P, &bytes).unwrap();
    assert_eq!(restored.checkpoint(), bytes);
    local.revision = 1;
    local.head = c.head;
    local.checkpoint = Some(c.clone());
    local.pending = r.clone();
    let mut race = Replay::new(&local).unwrap();
    race.append(P, c.id, page(vec![encode(&fork)])).unwrap();
    assert!(race.superseded);
    let mut altered = r.clone();
    altered[20] ^= 1;
    for bad in [
        page(vec![encode(&altered)]),
        page(vec![genesis.into()]),
        page(vec![encode(&r); PAGE_SIZE + 1]),
        Page {
            records: vec![encode(&r)],
            more: true,
            token: None,
        },
        Page {
            records: vec![encode(&r)],
            more: false,
            token: Some(encode(&c.id)),
        },
        Page {
            records: vec![],
            more: true,
            token: None,
        },
    ] {
        assert!(Replay::new(&local).unwrap().append(P, c.id, bad).is_err())
    }
}

use crate::store::{SealedRow, SealedRows, Store};
use custos::{Id, KeyStore, SecretKey};
use std::sync::{Arc, Mutex};
#[derive(Default)]
struct KeysForTest(Option<(Id, SecretKey)>);
impl KeyStore for KeysForTest {
    fn store_new(&mut self, id: Id, key: &SecretKey) -> custos::Result<()> {
        assert!(self.0.is_none());
        self.0 = Some((id, SecretKey::from_bytes(key.expose())?));
        Ok(())
    }
    fn load(&mut self, id: Id) -> custos::Result<SecretKey> {
        let (stored, secret) = self.0.as_ref().ok_or(custos::Error::Unavailable)?;
        assert!(id == *stored);
        SecretKey::from_bytes(secret.expose())
    }
}
#[derive(Default, Clone)]
struct Memory(Arc<Mutex<Option<SealedRow>>>);
impl SealedRows for Memory {
    fn read(&mut self, _: Key) -> Result<Option<SealedRow>> {
        Ok(self.0.lock().unwrap().as_ref().map(|row| SealedRow {
            credential: row.credential,
            version: row.version,
            ciphertext: row.ciphertext.clone(),
        }))
    }
    fn commit(&mut self, _: Key, row: &SealedRow) -> Result<()> {
        let mut slot = self.0.lock().unwrap();
        if slot.as_ref().map_or(0, |v| v.version + 1) != row.version {
            return Err(Conflict);
        }
        *slot = Some(SealedRow {
            credential: row.credential,
            version: row.version,
            ciphertext: row.ciphertext.clone(),
        });
        Ok(())
    }
}
#[test]
fn portable_store_rejects_stale_writes_and_modified_rows() {
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let mut open = || Store::with_backend(db.clone(), P, &mut keys).unwrap();
    let mut a = open();
    let mut b = open();
    let mut l = Local::fresh().unwrap();
    let genesis = decode(fixture()["genesis"].as_str().unwrap()).unwrap();
    let chain = Chain::read(P, &[genesis], None).unwrap();
    l.id = chain.id;
    l.head = chain.head;
    l.revision = 1;
    l.checkpoint = Some(chain);
    a.save_v1_fixture(&l).unwrap();
    let old = open().load(P).unwrap().unwrap();
    assert!(old.checkpoint.is_none());
    assert_eq!(old.pin(), l.pin());
    assert_eq!(old.keys(), l.keys());
    let mut a = open();
    a.save(&l).unwrap();
    assert_eq!(b.save(&l), Err(Conflict));
    assert_eq!(
        open().load(P).unwrap().unwrap().checkpoint.unwrap().head,
        l.head
    );
    assert!(open().load("https://other.example").is_err());
    db.0.lock().unwrap().as_mut().unwrap().ciphertext[72] ^= 1;
    assert!(matches!(open().load(P), Err(Storage)));
}

#[test]
fn page_requires_explicit_token_and_unambiguous_fields() {
    for body in [
        r#"{"records":[],"more":false}"#,
        r#"{"records":[],"more":false,"token":null,"more":true}"#,
        r#"{"records":[],"more":false,"token":null,"extra":1}"#,
    ] {
        assert!(serde_json::from_str::<http::Page>(body).is_err());
    }
    assert!(
        serde_json::from_str::<http::Page>(r#"{"records":[],"more":false,"token":null}"#).is_ok()
    );
}

#[test]
fn encrypted_device_name_round_trips_without_changing_authority() {
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let mut open = || Store::with_backend(db.clone(), P, &mut keys).unwrap();
    let mut l = device_with_checkpoint();
    let mut store = open();
    store.save_v1_fixture(&l).unwrap();
    assert_eq!(
        store.rename_current_device(P, l.device, 1, "", "Desk"),
        Err(Conflict)
    );
    store.save(&l).unwrap();
    let mut stale = open();
    let id = l.device;
    let name = "Work laptop · თბილისი";
    assert_eq!(
        store.rename_current_device(P, id, 2, "", name),
        Err(Conflict)
    );
    assert_eq!(
        store.rename_current_device(P, ZERO, 1, "", name),
        Err(Conflict)
    );
    assert_eq!(
        store.rename_current_device("https://other.example", id, 1, "", name),
        Err(Storage)
    );
    for invalid in [
        " Desk",
        "Desk ",
        "bad\nlabel",
        "a\u{202e}bc",
        "bad\0name",
        &"λ".repeat(49),
    ] {
        assert_eq!(
            store.rename_current_device(P, id, 1, "", invalid),
            Err(Invalid)
        );
    }
    store.rename_current_device(P, id, 1, "", name).unwrap();
    assert_eq!(
        stale.rename_current_device(P, id, 1, "", "Stale"),
        Err(Conflict)
    );
    assert_eq!(
        open().rename_current_device(P, id, 1, "", "Stale"),
        Err(Conflict)
    );
    let ciphertext = db.0.lock().unwrap().as_ref().unwrap().ciphertext.clone();
    assert!(!ciphertext.windows(name.len()).any(|w| w == name.as_bytes()));
    let restored = open().load(P).unwrap().unwrap();
    assert_eq!(restored.device_name.as_str(), name);
    assert_eq!(restored.pin(), l.pin());
    assert_eq!(restored.keys(), l.keys());
    assert_eq!(restored.id, l.id);
    assert_eq!(
        restored.checkpoint.unwrap().checkpoint(),
        l.checkpoint.as_ref().unwrap().checkpoint()
    );
    let limit = "λ".repeat(48);
    store.rename_current_device(P, id, 1, name, &limit).unwrap();
    store.rename_current_device(P, id, 1, &limit, "").unwrap();
    assert!(open().load(P).unwrap().unwrap().device_name.is_empty());
    l.pending = vec![1];
    store.save(&l).unwrap();
    assert_eq!(
        store.rename_current_device(P, id, 1, "", name),
        Err(Conflict)
    );
}

fn device_with_checkpoint() -> Local {
    let mut l = Local::fresh().unwrap();
    let k = Kit::parse(P, fixture()["kit"].as_str().unwrap()).unwrap();
    let create = Event {
        origin: P.into(),
        op: "create".into(),
        id: ZERO,
        prev: ZERO,
        revision: 1,
        actor: ZERO,
        target: l.device,
        keys: l.keys(),
        rights: 7,
        recovery: k.keys().unwrap(),
        generation: 1,
    }
    .sign(&l.signing());
    let chain = Chain::read(P, &[create], None).unwrap();
    l.id = chain.id;
    l.head = chain.head;
    l.revision = chain.revision;
    l.checkpoint = Some(chain);
    l
}

#[cfg(all(tessera_platform, feature = "native"))]
#[test]
fn sqlite_device_name_survives_reopen_and_cannot_create_a_provider() {
    let file = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "tessera-name-{}.sqlite",
        encode(&Id::random().unwrap().0)
    ));
    let mut keys = KeysForTest::default();
    let l = device_with_checkpoint();
    Store::open(&file, P, &mut keys).unwrap().save(&l).unwrap();
    let other = "https://other.example";
    assert!(matches!(
        Store::open_existing(&file, other, &mut keys),
        Err(Conflict)
    ));
    assert!(!Store::has_saved_identity(&file, other).unwrap());
    let name = "Synthetic laptop";
    Store::open_existing(&file, P, &mut keys)
        .unwrap()
        .rename_current_device(P, l.device, l.revision, "", name)
        .unwrap();
    let blob = std::fs::read(&file).unwrap();
    assert!(!blob.windows(name.len()).any(|part| part == name.as_bytes()));
    let restored = Store::open(&file, P, &mut keys)
        .unwrap()
        .load(P)
        .unwrap()
        .unwrap();
    assert_eq!(restored.device_name.as_str(), name);
    assert_eq!(restored.pin(), l.pin());
    std::fs::remove_file(file).unwrap();
}

mod recovery;

#[cfg(feature = "desktop-credentials")]
pub(crate) fn desktop_roundtrip<K: KeyStore>(keys: impl Fn() -> K) -> Id {
    let db = Memory::default();
    let open = || Store::with_backend(db.clone(), P, &mut keys()).unwrap();
    let local = device_with_checkpoint();
    open().save(&local).unwrap();
    let restored = open().load(P).unwrap().unwrap();
    assert_eq!(restored.pin(), local.pin());
    assert_eq!(restored.keys(), local.keys());
    db.0.lock().unwrap().as_ref().unwrap().credential
}

#[cfg(feature = "desktop-credentials")]
#[test]
fn failed_credential_readback_never_commits_or_replaces_a_reference() {
    struct Unavailable;
    impl KeyStore for Unavailable {
        fn store_new(&mut self, _: Id, _: &SecretKey) -> custos::Result<()> {
            Ok(())
        }
        fn load(&mut self, _: Id) -> custos::Result<SecretKey> {
            Err(custos::Error::Unavailable)
        }
    }
    let db = Memory::default();
    let denied = || Store::with_backend(db.clone(), P, &mut Unavailable);
    assert!(matches!(denied(), Err(Storage)));
    assert!(db.0.lock().unwrap().is_none());
    let mut keys = KeysForTest::default();
    let local = device_with_checkpoint();
    Store::with_backend(db.clone(), P, &mut keys)
        .unwrap()
        .save(&local)
        .unwrap();
    assert!(matches!(denied(), Err(Storage)));
    let restored = Store::with_backend(db, P, &mut keys)
        .unwrap()
        .load(P)
        .unwrap()
        .unwrap();
    assert_eq!(restored.keys(), local.keys());
}
