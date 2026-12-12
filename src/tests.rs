use super::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use pairing::{Invitation, Progress};
const P: &str = "https://identity.example";
fn fixture() -> serde_json::Value {
    serde_json::from_slice(include_bytes!("../../tessera-protocol/fixtures/v1.json")).unwrap()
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
    assert!(Invitation::parse(P, &link, 0).is_ok());
    assert!(Invitation::parse(P, &link, 120).is_err());
    assert!(Invitation::parse("https://other.example", &link, 0).is_err());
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
        for target in [Authorized, Approval, Completed] {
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
