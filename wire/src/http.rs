use super::*;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub id: String,
    pub device: String,
    pub challenge: String,
    pub signature: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub record: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub records: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub token: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mutation {
    pub record: String,
}
const COMPONENTS: &str = r#"("@method" "@target-uri" "@authority" "authorization" "content-digest" "content-type" "tessera-version")"#;
pub struct Request<'a> {
    pub origin: &'a str,
    pub path: &'a str,
    pub token: Key,
    pub device: Key,
    pub body: &'a [u8],
}
pub type Headers = Vec<(&'static str, String)>;
pub fn valid_path(path: &str) -> bool {
    path.starts_with("/v1/")
        && path
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'1' || b == b'/' || b == b'-')
}
impl Request<'_> {
    fn base(&self, time: u64, nonce: Key) -> Result<(Headers, String)> {
        let host = provider(self.origin)?;
        if !valid_path(self.path) {
            return Err(Invalid);
        }
        let params = format!(
            r#"{COMPONENTS};created={time};expires={};nonce="{}";keyid="{}";alg="ed25519""#,
            time.checked_add(30).ok_or(Invalid)?,
            encode(&nonce),
            encode(&self.device)
        );
        let mut h = vec![
            ("authorization", format!("Bearer {}", encode(&self.token))),
            (
                "content-digest",
                format!("sha-256=:{}:", STANDARD.encode(hash(self.body))),
            ),
            ("content-type", "application/json".into()),
            ("tessera-version", "1".into()),
        ];
        let mut s = format!(
            "\"@method\": POST\n\"@target-uri\": {}{}\n\"@authority\": {host}\n",
            self.origin, self.path
        );
        for (k, v) in &h {
            s.push_str(&format!("\"{k}\": {v}\n"))
        }
        s.push_str(&format!("\"@signature-params\": {params}"));
        h.push(("signature-input", format!("q={params}")));
        Ok((h, s))
    }
    pub fn sign(&self, sk: &SigningKey, time: u64) -> Result<Headers> {
        let (mut h, s) = self.base(time, random()?)?;
        h.push((
            "signature",
            format!("q=:{}:", STANDARD.encode(sk.sign(s.as_bytes()).to_bytes())),
        ));
        Ok(h)
    }
    pub fn validate<'a>(
        &self,
        pk: Key,
        now: u64,
        header: impl Fn(&str) -> Option<&'a str>,
    ) -> Result<Key> {
        let input = header("signature-input").ok_or(Denied)?;
        let param = |k: &str| {
            input
                .split(';')
                .find_map(|v| v.strip_prefix(k))
                .ok_or(Denied)
        };
        let created = param("created=")?.parse::<u64>().map_err(|_| Denied)?;
        if created > now.saturating_add(5) || now >= created.saturating_add(30) {
            return Err(Denied);
        }
        let nonce = key(param("nonce=")?.trim_matches('"'))?;
        let (h, s) = self.base(created, nonce)?;
        for (k, v) in h {
            if header(k) != Some(v.as_str()) {
                return Err(Denied);
            }
        }
        let sig = header("signature")
            .and_then(|s| s.strip_prefix("q=:"))
            .and_then(|s| s.strip_suffix(':'))
            .ok_or(Denied)?;
        verify(pk, s.as_bytes(), &STANDARD.decode(sig).map_err(|_| Denied)?)?;
        Ok(nonce)
    }
}

pub const PAGE_SIZE: usize = 64;
pub const LEGACY_LIMIT: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub challenge: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub id: String,
    pub device: String,
    pub challenge: String,
    pub signature: String,
    pub after: u64,
    pub head: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub records: Vec<String>,
    pub more: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub token: Option<String>,
}
pub fn cursor_proof(
    origin: &str,
    id: Key,
    device: Key,
    challenge: Key,
    after: u64,
    head: Key,
) -> Result<Vec<u8>> {
    if after > i64::MAX as u64 || (after == 0) != (head == ZERO) {
        return Err(Invalid);
    }
    let mut e = Encoder::new(Vec::new());
    e.array(2)
        .unwrap()
        .u64(after)
        .unwrap()
        .bytes(&head)
        .unwrap();
    Ok(proof(
        origin,
        "resolve",
        id,
        device,
        challenge,
        hash(&e.into_writer()),
    ))
}
