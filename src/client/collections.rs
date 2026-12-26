//! Explicit admin publication and recipient opening. Private device material
//! stays inside Tessera and a signed request can only target its own provider.
use super::*;
use hpke::{
    Deserializable, OpModeR, OpModeS, aead::ChaCha20Poly1305, kdf::HkdfSha256, single_shot_open,
    single_shot_seal,
};
use std::collections::BTreeMap;
use tessera_wire::collections::*;

pub struct Publication<'a> {
    pub profile: u32,
    pub schema: &'a str,
    pub epoch: u64,
    pub previous: Key,
    pub frontier: u32,
    pub before: &'a [u8],
    pub checkpoint: &'a [u8],
    pub recipients: BTreeMap<Key, bool>,
}

pub struct Opened {
    pub key: Zeroizing<Key>,
    pub id: Key,
    pub writable: bool,
    pub checkpoint: Vec<u8>,
}

impl<T: Transport> Client<T> {
    /// Service-authorized membership for the collection grant extension.
    pub fn sync_identity(&self) -> Option<(&str, Key, Key, u64)> {
        self.service_identity(4)
    }

    /// A separate installation-local storage secret, stable across membership
    /// revisions. It never travels with the collection or its key envelopes.
    pub fn sync_journal_key(&self, profile: u32, schema: &str) -> Result<Zeroizing<Key>> {
        let (origin, owner, device, _) = self.sync_identity().ok_or(Denied)?;
        if profile == 0 || schema.is_empty() || schema.len() > 96 {
            return Err(Invalid);
        }
        let mut context = Encoder::new(Vec::new());
        context
            .array(7)
            .unwrap()
            .str(SUITE)
            .unwrap()
            .str("local-sync-journal")
            .unwrap()
            .str(origin)
            .unwrap()
            .bytes(&owner)
            .unwrap()
            .bytes(&device)
            .unwrap()
            .u32(profile)
            .unwrap()
            .str(schema)
            .unwrap();
        let mut secret = Zeroizing::new(ZERO);
        Hkdf::<Sha256>::new(
            Some(&hash(&context.into_writer())),
            self.local.as_ref().ok_or(Denied)?.kem.as_ref(),
        )
        .expand(b"QUiDDANCE-V1/local-sync-journal", secret.as_mut())
        .map_err(|_| Invalid)?;
        Ok(secret)
    }

    pub fn prepare_collection(&self, input: Publication<'_>, secret: &Key) -> Result<Distribution> {
        let (_, _, device, revision) = self.sync_identity().ok_or(Denied)?;
        let chain = self.membership().ok_or(Denied)?;
        chain.device(device, 5)?;
        if *secret == ZERO || input.recipients.len() > MAX_RECIPIENTS {
            return Err(Invalid);
        }
        let header = Header {
            profile: input.profile,
            schema: input.schema.into(),
            epoch: input.epoch,
            revision,
            head: encode(&chain.head),
            author: encode(&device),
            previous: encode(&input.previous),
            frontier: input.frontier,
            before: encode(&hash(input.before)),
            after: encode(&hash(input.checkpoint)),
            commitment: encode(&hash(secret)),
        };
        let context = header.context(chain)?;
        let mut recipients = vec![];
        for (id, writable) in input.recipients {
            let public = chain.device(id, 4)?.keys.kem;
            let pk =
                <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&public).map_err(|_| Invalid)?;
            let aad = envelope_context(&context, id, writable);
            let (enc, sealed) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                &pk,
                &aad,
                secret,
                &aad,
            )
            .map_err(|_| Invalid)?;
            recipients.push(Recipient {
                device: encode(&id),
                writable,
                enc: encode(&enc.to_bytes()),
                ciphertext: encode(&sealed),
            });
        }
        let mut manifest = Manifest {
            header,
            recipients,
            signature: String::new(),
        };
        let signature = self
            .local
            .as_ref()
            .ok_or(Denied)?
            .signing()
            .sign(&manifest.transcript(chain)?);
        manifest.signature = encode(&signature.to_bytes());
        Ok(Distribution {
            manifest,
            checkpoint: encode(input.checkpoint),
        })
    }

    pub fn open_collection(
        &self,
        package: &Distribution,
        profile: u32,
        schema: &str,
        epoch: u64,
        previous: Key,
    ) -> Result<Opened> {
        let (_, _, device, _) = self.sync_identity().ok_or(Denied)?;
        let chain = self.membership().ok_or(Denied)?;
        let header = &package.manifest.header;
        if header.profile != profile
            || header.schema != schema
            || header.epoch != epoch
            || key(&header.previous)? != previous
        {
            return Err(Conflict);
        }
        let id = package.verify(chain)?;
        let recipient = package
            .manifest
            .recipients
            .iter()
            .find(|r| r.device == encode(&device))
            .ok_or(Denied)?;
        let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&key(&recipient.enc)?)
            .map_err(|_| Invalid)?;
        let (sk, _) =
            X25519HkdfSha256::derive_keypair(self.local.as_ref().ok_or(Denied)?.kem.as_ref());
        let aad = envelope_context(&header.context(chain)?, device, recipient.writable);
        let plain = Zeroizing::new(
            single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeR::Base,
                &sk,
                &enc,
                &aad,
                &decode(&recipient.ciphertext)?,
                &aad,
            )
            .map_err(|_| Denied)?,
        );
        if hash(&plain) != key(&header.commitment)? {
            return Err(Denied);
        }
        Ok(Opened {
            key: Zeroizing::new(plain.as_slice().try_into().map_err(|_| Invalid)?),
            id,
            writable: recipient.writable,
            checkpoint: decode(&package.checkpoint)?,
        })
    }

    pub async fn sync_keys(&self, owner: Key, operation: Operation) -> Result<Distribution> {
        let (_, id, _, _) = self.sync_identity().ok_or(Denied)?;
        if id != owner {
            return Err(Denied);
        }
        let body = serde_json::to_vec(&operation).map_err(|_| Invalid)?;
        if body.len() > 16384 {
            return Err(Invalid);
        }
        let response = self
            .signed_with(ROUTE, body, self.session.as_ref().ok_or(Denied)?)
            .await?;
        if response.len() > 16384 {
            return Err(Invalid);
        }
        let result: Distribution = serde_json::from_slice(&response).map_err(|_| Invalid)?;
        result.verify(self.membership().ok_or(Denied)?)?;
        Ok(result)
    }
}
