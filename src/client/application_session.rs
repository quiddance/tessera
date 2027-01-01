//! One application, provider and host-selected workspace. Never retain an open
//! store, device signing key or a request. Dropping the scope forgets the token.
use super::*;
use std::{marker::PhantomData, sync::Mutex};

type Binding = (Key, Key, u64, Key);

struct Ticket {
    binding: Binding,
    session: Session,
    used: Instant,
}

#[derive(Default)]
struct Slot {
    generation: u64,
    ticket: Option<Ticket>,
}

impl Slot {
    fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.ticket = None;
    }
}

// A cancelled or refused job retires its generation. A slow reply can never
// resurrect a ticket invalidated by another request.
struct Attempt<'a> {
    slot: &'a Mutex<Slot>,
    generation: u64,
    completed: bool,
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.completed
            && let Ok(mut slot) = self.slot.lock()
            && slot.generation == self.generation
        {
            slot.clear();
        }
    }
}

/// Allocate a separate scope per workspace and discard it on lock or switch.
/// The caller supplies a freshly opened protected store on every exchange.
pub struct ApplicationSession<P, T> {
    origin: String,
    transport: T,
    slot: Mutex<Slot>,
    protocol: PhantomData<fn() -> P>,
}

impl<P: ApplicationProtocol, T: Transport + Clone> ApplicationSession<P, T> {
    pub fn new(origin: &str, transport: T) -> Result<Self> {
        provider(origin)?;
        if !valid_application::<P>() {
            return Err(Invalid);
        }
        Ok(Self {
            origin: origin.to_owned(),
            transport,
            slot: Mutex::default(),
            protocol: PhantomData,
        })
    }

    fn binding(client: &Client<T>) -> Option<Binding> {
        let l = client.local.as_ref()?;
        let chain = l.checkpoint.as_ref()?;
        if !l.pending.is_empty()
            || chain.id != l.id
            || chain.revision != l.revision
            || chain.head != l.head
            || chain.device(l.device, P::REQUIRED_RIGHTS).ok()?.keys != l.keys()
        {
            return None;
        }
        Some((l.id, l.device, l.revision, l.head))
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut slot) = self.slot.lock() {
            slot.clear();
        }
    }

    /// Overlapping jobs sign independently. Never hold a lock across network
    /// IO or replay a failed request.
    pub async fn exchange(&self, store: Store, body: Vec<u8>) -> Result<Vec<u8>> {
        let enrollment = application_policy::<P>(&body)?;
        self.exchange_checked(store, body, enrollment, async { Ok(None) })
            .await
    }

    async fn exchange_checked(
        &self,
        store: Store,
        body: Vec<u8>,
        enrollment: Enrollment,
        challenge: impl Future<Output = Result<Option<(Instant, Key)>>>,
    ) -> Result<Vec<u8>> {
        let mut client = Client::open(&self.origin, self.transport.clone(), store)
            .inspect_err(|_| self.clear())?;
        let binding = Self::binding(&client);
        let mut attempt = {
            let mut slot = self.slot.lock().map_err(|_| Unsupported)?;
            if let Some(ticket) = &slot.ticket
                && ticket.session.current()
                && ticket.used.elapsed() < Duration::from_secs(60)
                && binding == Some(ticket.binding)
            {
                client.current = client.local.as_ref().and_then(|l| l.checkpoint.clone());
                client.session = Some(ticket.session.clone());
            } else {
                slot.clear();
            }
            Attempt {
                slot: &self.slot,
                generation: slot.generation,
                completed: false,
            }
        };
        let result = client
            .exchange_checked::<P>(body, enrollment, challenge)
            .await?;
        attempt.completed = true;
        if let Some(binding) = Self::binding(&client)
            && let Some(session) = client.session.take()
            && let Ok(mut slot) = self.slot.lock()
            && slot.generation == attempt.generation
        {
            slot.ticket = Some(Ticket {
                binding,
                session,
                used: Instant::now(),
            });
        }
        Ok(result)
    }
}

#[cfg(all(feature = "native", tessera_platform))]
impl<P: ApplicationProtocol, T: Transport + Clone + Send + Sync + 'static>
    ApplicationSession<P, T>
{
    pub(crate) async fn exchange_native<K: custos::KeyStore>(
        &self,
        db: &std::path::Path,
        body: Vec<u8>,
        credentials: impl FnOnce() -> Result<K>,
    ) -> Result<Vec<u8>> {
        let enrollment = application_policy::<P>(&body)?;
        let mut pending = tokio::task::JoinSet::new();
        let mut keys = credentials().inspect_err(|_| self.clear())?;
        let store = if enrollment == Enrollment::CreateIfMissing {
            // Absence is only a hint. Store::open and Client::open still check
            // the authoritative state before any signed request.
            if db.is_absolute()
                && db
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                && db.parent().is_some_and(|dir| dir.is_dir())
            {
                let origin = self.origin.clone();
                let io = self.transport.clone();
                pending.spawn(async move {
                    let started = Instant::now();
                    let endpoint = Endpoint {
                        p: &origin,
                        io: &io,
                    };
                    let (progress, challenge) = operation::observe(endpoint.challenge());
                    (started, progress, challenge.await)
                });
            }
            Store::open(db, &self.origin, &mut keys)
        } else {
            Store::open_existing(db, &self.origin, &mut keys)
        }
        .inspect_err(|_| self.clear())?;
        drop(keys);
        self.exchange_checked(store, body, enrollment, async move {
            // JoinSet aborts the anonymous request on storage failure or cancellation.
            // Let cancellation that arrived during blocking storage win first.
            if pending.is_empty() {
                return Ok(None);
            }
            tokio::task::yield_now().await;
            let (started, progress, result) = pending
                .join_next()
                .await
                .ok_or(Offline)?
                .map_err(|_| Offline)?;
            let key = result.inspect_err(|_| progress.propagate_failure())?;
            Ok(Some((started, key)))
        })
        .await
    }
}
