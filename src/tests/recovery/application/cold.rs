//! Native application initialization with disposable SQLite and synthetic credentials.
use super::*;
use crate::operation::{self, Action, Cause, Outcome, Stage};
use client::ApplicationSession;
use std::{
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};

struct Database(PathBuf);

impl Database {
    fn new() -> Self {
        Self(
            std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("cold-{}.sqlite", encode(&Id::random().unwrap().0))),
        )
    }
    fn version(&self) -> i64 {
        rusqlite::Connection::open_with_flags(&self.0, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row("SELECT version FROM secret", [], |r| r.get(0))
            .unwrap()
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        if self.0.exists() {
            std::fs::remove_file(&self.0).unwrap();
        }
    }
}

#[derive(Clone)]
enum Behavior {
    Normal,
    Delay,
    Throttle,
    Deny,
    Block(Arc<tokio::sync::Notify>),
}

#[derive(Clone)]
struct Provider {
    db: Arc<Database>,
    relay: Relay,
    behavior: Behavior,
    calls: Arc<Mutex<Vec<String>>>,
    started: mpsc::Sender<()>,
}

impl Provider {
    fn new(behavior: Behavior) -> (Self, mpsc::Receiver<()>) {
        let (started, rx) = mpsc::channel();
        (
            Self {
                db: Arc::new(Database::new()),
                relay: Relay::default(),
                behavior,
                calls: Default::default(),
                started,
            },
            rx,
        )
    }
    fn scope(&self) -> ApplicationSession<Counter, Self> {
        ApplicationSession::new(P, self.clone()).unwrap()
    }
}
impl Transport for Provider {
    async fn post(&self, p: &str, path: &str, headers: Headers, body: Vec<u8>) -> Result<Vec<u8>> {
        self.calls.lock().unwrap().push(path.to_string());
        match path {
            "/v1/challenge" => {
                assert_eq!(headers, [("content-type", "application/json".to_owned())]);
                assert_eq!(body, b"{}");
                let _ = self.started.send(());
                match &self.behavior {
                    Behavior::Normal => (),
                    Behavior::Delay => tokio::time::sleep(Duration::from_millis(300)).await,
                    Behavior::Throttle => operation::http_status(429, Some("120"))?,
                    Behavior::Deny => return Err(Denied),
                    Behavior::Block(started) => {
                        started.notify_one();
                        std::future::pending::<()>().await;
                    }
                }
            }
            "/v1/register" => assert_eq!(self.db.version(), 1),
            "/v1/counter" => assert_eq!(self.db.version(), 2),
            _ => panic!("unexpected request"),
        }
        self.relay.post(p, path, headers, body).await
    }
}

// The anonymous request must be able to progress while this job thread is blocked.
struct Keys(mpsc::Receiver<()>, KeysForTest);
impl KeyStore for Keys {
    fn store_new(&mut self, id: Id, key: &SecretKey) -> custos::Result<()> {
        self.0.recv_timeout(Duration::from_secs(5)).unwrap();
        self.1.store_new(id, key)
    }
    fn load(&mut self, id: Id) -> custos::Result<SecretKey> {
        self.1.load(id)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn only_valid_creation_overlaps_and_signed_requests_wait_for_storage() {
    let (io, started) = Provider::new(Behavior::Normal);
    let scope = io.scope();
    for body in [READ, CANCEL, b"bad", b""] {
        assert!(
            scope
                .exchange_native(&io.db.0, body.to_vec(), || Ok(KeysForTest::default()))
                .await
                .is_err()
        );
    }
    assert!(!io.db.0.exists());
    assert!(io.calls.lock().unwrap().is_empty());
    scope
        .exchange_native(&io.db.0, INCREMENT.to_vec(), || {
            Ok(Keys(started, KeysForTest::default()))
        })
        .await
        .unwrap();
    assert_eq!(
        *io.calls.lock().unwrap(),
        ["/v1/challenge", "/v1/register", "/v1/counter"]
    );
    // The lost key on an existing database must stop before the network.
    assert_eq!(
        scope
            .exchange_native(&io.db.0, INCREMENT.to_vec(), || Ok(KeysForTest::default()))
            .await,
        Err(Storage)
    );
    assert_eq!(io.calls.lock().unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn early_throttle_keeps_pending_identity_and_retry_guidance() {
    let (io, _) = Provider::new(Behavior::Throttle);
    let scope = io.scope();
    let (progress, job) =
        operation::observe(
            scope.exchange_native(&io.db.0, INCREMENT.to_vec(), || Ok(KeysForTest::default())),
        );
    assert_eq!(job.await, Err(Offline));
    let s = progress.snapshot();
    assert_eq!(s.stage, Stage::Register);
    assert_eq!(s.cause, Cause::Throttled);
    assert_eq!(s.action, Action::Refresh);
    assert!(s.retry_after > Duration::from_secs(110) && s.retry_after <= Duration::from_secs(120));
    assert_eq!(*io.calls.lock().unwrap(), ["/v1/challenge"]);
    assert_eq!(io.db.version(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn cancellation_drops_the_challenge_without_signing() {
    let started = Arc::new(tokio::sync::Notify::new());
    let (io, _) = Provider::new(Behavior::Block(started.clone()));
    let scope = io.scope();
    let references = Arc::strong_count(&started);
    let (progress, job) =
        operation::observe(
            scope.exchange_native(&io.db.0, INCREMENT.to_vec(), || Ok(KeysForTest::default())),
        );
    tokio::select! {
        _ = started.notified() => (),
        _ = job => panic!("blocked challenge unexpectedly completed"),
    }
    assert_eq!(progress.snapshot().outcome, Outcome::Cancelled);
    assert_eq!(progress.snapshot().action, Action::Refresh);
    assert_eq!(io.db.version(), 1);
    // The scope and provider remain alive, but no background request does.
    tokio::time::timeout(Duration::from_secs(5), async {
        while Arc::strong_count(&started) != references {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*io.calls.lock().unwrap(), ["/v1/challenge"]);
}

#[test]
fn stale_success_only_replaces_the_anonymous_challenge() {
    let db = Memory::default();
    let relay = Relay::default();
    let mut c = open(&db, &mut KeysForTest::default(), &relay);
    let stale = Instant::now() - Duration::from_secs(46);
    // The relay only accepts a nonce it issued, never this expired placeholder.
    run(c.exchange_checked::<Counter>(
        INCREMENT.to_vec(),
        client::Enrollment::CreateIfMissing,
        async { Ok(Some((stale, ZERO))) },
    ))
    .unwrap();
    let h = relay.0.lock().unwrap();
    assert_eq!(h.records.len(), 1);
    assert_eq!(h.counter.requests, [INCREMENT]);
}

#[test]
fn denied_replacement_challenge_stops_before_registration_or_resolution() {
    let (mut io, _) = Provider::new(Behavior::Normal);
    let headers = vec![("content-type", "application/json".to_owned())];
    let bytes = run(io.post(P, "/v1/challenge", headers, b"{}".to_vec())).unwrap();
    let nonce = key(&serde_json::from_slice::<Challenge>(&bytes)
        .unwrap()
        .challenge)
    .unwrap();
    let stale = Instant::now() - Duration::from_secs(46);
    io.behavior = Behavior::Deny;
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let store = Store::with_backend(db.clone(), P, &mut keys).unwrap();
    let mut c = Client::open(P, io.clone(), store).unwrap();
    let result = run(c.exchange_checked::<Counter>(
        INCREMENT.to_vec(),
        client::Enrollment::CreateIfMissing,
        async { Ok(Some((stale, nonce))) },
    ));
    assert_eq!(result, Err(Denied));
    assert_eq!(
        *io.calls.lock().unwrap(),
        ["/v1/challenge", "/v1/challenge"]
    );
    let device = c.device().unwrap();
    drop(c);
    let reopened = open(&db, &mut keys, &io.relay);
    assert_eq!(reopened.state(), State::Pending);
    assert_eq!(reopened.device(), Some(device));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn provisioning_failure_never_registers() {
    struct Locked(mpsc::Receiver<()>);
    impl KeyStore for Locked {
        fn store_new(&mut self, _: Id, _: &SecretKey) -> custos::Result<()> {
            self.0.recv_timeout(Duration::from_secs(5)).unwrap();
            Err(custos::Error::Unavailable)
        }
        fn load(&mut self, _: Id) -> custos::Result<SecretKey> {
            panic!("no key created")
        }
    }
    let (io, started) = Provider::new(Behavior::Normal);
    let result = io
        .scope()
        .exchange_native(&io.db.0, INCREMENT.to_vec(), || Ok(Locked(started)))
        .await;
    assert_eq!(result, Err(Storage));
    assert_eq!(*io.calls.lock().unwrap(), ["/v1/challenge"]);
    assert!(!Store::has_saved_identity(&io.db.0, P).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "paired local cold-registration timings"]
async fn paired_cold_registration() {
    let mut samples = [Vec::new(), Vec::new()];
    for pair in 0..10 {
        for index in [pair % 2, 1 - pair % 2] {
            let (io, _) = Provider::new(Behavior::Delay);
            let scope = io.scope();
            let start = Instant::now();
            if index == 0 {
                let store = Store::open(&io.db.0, P, &mut KeysForTest::default()).unwrap();
                scope.exchange(store, INCREMENT.to_vec()).await.unwrap();
            } else {
                scope
                    .exchange_native(&io.db.0, INCREMENT.to_vec(), || Ok(KeysForTest::default()))
                    .await
                    .unwrap();
            }
            samples[index].push(start.elapsed().as_micros());
            assert_eq!(
                *io.calls.lock().unwrap(),
                ["/v1/challenge", "/v1/register", "/v1/counter"]
            );
        }
    }
    for (label, mut times) in ["serial", "overlap"].into_iter().zip(samples) {
        times.sort_unstable();
        eprintln!(
            "{label} microseconds {times:?}, median {}",
            (times[4] + times[5]) / 2
        );
    }
}
