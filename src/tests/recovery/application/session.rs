use super::*;
use client::ApplicationProtocol;

#[derive(Default, Clone)]
struct Service {
    relay: Relay,
    failures: Arc<Mutex<Vec<Error>>>,
    pause: Arc<std::sync::atomic::AtomicBool>,
}

impl Transport for Service {
    async fn post(
        &self,
        origin: &str,
        path: &str,
        headers: Headers,
        body: Vec<u8>,
    ) -> Result<Vec<u8>> {
        if path == Counter::PATH
            && let Some(error) = self.failures.lock().unwrap().pop()
        {
            return Err(error);
        }
        if path == Counter::PATH && self.pause.swap(false, std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.relay.post(origin, path, headers, body).await
    }
}

#[test]
fn verified_exchange_never_activates_resumes_or_switches_principal() {
    let mut keys = KeysForTest::default();
    let store = Store::with_backend(Memory::default(), P, &mut keys).unwrap();
    let io = Service::default();
    let mut client = Client::open(P, io.clone(), store).unwrap();
    let send = |c: &Client<Service>, id, bytes| run(c.exchange_verified::<Counter>(id, bytes));
    assert_eq!(send(&client, ZERO, INCREMENT.to_vec()), Err(Denied));
    assert_eq!(client.state(), State::Empty);
    run(client.exchange::<Counter>(INCREMENT.to_vec())).unwrap();
    let identity = client.verified_identity::<Counter>().unwrap();
    let id = identity.1;
    assert_eq!(send(&client, ZERO, READ.to_vec()), Err(Denied));
    assert_eq!(send(&client, id, INCREMENT.to_vec()), Err(Denied));
    assert_eq!(send(&client, id, CANCEL.to_vec()), Err(Denied));
    for bytes in [vec![], vec![1; Counter::MAX_BYTES + 1], b"?".to_vec()] {
        assert_eq!(send(&client, id, bytes), Err(Invalid));
    }
    for (error, expected) in [(Offline, Offline), (Denied, Denied), (Conflict, Conflict)] {
        io.failures.lock().unwrap().push(error);
        let result = send(&client, id, READ.to_vec());
        assert_eq!(result, Err(expected));
        assert_eq!(client.verified_identity::<Counter>().unwrap(), identity);
    }
    send(&client, id, READ.to_vec()).unwrap();
    client.lock();
    assert!(client.verified_identity::<Counter>().is_none());
    assert_eq!(send(&client, id, READ.to_vec()), Err(Denied));
    assert_eq!(client.state(), State::Locked);
    let history = io.relay.0.lock().unwrap();
    assert_eq!(history.counter.requests, [INCREMENT, READ]);
}

#[test]
fn scoped_requests_reopen_storage_and_drop_authority_on_refusal_or_switch() {
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let io = Service::default();
    let scope = || client::ApplicationSession::<Counter, _>::new(P, io.clone()).unwrap();
    let mut open = || Store::with_backend(db.clone(), P, &mut keys).unwrap();
    let first = scope();
    run(first.exchange(open(), INCREMENT.to_vec())).unwrap();
    run(first.exchange(open(), READ.to_vec())).unwrap();
    run(first.exchange(open(), READ.to_vec())).unwrap();
    let resolves = || io.relay.0.lock().unwrap().reads;
    assert_eq!(resolves(), 0);
    // Even with a warm scope an empty store cannot read as the last user.
    let empty = Store::with_backend(Memory::default(), P, &mut KeysForTest::default()).unwrap();
    assert_eq!(run(first.exchange(empty, READ.to_vec())), Err(Denied));
    run(first.exchange(open(), READ.to_vec())).unwrap();
    assert_eq!(resolves(), 1);
    io.failures.lock().unwrap().push(Denied);
    assert_eq!(run(first.exchange(open(), INCREMENT.to_vec())), Err(Denied));
    assert_eq!(resolves(), 1);
    run(first.exchange(open(), READ.to_vec())).unwrap();
    assert_eq!(resolves(), 2);
    // Another workspace on the same identity must establish its own authority.
    run(scope().exchange(open(), READ.to_vec())).unwrap();
    assert_eq!(resolves(), 3);
    let history = io.relay.0.lock().unwrap();
    assert_eq!(
        history.counter.requests,
        [INCREMENT, READ, READ, READ, READ, READ]
    );
}

#[test]
fn overlapping_jobs_reuse_authority_and_cancellation_invalidates_it() {
    use std::task::{Context, Waker};
    let db = Memory::default();
    let mut keys = KeysForTest::default();
    let io = Service::default();
    let scope = client::ApplicationSession::<Counter, _>::new(P, io.clone()).unwrap();
    let mut open = || Store::with_backend(db.clone(), P, &mut keys).unwrap();
    run(scope.exchange(open(), INCREMENT.to_vec())).unwrap();
    io.pause.store(true, std::sync::atomic::Ordering::SeqCst);
    {
        let paused = scope.exchange(open(), READ.to_vec());
        let mut paused = std::pin::pin!(paused);
        assert!(
            paused
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        run(scope.exchange(open(), READ.to_vec())).unwrap();
        assert_eq!(io.relay.0.lock().unwrap().reads, 0);
    }
    run(scope.exchange(open(), READ.to_vec())).unwrap();
    let history = io.relay.0.lock().unwrap();
    assert_eq!(history.reads, 1);
    assert_eq!(history.counter.requests, [INCREMENT, READ, READ]);
}
