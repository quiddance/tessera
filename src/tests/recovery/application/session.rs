use super::*;
use client::ApplicationProtocol;

#[derive(Default, Clone)]
struct Service {
    relay: Relay,
    failures: Arc<Mutex<Vec<Error>>>,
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
