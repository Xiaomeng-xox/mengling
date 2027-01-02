// Real h2 streams over an in-memory duplex, sharing one connection window.
use super::*;

async fn pair() -> (
    h2::client::SendRequest<Bytes>,
    tokio::sync::mpsc::Receiver<h2::SendStream<Bytes>>,
) {
    let (client, server) = tokio::io::duplex(128 * 1024);
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        let mut conn = h2::server::handshake(server).await.unwrap();
        while let Some(Ok((_req, mut respond))) = conn.accept().await {
            let stream = respond.send_response(response(200), false).unwrap();
            if tx.send(stream).await.is_err() {
                break;
            }
        }
    });
    let (send, driver) = h2::client::Builder::new()
        .initial_window_size(32768)
        .handshake(client)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = driver.await;
    });
    (send, rx)
}
async fn stream(
    send: &h2::client::SendRequest<Bytes>,
    rx: &mut tokio::sync::mpsc::Receiver<h2::SendStream<Bytes>>,
) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let mut tx = send.clone().ready().await.unwrap();
    let (response, _) = tx
        .send_request(
            http::Request::get("https://localhost/test")
                .body(())
                .unwrap(),
            true,
        )
        .unwrap();
    (
        rx.recv().await.unwrap(),
        response.await.unwrap().into_body(),
    )
}
async fn read_exact(rx: &mut h2::RecvStream, expected: &[u8]) {
    let mut n = 0;
    while n < expected.len() {
        let b = rx.data().await.unwrap().unwrap();
        assert_eq!(b[..], expected[n..n + b.len()]);
        n += b.len();
        rx.flow_control().release_capacity(b.len()).unwrap();
    }
}

#[tokio::test]
async fn paused_reader_and_cancelled_writer() {
    timeout(Duration::from_secs(5), async {
        let (send, mut rx) = pair().await;
        let (mut big, mut slow) = stream(&send, &mut rx).await;
        let (mut small, mut fast) = stream(&send, &mut rx).await;
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let a = Activity::for_relay(true, false, gate.clone());
        let b = Activity::for_relay(true, false, gate.clone());
        let bytes = Bytes::from(vec![42; 256 * 1024]);
        let mut pending = Box::pin(write_h2_measured(&mut big, bytes.clone(), Some(&a)));
        tokio::select! {
            result=&mut pending=>panic!("paused stream completed {result:?}"),
            _=tokio::time::sleep(Duration::from_millis(20))=>{}
        }
        assert_ne!(a.wait_started.load(Ordering::Relaxed), 0);
        for i in 0..32 {
            let body = Bytes::from(vec![i; 256]);
            write_h2_measured(&mut small, body.clone(), Some(&b))
                .await
                .unwrap();
            read_exact(&mut fast, &body).await;
        }
        let (r, ()) = tokio::join!(pending, read_exact(&mut slow, &bytes));
        r.unwrap();
        // Cancel while queued for the shared gate, keeping the stream open.
        let guard = gate.lock().await;
        let blocked = write_h2_measured(&mut big, Bytes::from(vec![7; 16384]), Some(&a));
        assert!(timeout(Duration::from_millis(20), blocked).await.is_err());
        assert_eq!(big.capacity(), 0);
        assert_eq!(a.wait_started.load(Ordering::Relaxed), 0);
        drop(guard);
        write_h2_measured(&mut big, Bytes::from_static(b"ok"), Some(&a))
            .await
            .unwrap();
        read_exact(&mut slow, b"ok").await;
        // Cancel independently while awaiting a peer stream WINDOW_UPDATE.
        assert!(
            timeout(
                Duration::from_millis(20),
                write_h2_measured(&mut big, bytes, Some(&a))
            )
            .await
            .is_err()
        );
        assert_eq!(a.wait_started.load(Ordering::Relaxed), 0);
        write_h2_measured(&mut small, Bytes::from_static(b"ok"), Some(&b))
            .await
            .unwrap();
        read_exact(&mut fast, b"ok").await;
    })
    .await
    .unwrap();
}

#[test]
fn submillisecond_waits_are_not_lost() {
    let a = Activity::new();
    a.gate_ns.store(490000, Ordering::Relaxed);
    a.credit_ns.store(610000, Ordering::Relaxed);
    assert_eq!(a.total_wait_ms(), 1);
}

#[tokio::test]
async fn warmed_stream_shares_a_contended_gate() {
    timeout(Duration::from_secs(4), async {
        for busy in [false, true] {
            let (send, mut rx) = pair().await;
            let (mut out, mut reader) = stream(&send, &mut rx).await;
            let gate = Arc::new(tokio::sync::Mutex::new(()));
            let a = Activity::for_relay(true, false, gate.clone());
            a.h2_streak.store(8, Ordering::Relaxed);
            let data = Bytes::from(vec![17; 32768]);
            out.reserve_capacity(data.len());
            while out.capacity() < data.len() {
                std::future::poll_fn(|cx| out.poll_capacity(cx))
                    .await
                    .unwrap()
                    .unwrap();
            }
            let locked = if busy { Some(gate.lock().await) } else { None };
            let write = write_h2_measured(&mut out, data.clone(), Some(&a));
            let unlock = async {
                tokio::task::yield_now().await;
                drop(locked);
            };
            let (result, (), ()) = tokio::join!(biased; write,unlock,read_exact(&mut reader,&data));
            result.unwrap();
            assert_eq!(a.h2_large_sends.load(Ordering::Relaxed), u64::from(!busy));
            assert_eq!(a.h2_gate_waits.load(Ordering::Relaxed), u64::from(busy));
        }
    })
    .await
    .unwrap();
}
