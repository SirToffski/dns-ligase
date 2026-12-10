use super::*;
use std::path::Path;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

fn test_identity(dir: &Path) -> TlsAcceptor {
    let cert = dir.join("resolver.pem");
    let key = dir.join("resolver.key");
    let output = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-days",
            "1",
            "-subj",
            "/CN=resolver.test",
            "-addext",
            "subjectAltName=DNS:resolver.test",
            "-addext",
            "basicConstraints=CA:FALSE",
            "-out",
        ])
        .arg(&cert)
        .arg("-keyout")
        .arg(&key)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(cert).unwrap()],
            PrivateKeyDer::from_pem_file(key).unwrap(),
        )
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

async fn serve(listener: TcpListener, tls: TlsAcceptor, handshakes: Arc<AtomicUsize>) {
    let mut handlers = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.unwrap();
                let tls = tls.clone();
                let handshakes = handshakes.clone();
                handlers.spawn(async move {
                    // A plaintext TCP fallback to this endpoint is a test failure.
                    let mut first = [0];
                    assert_eq!(stream.peek(&mut first).await.unwrap(), 1);
                    assert_eq!(first[0], 22, "expected TLS handshake");
                    let Ok(mut stream) = tls.accept(stream).await else { return };
                    handshakes.fetch_add(1, Ordering::SeqCst);
                    while let Ok(len) = stream.read_u16().await {
                        let mut wire = vec![0; usize::from(len)];
                        stream.read_exact(&mut wire).await.unwrap();
                        let mut msg = DnsMessage::parse(&wire).unwrap();
                        msg.header.flags |= 0x8080; // QR and RA; preserve request flags.
                        msg.answers.push(DnsResourceRecord {
                            name: msg.questions[0].name.clone(), rtype: 1, rclass: 1, ttl: 60,
                            rdata: vec![127, 0, 0, 1], cname_target: None,
                        });
                        let reply = msg.serialize().unwrap();
                        stream.write_u16(reply.len() as u16).await.unwrap();
                        stream.write_all(&reply).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                });
            }
            Some(result) = handlers.join_next() => result.unwrap(),
        }
    }
}

async fn reload(app: &App, marker: &str) {
    let offset = app.log().len();
    app.write_config();
    app.signal("-HUP");
    tokio::time::timeout(Duration::from_secs(5), async {
        while !app.log()[offset..].contains(marker) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing {marker}: {}", app.log()));
}

#[tokio::test]
async fn stalled_handshake_uses_the_exchange_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = App::new(addr.port());
    test_identity(&app.dir);
    let config = toml::from_str(&format!(
        "address='127.0.0.1'\nport={}\ntransport='tls'\ntls_server_name='resolver.test'\ntls_ca_file='{}'",
        addr.port(), app.dir.join("resolver.pem").display()
    )).unwrap();
    let upstream = rust_dns::upstream::Upstream::from_config(&config).unwrap();
    // TCP completes while the peer leaves the TLS ClientHello unanswered.
    let error = tokio::time::timeout(Duration::from_secs(4), upstream.resolve_a("list.test"))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn strict_tls_pool_serves_clients_and_list_lookups_and_reloads_trust() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let mut app = App::new(addr.port());
    let tls = test_identity(&app.dir);
    let roots = app.dir.join("trusted.pem");
    fs::copy(app.dir.join("resolver.pem"), &roots).unwrap();
    let options = format!(
        "transport='tls'\ntls_server_name='resolver.test'\ntls_ca_file='{}'",
        roots.display()
    );
    app.upstream_options = options.clone();
    let connections = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn(serve(listener, tls, connections.clone()));
    let list = http(None).await;
    app.urls.push(list.url.replace("127.0.0.1", "lists.test"));
    app.start();
    app.wait_log("Initial remote refresh completed.").await;
    assert_eq!(list.count.load(Ordering::SeqCst), 1);
    assert_eq!(rcode(&app.udp("old.list").await.unwrap()), 3);
    let mut query = DnsMessage::new_query(17, "flags.test", 1);
    query.header.flags |= 0x0010; // CD
    query.add_opt_record(1232).unwrap(); // DO
    let answer = app.udp_message(&query).await.unwrap();
    assert_eq!(answer.header.flags & 0x10, 0x10);
    assert!(answer.edns_do);
    assert_eq!(answer.a_records().len(), 1);
    assert_eq!(app.tcp("tcp.test").await.a_records().len(), 1);
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    app.urls.clear();
    // A malformed replacement must leave the working TLS pool active.
    fs::write(&roots, "no certificates").unwrap();
    reload(&app, "Failed to prepare update").await;
    assert_eq!(
        app.udp("still-working.test")
            .await
            .unwrap()
            .a_records()
            .len(),
        1
    );
    fs::copy(app.dir.join("resolver.pem"), &roots).unwrap();
    app.upstream_options = options.replace("resolver.test", "wrong.test");
    reload(&app, "Configuration reloaded successfully").await;
    assert_eq!(rcode(&app.udp("wrong-name.test").await.unwrap()), 2);

    app.upstream_options = options;
    reload(&app, "Configuration reloaded successfully").await;
    assert_eq!(app.tcp("trusted.test").await.a_records().len(), 1);
    // Rotate the CA file in place. A new, valid but unrelated anchor must
    // invalidate the warm connection even with identical configuration.
    let other = app.dir.join("other");
    fs::create_dir(&other).unwrap();
    test_identity(&other);
    fs::copy(other.join("resolver.pem"), &roots).unwrap();
    reload(&app, "Configuration reloaded successfully").await;
    assert_eq!(rcode(&app.tcp("untrusted.test").await), 2);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), udp.recv(&mut [0; 512]))
            .await
            .is_err()
    );
    app.stop().await;
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}
