use super::*;

#[tokio::test]
async fn optional_addresses_activate_independently_and_share_reloaded_rules() {
    let upstream = dns(false).await;
    let mut app = App::new(upstream.port);
    app.listen_options = r#"
listen_addr = ["127.0.0.1", "127.0.0.2"]
optional_listen_addr = ["127.0.0.3", "127.0.0.4"]
optional_bind_retry_interval_secs = 1
optional_bind_timeout_secs = 5"#
        .into();
    // Hold TCP on one optional address. UDP must be released between attempts.
    let busy = TcpListener::bind(("127.0.0.3", app.port)).await.unwrap();
    app.blocked.push("blocked.test".into());
    app.start();
    app.wait_log(&format!(
        "Optional listener 127.0.0.3:{} unavailable",
        app.port
    ))
    .await;
    app.wait_log(&format!(
        "Optional listener active on 127.0.0.4:{}",
        app.port
    ))
    .await;
    UdpSocket::bind(("127.0.0.3", app.port)).await.unwrap();
    let query = DnsMessage::new_query(42, "blocked.test", 1);
    for ip in ["127.0.0.1", "127.0.0.2", "127.0.0.4"] {
        assert_eq!(rcode(&app.udp_at(ip, &query).await.unwrap()), 3);
        assert_eq!(rcode(&app.tcp_at(ip, "blocked.test").await), 3);
    }
    drop(busy);
    app.wait_log(&format!(
        "Optional listener active on 127.0.0.3:{}",
        app.port
    ))
    .await;

    app.blocked.push("reloaded.test".into());
    app.listen_options = "listen_addr='127.0.0.5'".into();
    app.write_config();
    app.signal("-HUP");
    app.wait_log("Configuration reloaded successfully.").await;
    assert!(app.log().contains("Listener settings changed"));
    let query = DnsMessage::new_query(43, "reloaded.test", 1);
    for ip in ["127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"] {
        assert_eq!(rcode(&app.udp_at(ip, &query).await.unwrap()), 3);
        assert_eq!(rcode(&app.tcp_at(ip, "reloaded.test").await), 3);
    }
    assert!(TcpStream::connect(("127.0.0.5", app.port)).await.is_err());
    app.stop().await;
}

#[tokio::test]
async fn deadline_makes_one_final_bind_and_leaves_active_addresses_serving() {
    let upstream = dns(false).await;
    let mut app = App::new(upstream.port);
    app.listen_options = r#"
listen_addr = "127.0.0.1"
optional_listen_addr = ["127.0.0.2", "127.0.0.3"]
optional_bind_retry_interval_secs = 30
optional_bind_timeout_secs = 1"#
        .into();
    let late = UdpSocket::bind(("127.0.0.2", app.port)).await.unwrap();
    let occupied = UdpSocket::bind(("127.0.0.3", app.port)).await.unwrap();
    app.blocked.push("blocked.test".into());
    app.start();
    app.wait_log(&format!(
        "Optional listener 127.0.0.2:{} unavailable",
        app.port
    ))
    .await;
    drop(late);
    app.wait_log(&format!(
        "Optional listener 127.0.0.3:{} timed out",
        app.port
    ))
    .await;
    app.wait_log(&format!(
        "Optional listener active on 127.0.0.2:{}",
        app.port
    ))
    .await;
    drop(occupied);
    app.write_config();
    app.signal("-HUP");
    app.wait_log("Configuration reloaded successfully.").await;
    let query = DnsMessage::new_query(44, "blocked.test", 1);
    for ip in ["127.0.0.1", "127.0.0.2"] {
        assert_eq!(rcode(&app.udp_at(ip, &query).await.unwrap()), 3);
        assert_eq!(rcode(&app.tcp_at(ip, "blocked.test").await), 3);
    }
    UdpSocket::bind(("127.0.0.3", app.port)).await.unwrap();
    TcpListener::bind(("127.0.0.3", app.port)).await.unwrap();
    app.stop().await;
}
