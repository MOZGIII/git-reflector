//! Tests of the metrics page over a real socket.

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Starts a server whose page says `text`, and returns its address and task.
async fn start(text: &'static str) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let page = super::Page {
        content_type: hyper::header::HeaderValue::from_static(
            "text/plain; version=0.0.4; charset=utf-8",
        ),
        render: std::sync::Arc::new(move || text.to_owned()),
    };
    (addr, tokio::spawn(super::serve(listener, page)))
}

/// Sends `request` to `addr` and returns the whole response.
async fn exchange(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn serves_the_page_at_its_path() {
    let (addr, _task) = start("up 1\n").await;
    let response = exchange(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(
        response.contains("content-type: text/plain; version=0.0.4; charset=utf-8\r\n"),
        "{response}"
    );
    assert!(response.ends_with("\r\n\r\nup 1\n"), "{response}");
}

#[tokio::test]
async fn refuses_other_paths_and_methods() {
    let (addr, _task) = start("up 1\n").await;
    for path in ["/", "/metrics/", "/metricsx", "/other"] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let response = exchange(addr, &request).await;
        assert!(response.starts_with("HTTP/1.1 404 "), "{path}: {response}");
        assert!(!response.contains("up 1"), "{path}: {response}");
    }
    let response = exchange(
        addr,
        "POST /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 405 "), "{response}");
    assert!(response.contains("allow: GET\r\n"), "{response}");
}

#[tokio::test]
async fn stops_with_its_task() {
    let (addr, task) = start("up 1\n").await;
    // A connection that is open and idle ends when the server does.
    let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
    task.abort();
    let _ = task.await;
    // Whether it ends cleanly or is reset, it ends.
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        idle.read_to_end(&mut rest),
    )
    .await;
    assert!(ended.is_ok(), "the idle connection outlived the server");
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn only_so_many_connections_are_served_at_once() {
    let (addr, _task) = start("up 1\n").await;
    // Connections that say nothing, as many as are served at once. Each has begun a request,
    // so that the server has it by the time the next one comes.
    let mut idle = Vec::new();
    for _ in 0..super::CONNECTIONS_LIMIT.get() {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"GET ").await.unwrap();
        idle.push(stream);
    }
    let request = "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let one_more = exchange(addr, request);
    tokio::pin!(one_more);
    // One more waits: it is connected, and not served.
    let waited = tokio::time::timeout(std::time::Duration::from_millis(300), &mut one_more).await;
    assert!(waited.is_err(), "{waited:?}");
    // Once one of the others goes, it is served.
    idle.pop();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), one_more)
        .await
        .expect("the connection that waited was never served");
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
}
