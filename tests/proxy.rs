mod common;

use crate::common::{
    build_ca, build_client, build_proxy_client, run_proxy_server, start_http_server, start_proxy,
    HELLO_WORLD,
};

use anyhow::Result;
use async_http_proxy::http_connect_tokio;
use futures_util::{SinkExt, StreamExt};
use proxyfor::mutation::RequestMutator;
use proxyfor::server::{PrintMode, ServerBuilder};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn test_http() -> Result<()> {
    let (proxy_addr, stop_proxy) = start_proxy(false).await?;
    let (server_addr, stop_server) = start_http_server().await?;

    let proxy_client = build_proxy_client(&proxy_addr.to_string())?;

    let res = proxy_client
        .get(format!("http://localhost:{}/hello", server_addr.port()))
        .send()
        .await?;

    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[tokio::test]
async fn test_websocket() -> Result<()> {
    let (proxy_addr, stop_proxy) = start_proxy(false).await?;
    let (server_addr, stop_server) = start_http_server().await?;

    let mut stream = TcpStream::connect(proxy_addr).await?;
    http_connect_tokio(
        &mut stream,
        &server_addr.ip().to_string(),
        server_addr.port(),
    )
    .await?;

    let (mut ws, res) =
        tokio_tungstenite::client_async(format!("ws://{}", server_addr), stream).await?;

    assert_eq!(res.status(), 101);

    ws.send(Message::Text("hello".into())).await?;

    let message = ws
        .next()
        .await
        .and_then(|v| v.ok())
        .map(|v| v.to_string())
        .unwrap_or_default();
    assert_eq!(message, common::WORLD);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[tokio::test]
async fn test_reverse_http() -> Result<()> {
    let (server_addr, stop_server) = start_http_server().await?;

    let ca = build_ca()?;
    let server = ServerBuilder::new(ca)
        .print_mode(PrintMode::Nothing)
        .reverse_proxy_url(Some(format!("http://localhost:{}", server_addr.port())))
        .build();

    let (proxy_addr, stop_proxy) = run_proxy_server(server).await?;

    let client = build_client()?;

    let res = client
        .get(format!("http://localhost:{}/hello", proxy_addr.port()))
        .send()
        .await?;

    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[tokio::test]
async fn test_reverse_websocket() -> Result<()> {
    let (server_addr, stop_server) = start_http_server().await?;

    let ca = build_ca()?;
    let server = ServerBuilder::new(ca)
        .print_mode(PrintMode::Nothing)
        .reverse_proxy_url(Some(format!("http://localhost:{}", server_addr.port())))
        .build();

    let (proxy_addr, stop_proxy) = run_proxy_server(server).await?;

    let (mut ws, res) =
        tokio_tungstenite::connect_async(format!("ws://localhost:{}", proxy_addr.port())).await?;

    assert_eq!(res.status(), 101);
    ws.send(Message::Text("hello".into())).await?;

    let message = ws
        .next()
        .await
        .and_then(|v| v.ok())
        .map(|v| v.to_string())
        .unwrap_or_default();
    assert_eq!(message, common::WORLD);

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[tokio::test]
async fn test_reverse_http_request_mutation() -> Result<()> {
    let (server_addr, stop_server) = start_http_server().await?;

    let yaml = r#"
- intercept:
    method: POST
    path: /inspect
  mutation: |
    function mutateRequest(req) {
      console.log("rule1", req.path);
      req.path = "/inspect2";
      req.headers["x-proxyfor-mutated"] = "yes";
      req.body = "step1";
    }
- intercept:
    method: POST
    path: /inspect2
  mutation: |
    function mutateRequest(req) {
      console.log("rule2", req.path);
      req.body = req.body + "-step2";
    }
"#;

    let mutator = Arc::new(RequestMutator::from_yaml_str(yaml)?);

    let ca = build_ca()?;
    let server = ServerBuilder::new(ca)
        .print_mode(PrintMode::Nothing)
        .reverse_proxy_url(Some(format!("http://localhost:{}", server_addr.port())))
        .request_mutator(Some(mutator))
        .build();
    let state = server.state();

    let (proxy_addr, stop_proxy) = run_proxy_server(server).await?;

    let client = build_client()?;
    let res = client
        .post(format!("http://localhost:{}/inspect", proxy_addr.port()))
        .header("content-type", "text/plain")
        .body("original")
        .send()
        .await?;

    assert_eq!(res.status(), 200);
    let json_text = res.text().await?;
    let value: serde_json::Value = serde_json::from_str(&json_text)?;
    assert_eq!(value["path"], "/inspect2");
    assert_eq!(value["body"], "step1-step2");
    assert_eq!(value["headers"]["x-proxyfor-mutated"], "yes");

    let traffic = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(traffic) = state.get_traffic(1).await {
                break traffic;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;

    assert_eq!(traffic.method, "POST");
    assert!(traffic.uri.ends_with("/inspect2"));

    let (mutated_body, _) = traffic.export("req-body").await?;
    assert_eq!(mutated_body, "step1-step2");

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}

#[tokio::test]
async fn test_reverse_http_request_intercept_response() -> Result<()> {
    let (server_addr, stop_server) = start_http_server().await?;

    let yaml = r#"
- intercept:
    method: POST
    path: /inspect
  mutation: |
    function mutateRequest(req) {
      console.log("intercepting", req.method, req.path);
      req.headers["x-proxyfor-mutated"] = "yes";
      return {
        status: 200,
        headers: {
          "content-type": "text/event-stream",
          "x-intercepted": "1"
        },
        body_base64: "ZGF0YTogaGkKCg=="
      };
    }
"#;

    let mutator = Arc::new(RequestMutator::from_yaml_str(yaml)?);

    let ca = build_ca()?;
    let server = ServerBuilder::new(ca)
        .print_mode(PrintMode::Nothing)
        .reverse_proxy_url(Some(format!("http://localhost:{}", server_addr.port())))
        .request_mutator(Some(mutator))
        .build();
    let state = server.state();

    let (proxy_addr, stop_proxy) = run_proxy_server(server).await?;

    let client = build_client()?;
    let res = client
        .post(format!("http://localhost:{}/inspect", proxy_addr.port()))
        .header("content-type", "text/plain")
        .body("original")
        .send()
        .await?;

    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
        "text/event-stream"
    );
    assert_eq!(
        res.headers()
            .get("x-intercepted")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
        "1"
    );
    assert_eq!(res.text().await?, "data: hi\n\n");

    let traffic = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(traffic) = state.get_traffic(1).await {
                break traffic;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;

    assert_eq!(traffic.status, Some(200));
    assert_eq!(traffic.method, "POST");
    assert!(traffic.uri.ends_with("/inspect"));

    let (req_body, _) = traffic.export("req-body").await?;
    assert_eq!(req_body, "original");

    let (res_body, _) = traffic.export("res-body").await?;
    assert_eq!(res_body, "data: hi\n\n");

    let _ = stop_server.send(());
    let _ = stop_proxy.send(());
    Ok(())
}
