use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClient, StreamableHttpClientTransportConfig,
};
use std::time::Duration;

fn assert_client<C: StreamableHttpClient>(_: &C) {}

/// The client `http_client::build` returns is accepted as the rmcp Streamable HTTP client
/// (no second HTTP stack), and a transport can be built over it with a per-request credential.
#[tokio::test]
async fn rmcp_transport_runs_over_the_gateway_client() {
    let client = crate::http_client::build(Duration::from_secs(5), Duration::from_secs(60), None)
        .expect("client");
    assert_client(&client);
    let config = StreamableHttpClientTransportConfig::with_uri("https://upstream.example/mcp")
        .auth_header("not-a-real-token");
    let _transport = StreamableHttpClientTransport::with_client(client, config);
}
