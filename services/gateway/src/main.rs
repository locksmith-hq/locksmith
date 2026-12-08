use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    ls_gateway::server::run().await
}
