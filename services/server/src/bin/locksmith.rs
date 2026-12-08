//! `locksmith`: the self-hosted command ([`ls_server::cli`]).

use std::process::ExitCode;

fn main() -> ExitCode {
    let command = match ls_server::cli::parse(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(ls_server::cli::Usage(why)) => {
            eprintln!("{why}\n\n{}", ls_server::cli::USAGE);
            return ExitCode::from(2);
        }
    };
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(ls_server::cli::run(command)),
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            ExitCode::FAILURE
        }
    }
}
