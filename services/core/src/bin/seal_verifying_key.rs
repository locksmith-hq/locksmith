//! `seal-verifying-key`: read a seal-signing seed (32 bytes, standard base64) on stdin and print its public hybrid
//! verifying key (Ed25519 then ML-DSA-65, 1984 bytes, standard base64) on stdout, the value a deploy pins as
//! `VITE_SEAL_VERIFYING_KEY`. Several seeds separated by commas give as many keys, in the same form. The seed is never printed or logged; a bad seed is a fixed message and exit code 1.

use std::io::Read as _;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_core_service::seal_key_api::SealSigner;
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let mut seed = Zeroizing::new(String::new());
    if std::io::stdin().read_to_string(&mut seed).is_err() {
        eprintln!("seal-verifying-key: could not read the seed from stdin");
        return ExitCode::FAILURE;
    }
    match SealSigner::from_base64_seed(&seed) {
        Ok(signer) => {
            let keys: Vec<_> = signer
                .verifying_keys()
                .iter()
                .map(|k| B64.encode(k))
                .collect();
            println!("{}", keys.join(","));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("seal-verifying-key: {e}");
            ExitCode::FAILURE
        }
    }
}
