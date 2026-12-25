//! `smith scan --report`: a CI job tells the workspace where its scan found keys (`POST /v1/scan/jobs` and
//! `/v1/scan/reports`). A key never leaves the job in the clear: what names it is [`fingerprint`].
//!
//! When the workspace compares what is found with its stored secrets, the server's answer has the workspace's public
//! key, and the keys go along sealed to it ([`ls_envelope::seal_found`]): the server passes them on, and only the gateway
//! can open them. A server could answer with a key of its own, so the workflow names the workspace's key by its hash,
//! which the console wrote there after it checked the key's signature. Without that name, or with another key, nothing
//! is sealed and no key leaves the job.
//!
//! The job proves which repository it is with the runner's OIDC token, asked for with the source's handle as the
//! audience. A [`ErrorKind::Usage`] error is one the owner of the workflow has to fix; any other may pass by itself.

use super::*;
use hmac::{Hmac, KeyInit as _, Mac as _};
use ls_envelope::{Found, MAX_FOUND_TOTAL, SealPublicKey, SecretBytes, comparable, seal_found};

/// The most findings of one request, and the most bytes of them: the API takes bodies up to 100 KB, token included.
const MAX_FINDINGS: usize = 250;
const MAX_BYTES: usize = 80 * 1024;

/// The server counts requests by the minute. A long report waits for the next one, and gives up after this many waits.
const NEXT_MINUTE: std::time::Duration = std::time::Duration::from_secs(61);
const WAITS: usize = 3;

/// What the workspace wants this repository scanned with. No `Debug`.
pub struct ScanJob {
    key: Zeroizing<Vec<u8>>,
    /// The workspace's key, when what is found is compared with its stored secrets.
    seal: Option<SealPublicKey>,
    /// The server gave another key than the one the workflow names, so no found key is sent.
    pub other_seal_key: bool,
    pub rules_off: Vec<String>,
    pub ignore_paths: Vec<String>,
}

/// A key that was found and what is told of it. No `Debug`.
pub struct FoundKey {
    pub finding: ScanFinding,
    pub value: Zeroizing<Vec<u8>>,
}

/// One key: where it was found first, and in how many places it is.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ScanFinding {
    pub fingerprint: String,
    pub rule: String,
    pub path: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub places: usize,
    /// How sure the scan was: `high`, `medium` or `low`.
    pub confidence: &'static str,
}

#[derive(Deserialize, Default)]
pub struct ScanReported {
    /// How many of them the workspace did not know.
    pub new: u64,
    /// How many findings of the repository are open.
    pub open: u64,
    /// Fingerprints of this report that a user closed.
    #[serde(default)]
    pub closed: Vec<String>,
    /// Why the rest of the report was not sent, when only its first part was.
    #[serde(skip)]
    pub stopped: Option<Error>,
}

impl ScanJob {
    /// HMAC-SHA-256 of a key that was found: the same key gives the same one in this repository only.
    pub fn fingerprint(&self, found: &[u8]) -> String {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&self.key)
            .unwrap_or_else(|_| unreachable!("HMAC takes a key of any length"));
        mac.update(found);
        hex(&mac.finalize().into_bytes())
    }
}

/// The runner's identity token for `source`.
fn identity(source: &str) -> Result<SecretString> {
    let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(url), Some(token)) = (var(GITHUB_REQUEST_URL_ENV), var(GITHUB_REQUEST_TOKEN_ENV))
    else {
        return Err(fail(
            "this job has no identity token: it runs for a pull request from a fork, or `permissions: id-token: write` \
             is missing",
        ));
    };
    fetch_github_token(&url, &SecretString::from(token), source)
}

fn call<T: serde::de::DeserializeOwned>(
    name: &'static str,
    url: String,
    body: &impl Serialize,
    wait: std::time::Duration,
) -> Result<T> {
    let mut waits = 0;
    let resp = loop {
        let mut body = Zeroizing::new(
            serde_json::to_vec(body).map_err(|_| fail("the scan report cannot be written"))?,
        );
        let resp = send(
            name,
            client()?
                .post(&url)
                .header("content-type", "application/json")
                .header("x-amz-content-sha256", crate::body_sha256(&body))
                .body(std::mem::take(&mut *body)),
        )?;
        if resp.status().as_u16() != 429 || waits == WAITS {
            break resp;
        }
        waits += 1;
        std::thread::sleep(wait);
    };
    let status = resp.status().as_u16();
    let body = read_body(resp)?;
    match status {
        200 => serde_json::from_slice(&body)
            .map_err(|_| fail("the server's answer to the scan is unexpected")),
        401 => Err(usage(
            "the server does not know this scan source: copy the workflow again from Security > Sources in the console",
        )),
        403 => Err(usage(
            "this scan source is for another repository: add this one under Security > Sources in the console",
        )),
        409 => Err(usage(
            "the workspace keeps no more open findings of this repository: close some, leave paths out in the scanning settings, or turn \
             off the rule that finds them",
        )),
        400 | 404 => Err(usage(
            "the server does not take this report: it and smith are of different versions",
        )),
        _ => Err(fail(&format!("the server answered the scan with {status}"))),
    }
}

/// Whether `name` is the hex SHA-256 of `key`.
fn names(name: &str, key: &[u8]) -> bool {
    body_sha256(key).eq_ignore_ascii_case(name.trim())
}

/// What to scan `source` with. `seal_key`: the hex SHA-256 of the workspace's public key, from the workflow.
pub fn scan_job(control_plane: &str, source: &str, seal_key: Option<&str>) -> Result<ScanJob> {
    #[derive(Serialize)]
    struct Ask<'a> {
        source: &'a str,
        token: &'a str,
    }
    #[derive(Deserialize)]
    struct PublicKey {
        public_key: String,
    }
    #[derive(Deserialize)]
    struct Answer {
        fingerprint_key: String,
        #[serde(default)]
        seal_key: Option<PublicKey>,
        #[serde(default)]
        rules_off: Vec<String>,
        #[serde(default)]
        ignore_paths: Vec<String>,
    }
    let control_plane = parse_endpoint(control_plane).map_err(|e| usage(&e.message))?;
    let token = identity(source)?;
    let answer: Answer = call(
        "scan_job",
        format!("{control_plane}/v1/scan/jobs"),
        &Ask {
            source,
            token: token.expose_secret(),
        },
        NEXT_MINUTE,
    )?;
    let encoded = Zeroizing::new(answer.fingerprint_key);
    let key = B64
        .decode(encoded.as_bytes())
        .ok()
        .filter(|k| k.len() == 32)
        .ok_or_else(|| fail("the server's answer to the scan is unexpected"))?;
    // A key this version cannot use costs the comparison, not the report.
    let given = answer.seal_key.and_then(|k| B64.decode(k.public_key).ok());
    let (seal, other_seal_key) = match (given, seal_key) {
        (Some(key), Some(name)) if names(name, &key) => {
            (SealPublicKey::from_bytes(&key).ok(), false)
        }
        (Some(_), Some(_)) => (None, true),
        _ => (None, false),
    };
    Ok(ScanJob {
        key: Zeroizing::new(key),
        seal,
        other_seal_key,
        rules_off: answer.rules_off,
        ignore_paths: answer.ignore_paths,
    })
}

/// Whether `key` is sent along, sealed.
fn sealed(key: &FoundKey) -> bool {
    comparable(key.value.len())
}

/// `keys` in as many requests as they need: one even when there are none, which says the repository was scanned.
fn batches(keys: &[FoundKey], sealing: bool) -> Vec<&[FoundKey]> {
    let mut out = Vec::new();
    let (mut start, mut bytes, mut values) = (0, 0, 0);
    for (i, k) in keys.iter().enumerate() {
        let value = if sealing && sealed(k) {
            k.value.len()
        } else {
            0
        };
        // A value goes as base64, with its fingerprint and length.
        let size = serde_json::to_vec(&k.finding).map_or(0, |v| v.len() + 1)
            + if value > 0 {
                (value + 36) * 4 / 3 + 1
            } else {
                0
            };
        let full = i - start == MAX_FINDINGS
            || bytes + size > MAX_BYTES
            || values + value > MAX_FOUND_TOTAL;
        if i > start && full {
            out.push(&keys[start..i]);
            (start, bytes, values) = (i, 0, 0);
        }
        bytes += size;
        values += value;
    }
    out.push(&keys[start..]);
    out
}

#[derive(Serialize)]
struct Sealed {
    ciphertext: String,
    wrapped_dek: String,
}

/// The values of `keys`, sealed for `source`. `None` when none of them is compared.
fn seal(source: &str, to: &SealPublicKey, keys: &[FoundKey]) -> Option<Sealed> {
    let found: Vec<Found> = keys
        .iter()
        .filter(|k| sealed(k))
        .filter_map(|k| {
            Some(Found {
                fingerprint: unhex(&k.finding.fingerprint)?,
                value: SecretBytes::new(k.value.to_vec()),
            })
        })
        .collect();
    if found.is_empty() {
        return None;
    }
    let blob = seal_found(source, to, &found).ok()?;
    Some(Sealed {
        ciphertext: B64.encode(blob.ciphertext),
        wrapped_dek: B64.encode(blob.wrapped_dek),
    })
}

fn unhex(print: &str) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    if print.len() != 64 || !print.is_ascii() {
        return None;
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&print[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Tells the workspace what the scan found. When only a first part got through, what the server said of it still
/// counts, and [`ScanReported::stopped`] says why the rest did not.
pub fn scan_report(
    control_plane: &str,
    source: &str,
    job: &ScanJob,
    keys: &[FoundKey],
) -> Result<ScanReported> {
    let control_plane = parse_endpoint(control_plane)?;
    // A new one: the runner's tokens last minutes, and reading a long history may have taken them.
    let token = identity(source)?;
    send_all(&control_plane, source, &token, job, keys, NEXT_MINUTE)
}

fn send_all(
    control_plane: &str,
    source: &str,
    token: &SecretString,
    job: &ScanJob,
    keys: &[FoundKey],
    wait: std::time::Duration,
) -> Result<ScanReported> {
    #[derive(Serialize)]
    struct Ask<'a> {
        source: &'a str,
        token: &'a str,
        findings: Vec<&'a ScanFinding>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sealed: Option<Sealed>,
    }
    let mut all = ScanReported::default();
    for (i, keys) in batches(keys, job.seal.is_some()).into_iter().enumerate() {
        let sent: Result<ScanReported> = call(
            "scan_report",
            format!("{control_plane}/v1/scan/reports"),
            &Ask {
                source,
                token: token.expose_secret(),
                findings: keys.iter().map(|k| &k.finding).collect(),
                sealed: job.seal.as_ref().and_then(|to| seal(source, to, keys)),
            },
            wait,
        );
        match sent {
            Ok(one) => {
                all.new += one.new;
                all.open = one.open;
                all.closed.extend(one.closed);
            }
            Err(e) if i == 0 => return Err(e),
            Err(e) => {
                all.stopped = Some(e);
                break;
            }
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Server;

    fn key(path: &str, value: &[u8]) -> FoundKey {
        let finding = ScanFinding {
            fingerprint: "a".repeat(64),
            rule: "aws-access-key-id".into(),
            path: path.into(),
            line: 1,
            commit: None,
            places: 1,
            confidence: "high",
        };
        FoundKey {
            finding,
            value: Zeroizing::new(value.to_vec()),
        }
    }

    fn many(n: usize, path: &str, value: &[u8]) -> Vec<FoundKey> {
        (0..n).map(|_| key(path, value)).collect()
    }

    fn job(key: &[u8]) -> ScanJob {
        ScanJob {
            key: Zeroizing::new(key.to_vec()),
            seal: None,
            other_seal_key: false,
            rules_off: vec![],
            ignore_paths: vec![],
        }
    }

    #[test]
    fn a_long_report_is_split_where_the_server_would_refuse_it() {
        assert_eq!(batches(&[], true).len(), 1);
        for (keys, sealing) in [
            (many(1001, "a", b""), false),
            (many(200, &"p".repeat(1024), b""), false),
            (many(1001, "a", &[b'v'; 40]), true),
            (many(9, "a", &[b'v'; 16 * 1024]), true),
            (many(120, &"p".repeat(1024), &[b'v'; 2048]), true),
        ] {
            let parts = batches(&keys, sealing);
            assert_eq!(parts.iter().map(|b| b.len()).sum::<usize>(), keys.len());
            let to = ls_envelope::SealPrivateKey::generate()
                .unwrap()
                .public_key();
            for part in parts {
                let findings: Vec<_> = part.iter().map(|k| &k.finding).collect();
                let mut size = serde_json::to_vec(&findings).unwrap().len();
                if sealing {
                    let blob = seal("s", &to, part).unwrap();
                    size += blob.ciphertext.len() + blob.wrapped_dek.len();
                }
                // Room for the identity token in the 100 KB the API takes.
                assert!(
                    (1..=250).contains(&part.len()) && size < 90 * 1024,
                    "{size}"
                );
            }
        }
    }

    #[test]
    fn a_value_too_short_to_compare_is_not_sent() {
        let to = ls_envelope::SealPrivateKey::generate()
            .unwrap()
            .public_key();
        assert!(seal("s", &to, &many(2, "a", b"short")).is_none());
        assert!(seal("s", &to, &[key("a", b"short"), key("b", &[b'v'; 20])]).is_some());
    }

    #[test]
    fn a_long_report_waits_for_the_next_minute_and_keeps_what_got_through() {
        let done = |print: &str| {
            (
                200,
                serde_json::json!({ "new": 250, "open": 500, "closed": [print] }),
            )
        };
        let no = |status: u16| (status, serde_json::json!({}));
        let many = many(600, "a", b"");
        let send = |answers| {
            let server = Server::json(answers);
            let wait = std::time::Duration::from_millis(1);
            let sent = send_all(
                &server.url,
                "scs_x",
                &SecretString::from("t"),
                &job(b""),
                &many,
                wait,
            );
            (sent, server.requests().len())
        };
        let (all, asked) = send(vec![done("a"), no(429), no(429), done("b"), done("c")]);
        let all = all.unwrap();
        assert_eq!((all.new, all.closed.join("")), (750, "abc".to_owned()));
        assert!(all.stopped.is_none());
        assert_eq!(asked, 5);

        let (part, asked) = send(vec![done("a"), no(502)]);
        let part = part.unwrap();
        assert_eq!((part.new, part.closed), (250, vec!["a".to_owned()]));
        assert_eq!(part.stopped.unwrap().kind, ErrorKind::Failure);
        assert_eq!(asked, 2);

        let (none, asked) = send(vec![no(429); 4]);
        assert!(none.is_err());
        assert_eq!(asked, 4);
    }

    #[test]
    fn a_fingerprint_is_hmac_sha_256_under_the_jobs_key() {
        // RFC 4231, test case 2.
        assert_eq!(
            job(b"Jefe").fingerprint(b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
