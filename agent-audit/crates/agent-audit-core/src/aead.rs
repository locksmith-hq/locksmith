//! Where a program with AWS-LC built in, and without symbols, seals and opens the messages of an encrypted connection.
//! Codex is such a program: it is written in Rust and its encryption (rustls) calls AWS-LC for each message. The compiler
//! puts rustls' own functions inside others, another way in each version, so there is no steady place to read. AWS-LC is
//! C: these four functions are its public interface, take the same arguments on every version, and report errors that
//! tell which is which. They see each message whole, in both directions.

use crate::errors::{By, Program, Read, Source};

/// Reasons of `aead.c`: `CIPHER_R_OUTPUT_ALIASES_INPUT`, which all four report, and what else each of them does.
const ALIASES: u32 = 115;
const TOO_LARGE: u32 = 117;
const BAD_DECRYPT: u32 = 101;
const INVALID_OPERATION: u32 = 112;
const NOT_IMPLEMENTED: u32 = 104;

const SOURCE: Source = Source {
    file: b"cipher/aead.c",
    library: 30,
    reasons: &[
        ALIASES,
        TOO_LARGE,
        BAD_DECRYPT,
        INVALID_OPERATION,
        NOT_IMPLEMENTED,
    ],
};

/// Places in the file. A program has those it uses.
#[derive(Debug, Default, PartialEq)]
pub struct Places {
    /// `EVP_AEAD_CTX_seal`
    pub seal: Option<u64>,
    /// `EVP_AEAD_CTX_seal_scatter`
    pub seal_scatter: Option<u64>,
    /// `EVP_AEAD_CTX_open`
    pub open: Option<u64>,
    /// `EVP_AEAD_CTX_open_gather`
    pub open_gather: Option<u64>,
}

/// `None`: a program without AWS-LC, or one this does not understand.
pub(crate) fn places(program: &Program, read: Read, by: By) -> Option<Places> {
    program.find(read, &SOURCE, by, &mut |read, errors| {
        let starts = program.starts(read, errors)?;
        // Each function, and what it reports.
        let mut functions: Vec<(u64, Vec<u32>)> = vec![];
        for e in errors {
            let Some((at, _)) = starts.of(read, e.at) else {
                continue;
            };
            match functions.iter_mut().find(|f| f.0 == at) {
                Some(f) => f.1.push(e.reason),
                None => functions.push((at, vec![e.reason])),
            }
        }
        let mut out = Places::default();
        for (at, reasons) in functions {
            let is = |reason| reasons.contains(&reason);
            if !is(ALIASES) {
                continue;
            }
            // `open` first: a compiler may put `open_gather`, which it calls, inside it.
            let place = if is(TOO_LARGE) {
                &mut out.seal
            } else if is(BAD_DECRYPT) {
                &mut out.open
            } else if is(INVALID_OPERATION) {
                &mut out.seal_scatter
            } else if is(NOT_IMPLEMENTED) {
                &mut out.open_gather
            } else {
                continue;
            };
            place.get_or_insert(at);
        }
        let both = (out.seal.or(out.seal_scatter)).and(out.open.or(out.open_gather));
        both.map(|_| out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::built_in;
    use crate::errors::made::{self, As, CODE};

    /// `aead.c` as it is in AWS-LC: what each function reports, on which line.
    const INIT: &[(u32, u32)] = &[(124, 59), (120, 73)];
    const SEAL: &[(u32, u32)] = &[(TOO_LARGE, 172), (103, 177), (ALIASES, 182)];
    const SEAL_SCATTER: &[(u32, u32)] = &[(ALIASES, 214), (INVALID_OPERATION, 219)];
    const OPEN: &[(u32, u32)] = &[(ALIASES, 244), (BAD_DECRYPT, 261), (103, 267)];
    const OPEN_GATHER: &[(u32, u32)] = &[(ALIASES, 292), (NOT_IMPLEMENTED, 297)];
    const COPY: &[(u32, u32)] = &[(108, 130), (NOT_IMPLEMENTED, 136)];
    const ALL: [As; 3] = [As::Intel, As::IntelMoved, As::Arm];

    fn program(how: As, functions: &[&[(u32, u32)]]) -> (Vec<u8>, Vec<u64>) {
        let functions: Vec<_> = functions.iter().map(|f| (*f, 9)).collect();
        made::program(how, &SOURCE, "/aws-lc/crypto/fipsmodule/", &functions)
    }

    fn look(file: &[u8]) -> Option<Places> {
        match built_in::places(&mut made::reader(file))? {
            built_in::Places::Aead(p) => Some(p),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn each_function_is_known_by_the_errors_it_reports() {
        for how in ALL {
            let (file, at) = program(how, &[INIT, COPY, SEAL, SEAL_SCATTER, OPEN, OPEN_GATHER]);
            let places = Places {
                seal: Some(at[2]),
                seal_scatter: Some(at[3]),
                open: Some(at[4]),
                open_gather: Some(at[5]),
            };
            assert_eq!(look(&file), Some(places));
        }
    }

    #[test]
    fn one_inside_another_is_the_outer_one_and_what_is_not_there_is_left_out() {
        let open: Vec<_> = [OPEN, OPEN_GATHER].concat();
        for how in ALL {
            let (file, at) = program(how, &[SEAL_SCATTER, &open]);
            let places = Places {
                seal_scatter: Some(at[0]),
                open: Some(at[1]),
                ..Places::default()
            };
            assert_eq!(look(&file), Some(places));
        }
    }

    #[test]
    fn a_program_that_only_seals_or_has_another_library_has_none() {
        for how in ALL {
            assert_eq!(look(&program(how, &[SEAL, SEAL_SCATTER, COPY]).0), None);
        }
        let boring = Source {
            library: 16,
            ..SOURCE
        };
        let (file, _) = made::program(As::Intel, &boring, "", &[(SEAL, 9), (OPEN, 9)]);
        assert_eq!(look(&file), None);
        assert_eq!(look(b"#!/bin/sh"), None);
    }

    #[test]
    fn a_file_that_lies_does_no_harm() {
        for how in ALL {
            let (file, _) = program(how, &[SEAL, OPEN]);
            for end in (0..file.len()).step_by(7) {
                look(&file[..end]);
            }
            for at in (0..176).chain(CODE as usize..file.len()) {
                let mut file = file.clone();
                file[at] ^= 0xff;
                look(&file);
            }
        }
    }
}
