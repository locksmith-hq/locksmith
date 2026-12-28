//! Where a program with BoringSSL built in, and without symbols, takes and gives the text of an encrypted connection.
//! Agents made with Bun are such programs. The bytes of these functions change with every compiler and version, but each
//! error BoringSSL can report names its source file, its reason and its line, and those go together the same way in all
//! versions. The file may be made by an agent, so every number in it can be a lie.

use crate::errors::{By, Error, LONG, Program, Read, Source};

/// Reasons of BoringSSL's errors: `ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`, `SSL_R_BAD_LENGTH`, `SSL_R_HANDSHAKE_FAILURE`...
const NOT_WITH_QUIC: u32 = 66;
const BAD_LENGTH: u32 = 111;
const HANDSHAKE_FAILED: u32 = 215;
const NO_CONNECTION_TYPE: u32 = 134;
/// The errors of one function are at most so many lines apart, and `SSL_read` is so near before `SSL_write`.
const LINES: u32 = 60;
/// What one source file becomes is not longer, and is mostly kept together.
const TOGETHER: u64 = 256 * 1024;
const SOURCE: Source = Source {
    file: b"ssl_lib.c",
    library: 16,
    reasons: &[
        NOT_WITH_QUIC,
        BAD_LENGTH,
        HANDSHAKE_FAILED,
        NO_CONNECTION_TYPE,
    ],
};

/// Places in the file.
#[derive(Debug, Default, PartialEq)]
pub struct Places {
    pub write: u64,
    pub read: u64,
    /// Where a connection begins.
    pub begin: Option<u64>,
}

/// `None`: a program without BoringSSL, or one this does not understand.
pub(crate) fn places(program: &Program, read: Read, by: By) -> Option<Places> {
    program.find(read, &SOURCE, by, &mut |read, errors| {
        functions(program, read, errors)
    })
}

fn functions(program: &Program, read: Read, errors: &[Error]) -> Option<Places> {
    let with = |reason| errors.iter().filter(move |e| e.reason == reason);
    // The only one that reports these three.
    let (write, first) = with(BAD_LENGTH).find_map(|e| {
        let near = |reason| {
            with(reason)
                .filter(|o| o.line < e.line && e.line - o.line < LINES)
                .filter(|o| o.at.abs_diff(e.at) < LONG)
                .max_by_key(|o| o.line)
        };
        let (quic, handshake) = (near(NOT_WITH_QUIC)?, near(HANDSHAKE_FAILED)?);
        Some((quic.at.min(handshake.at).min(e.at), quic.line))
    })?;
    // `SSL_read` is the function before it that also refuses QUIC. `SSL_peek` between them does the same and comes from
    // the same line; it does less, so it is the shorter one. Or the only one, that `SSL_read` calls. Without the name of
    // the file, others with such lines are further away.
    let before = |far: u64| {
        with(NOT_WITH_QUIC)
            .filter(|e| e.line < first && first - e.line < LINES && e.at.abs_diff(write) < far)
            .map(|e| (e.line, far))
            .max()
    };
    let (line, far) = before(TOGETHER).or_else(|| before(u64::MAX))?;
    let starts = program.starts(read, errors)?;
    let around = write;
    let (write, _) = starts.of(read, write)?;
    let (reads, _) = with(NOT_WITH_QUIC)
        .filter(|e| e.line == line && e.at.abs_diff(around) < far)
        .filter_map(|e| starts.of(read, e.at))
        .max_by_key(|f| f.1)?;
    let begin = with(NO_CONNECTION_TYPE)
        .min_by_key(|e| e.at.abs_diff(around))
        .and_then(|e| starts.of(read, e.at));
    (reads != write).then_some(Places {
        write,
        read: reads,
        begin: begin.map(|f| f.0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::built_in;
    use crate::errors::made::{self, As, CODE, TEXT};

    /// A program like those that Bun makes, and where its functions are.
    fn program(how: As) -> (Vec<u8>, Places) {
        let (file, at) = made::program(
            how,
            &SOURCE,
            "../../vendor/boringssl/",
            &[
                (&[(NO_CONNECTION_TYPE, 722)], 3),
                (&[(NOT_WITH_QUIC, 810)], 90),
                (
                    &[
                        (NOT_WITH_QUIC, 953),
                        (HANDSHAKE_FAILED, 973),
                        (226, 958),
                        (BAD_LENGTH, 979),
                    ],
                    9,
                ),
                (&[(NOT_WITH_QUIC, 931)], 10), // SSL_peek
                (&[(NOT_WITH_QUIC, 931)], 40),
                (&[(HANDSHAKE_FAILED, 870)], 1),
            ],
        );
        let places = Places {
            write: at[2],
            read: at[4],
            begin: Some(at[0]),
        };
        (file, places)
    }

    fn look(file: &[u8]) -> Option<Places> {
        match built_in::places(&mut made::reader(file))? {
            built_in::Places::Boring(p) => Some(p),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn functions_without_names_are_found_by_the_errors_they_report() {
        for how in [As::Intel, As::IntelMoved, As::Arm] {
            let (file, places) = program(how);
            assert_eq!(look(&file), Some(places));
        }
    }

    #[test]
    fn a_function_right_after_a_jump_with_no_padding_begins_there() {
        // Some builds put SSL_write right after another function's tail jump, with no filler between.
        let (mut file, places) = program(As::Intel);
        let w = (places.write - CODE) as usize;
        let before = file[CODE as usize..][..w]
            .iter()
            .rposition(|b| *b == 0xcc)
            .unwrap();
        file[CODE as usize + before - 4..][..5].copy_from_slice(&[0xe9, 1, 2, 3, 4]);
        assert_eq!(look(&file), Some(places));
    }

    #[test]
    fn they_are_found_when_the_source_file_has_another_name() {
        for how in [As::Intel, As::IntelMoved, As::Arm] {
            let (mut file, places) = program(how);
            file[TEXT as usize..][..40].fill(b'x');
            assert_eq!(look(&file), Some(places));
        }
    }

    #[test]
    fn a_program_without_boringssl_has_none() {
        let (mut file, _) = program(As::Intel);
        for b in &mut file[CODE as usize..] {
            // Errors of another library.
            *b = if *b == 0x10 { 0x14 } else { *b };
        }
        assert_eq!(look(&file), None);
        assert_eq!(look(b"#!/bin/sh"), None);
        file[18] = 243; // Another processor.
        assert_eq!(look(&file), None);
    }

    #[test]
    fn a_file_that_lies_does_no_harm() {
        for how in [As::Intel, As::IntelMoved, As::Arm] {
            let (file, _) = program(how);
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
