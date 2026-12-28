//! Where a program without symbols, with its encryption library built in, reads and writes the text of its connections.

use crate::errors::{By, Program, Read};
use crate::{aead, boring};

/// Places in the file.
#[derive(Debug, PartialEq)]
pub enum Places {
    /// Whole requests and answers, as the program gives them to BoringSSL.
    Boring(boring::Places),
    /// Each message of a connection, as the program gives it to AWS-LC.
    Aead(aead::Places),
}

/// `read` gives so many bytes of the file from a place on, or nothing when it does not have them or was asked for too
/// much. `None`: a program with neither, or one this does not understand.
///
/// A program that has just started is read only once this is done, so the quick way comes first for both. BoringSSL also
/// has the functions that `aead` looks for, so it goes before.
pub fn places(read: Read) -> Option<Places> {
    let program = Program::new(read)?;
    [By::Name, By::NameInCode, By::Library]
        .into_iter()
        .find_map(|by| {
            let boring = boring::places(&program, read, by).map(Places::Boring);
            boring.or_else(|| aead::places(&program, read, by).map(Places::Aead))
        })
}
