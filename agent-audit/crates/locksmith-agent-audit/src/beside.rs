//! Where another build of this program adds to it. The open program is complete with [`Nothing`] added, and nothing in
//! here can change what is recorded or where it is sent.
use crate::Fail;
use crate::place::Place;
use std::path::Path;
use std::process::ExitCode;

/// What a command was given that an addition may need.
pub struct Given<'a> {
    pub place: &'a Place,
    /// The names of agents that a person added.
    pub agents: &'a [String],
    /// The switches of [`Beside::switches`] that were there.
    pub switches: &'a [&'static str],
    pub as_data: bool,
}

impl Given<'_> {
    pub fn has(&self, switch: &str) -> bool {
        self.switches.contains(&switch)
    }
}

/// What is added. Everything does nothing unless it is said otherwise.
pub trait Beside {
    /// Goes under the help.
    fn help(&self) -> &'static str {
        ""
    }

    /// Switches of its own, such as `--more`. They may stand with any command.
    fn switches(&self) -> &'static [&'static str] {
        &[]
    }

    /// A command that this program does not know. `None` when it is not known here either.
    fn command(&self, _: &Given<'_>, _words: &[&str]) -> Option<Result<ExitCode, Fail>> {
        None
    }

    /// Before `start` does anything: whether these choices go together.
    fn before_start(&self, _: &Given<'_>, _foreground: bool) -> Result<(), Fail> {
        Ok(())
    }

    /// This computer records now, after `install`, `setup` or `start`. An error is told, and the recorder stays.
    fn recording(&self, _: &Given<'_>) -> Result<(), Fail> {
        Ok(())
    }

    /// Whether what the switches ask for works now, or why not. An agent that has to be recorded asks before each tool
    /// (`required`), so this must be quick.
    fn works(&self, _: &Given<'_>) -> Result<(), Fail> {
        Ok(())
    }

    /// The installed program was replaced by this one.
    fn updated(&self) -> Result<(), Fail> {
        Ok(())
    }

    /// Before the recorder is taken away.
    fn uninstall(&self, _: &Place) -> Result<(), Fail> {
        Ok(())
    }

    /// Something to keep running beside the recorder, where there is no service manager.
    fn keep(&self, _program: &Path, _: &Place) -> Box<dyn Kept> {
        Box::new(Nothing)
    }
}

pub trait Kept {
    /// Called often. Must not wait.
    fn turn(&mut self) {}
    /// The keeper ends.
    fn end(&mut self) {}
}

/// Nothing is added.
pub struct Nothing;

impl Beside for Nothing {}
impl Kept for Nothing {}
