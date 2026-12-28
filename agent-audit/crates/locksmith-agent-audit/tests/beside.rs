//! What another build adds is asked for what the open program does not know, and for nothing else.
use locksmith_agent_audit::beside::{Beside, Given, Nothing};
use locksmith_agent_audit::place::Place;
use locksmith_agent_audit::{Fail, run};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;

#[derive(Default)]
struct More(Mutex<Vec<String>>);

impl Beside for More {
    fn switches(&self) -> &'static [&'static str] {
        &["--loud", "--quiet"]
    }

    fn command(&self, given: &Given<'_>, words: &[&str]) -> Option<Result<ExitCode, Fail>> {
        self.0.lock().unwrap().push(words.join(" "));
        match words {
            ["greet"] if given.has("--loud") && !given.has("--quiet") => {
                Some(Ok(ExitCode::from(7)))
            }
            ["greet"] => Some(Err("too quiet".into())),
            _ => None,
        }
    }
}

fn args(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_owned).collect()
}

#[test]
fn a_command_of_another_build_is_run_with_its_switches() {
    let more = More::default();
    assert_eq!(run(args("greet --loud"), &more).unwrap(), ExitCode::from(7));
    let e = run(args("greet"), &more).unwrap_err().to_string();
    assert_eq!(e, "too quiet");
    // Nobody knows it: the help, and an error.
    assert_eq!(run(args("nonsense"), &more).unwrap(), ExitCode::from(2));
    assert_eq!(run(args("--version"), &more).unwrap(), ExitCode::SUCCESS);
    assert_eq!(*more.0.lock().unwrap(), ["greet", "greet", "nonsense"]);
}

#[test]
fn the_open_program_has_nothing_added() {
    assert_eq!(
        run(args("greet --loud"), &Nothing).unwrap(),
        ExitCode::from(2)
    );
    let place = Place::new(Some("/r".into()));
    let given = Given {
        place: &place,
        agents: &[],
        switches: &[],
        as_data: false,
    };
    assert!(Nothing.help().is_empty() && Nothing.command(&given, &["x"]).is_none());
    assert!(Nothing.before_start(&given, true).is_ok() && Nothing.recording(&given).is_ok());
    assert!(Nothing.updated().is_ok() && Nothing.uninstall(&place).is_ok());
    let mut kept = Nothing.keep(Path::new("/x"), &place);
    kept.turn();
    kept.end();
}
