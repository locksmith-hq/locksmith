//! The recorder as a service of Windows: it starts with the computer, before anybody signs in, and Windows starts it again
//! a second after it ended in any other way than by being stopped.
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::Fail;

const NAME: &str = "LocksmithAgentAudit";
const TITLE: &str = "Locksmith Agent Audit";
/// How long it may take to start and to stop.
const SOON: Duration = Duration::from_secs(60);
/// `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`: a person started this program, not Windows.
const BY_A_PERSON: i32 = 1063;

type Work = Box<dyn Fn() -> Result<ExitCode, Fail> + Send + Sync>;
static WORK: OnceLock<Work> = OnceLock::new();
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
static STOP: AtomicBool = AtomicBool::new(false);

define_windows_service!(begin, serve);

/// Does this as the service, when Windows started this program as one, and otherwise just does it.
pub fn work(work: Work) -> Result<ExitCode, Fail> {
    let work = WORK.get_or_init(|| work);
    match service_dispatcher::start(NAME, begin) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(BY_A_PERSON) => work(),
        Err(e) => Err(e.into()),
    }
}

fn serve(_: Vec<OsString>) {
    let asked = |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            tell(ServiceState::StopPending, 0);
            STOP.store(true, Ordering::Relaxed);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(NAME, asked) else {
        return;
    };
    let _ = STATUS.set(status);
    tell(ServiceState::StartPending, 0);
    let done = WORK.get().map(|work| work());
    tell(
        ServiceState::Stopped,
        u32::from(!matches!(done, Some(Ok(_)))),
    );
}

/// Windows asked the service to stop.
pub fn asked_to_stop() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// It records now.
pub fn running() {
    tell(ServiceState::Running, 0);
}

fn tell(state: ServiceState, failed: u32) {
    let soon = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    let Some(status) = STATUS.get() else {
        return;
    };
    let _ = status.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: match failed {
            0 => ServiceExitCode::Win32(0),
            n => ServiceExitCode::ServiceSpecific(n),
        },
        checkpoint: 0,
        wait_hint: if soon { SOON } else { Duration::ZERO },
        process_id: None,
    });
}

fn open(rights: ServiceAccess) -> Result<Service, Fail> {
    let all = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    Ok(all.open_service(NAME, rights)?)
}

/// Waits until it is in this state.
fn until(service: &Service, state: ServiceState) -> Result<(), Fail> {
    let began = Instant::now();
    while service.query_status()?.current_state != state {
        if began.elapsed() > SOON {
            return Err(format!("the service {NAME} is not {state:?} after a minute").into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Sets up the service, or changes the one that is there, and starts it.
pub fn install(program: &Path, options: &[String]) -> Result<(), Fail> {
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: TITLE.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: program.into(),
        launch_arguments: options.iter().map(Into::into).collect(),
        dependencies: vec![],
        // The system's own account.
        account_name: None,
        account_password: None,
    };
    let rights = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let service = if let Ok(there) = open(rights) {
        there.change_config(&info)?;
        there
    } else {
        let may = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
        ServiceManager::local_computer(None::<&str>, may)?.create_service(&info, rights)?
    };
    service.set_description("Writes down what AI agents do on this computer.")?;
    let again = |after| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(after),
    };
    // The last one is for every time after it, until it ran for an hour.
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![again(1), again(1), again(10)]),
    })?;
    // Also when it ends by itself with an error.
    service.set_failure_actions_on_non_crash_failures(true)?;
    service.start::<&str>(&[])?;
    until(&service, ServiceState::Running)
}

/// Stops it, and waits until its program can be replaced.
pub fn stop() -> Result<(), Fail> {
    let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    let was = service.query_status()?;
    if was.current_state != ServiceState::Stopped {
        service.stop()?;
    }
    until(&service, ServiceState::Stopped)?;
    let began = Instant::now();
    while was.process_id.is_some_and(crate::platform::exists) && began.elapsed() < SOON {
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

pub fn remove() -> Result<(), Fail> {
    // One that does not run cannot be stopped, and is still removed.
    if let Err(e) = stop() {
        eprintln!("{e}");
    }
    Ok(open(ServiceAccess::DELETE)?.delete()?)
}

/// Whether it records. Everybody may ask.
pub fn runs() -> bool {
    open(ServiceAccess::QUERY_STATUS)
        .and_then(|s| Ok(s.query_status()?))
        .is_ok_and(|s| s.current_state == ServiceState::Running)
}
