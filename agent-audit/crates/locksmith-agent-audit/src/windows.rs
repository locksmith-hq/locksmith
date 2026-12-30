//! Windows: its own event tracing reports the whole computer to an administrator. Programs come from the kernel's
//! logger, which has the command line; files, the network, names and the registry come from the newer providers.
use crate::Fail;
use crate::record::{Origin, Sink, What};
use crate::whole::{News, Platform, Running, already_running};
use agent_audit_core::Act;
use agent_audit_core::agents::Agents;
use agent_audit_core::windows::{Clocks, Decoder, Keys, Raw, split};
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider, TraceFlags, kernel_providers::PROCESS_PROVIDER};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{KernelTrace, TraceProperties, UserTrace, stop_trace_by_name};
use ferrisetw::{EventRecord, trace::LoggingMode};
use std::collections::HashMap;
use std::net::IpAddr;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, STILL_ACTIVE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_APPEND_DATA, FILE_TYPE_DISK, FILE_WRITE_DATA, GetFileType,
    GetFinalPathNameByHandleW, QueryDosDeviceW,
};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    OpenProcessToken, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, QueryFullProcessImageNameW,
};

const FILES: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
const NETWORK: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const NAMES: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
const PROGRAMS: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const REGISTRY: &str = "70eb4f03-c1de-4f73-a051-33d13d5413bd";

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtResumeProcess(process: HANDLE) -> i32;
    fn NtQueryInformationProcess(
        process: HANDLE,
        what: i32,
        to: *mut std::ffi::c_void,
        size: u32,
        got: *mut u32,
    ) -> i32;
}

pub struct Held(Child);

/// The full name of a program, looked for the way the command line does: `codex` is `codex.cmd` when npm installed it.
fn find(name: &str) -> PathBuf {
    let kinds = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    let whole = |p: PathBuf| -> Option<PathBuf> {
        let with = kinds
            .split(';')
            .map(|k| PathBuf::from(format!("{}{k}", p.display())))
            .find(|p| p.is_file());
        if p.extension().is_some() && p.is_file() {
            Some(p)
        } else {
            with
        }
    };
    if name.contains(['\\', '/']) {
        return whole(name.into()).unwrap_or_else(|| name.into());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .find_map(|d| whole(d.join(name)))
        .unwrap_or_else(|| name.into())
}

pub fn start_held(command: &[String]) -> Result<Held, Fail> {
    let c = Command::new(find(&command[0]))
        .args(&command[1..])
        .creation_flags(CREATE_SUSPENDED)
        .spawn();
    Ok(Held(c.map_err(|e| format!("{}: {e}", command[0]))?))
}

impl Held {
    pub fn pid(&self) -> u32 {
        self.0.id()
    }

    pub fn go(mut self) -> Result<ExitCode, Fail> {
        // SAFETY: the handle belongs to our own child and is open for the time of the call.
        let r = unsafe { NtResumeProcess(self.0.as_raw_handle()) };
        if r < 0 {
            let _ = self.stop();
            return Err(format!("the command could not be started ({r:#x})").into());
        }
        let code = self.0.wait()?.code().unwrap_or(1);
        // An exit code of Windows has 32 bits. What does not fit is still a failure.
        Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
    }

    pub fn stop(&mut self) -> std::io::Result<()> {
        self.0.kill()?;
        self.0.wait().map(drop)
    }
}

pub fn leave_interrupts_to_the_agent() {
    // SAFETY: only sets "ignore Ctrl-C" for this process and what it starts later; the agent already started.
    unsafe { SetConsoleCtrlHandler(None, 1) };
}

pub fn is_admin() -> bool {
    let (mut token, mut e, mut n) = (
        std::ptr::null_mut(),
        TOKEN_ELEVATION { TokenIsElevated: 0 },
        0,
    );
    // SAFETY: every pointer is to a local value of the size given, and the token is closed.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == 0 {
            return false;
        }
        let size = size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(token, TokenElevation, (&raw mut e).cast(), size, &raw mut n);
        CloseHandle(token);
        ok != 0 && e.TokenIsElevated != 0
    }
}

/// Belongs to the administrators. Only they (BA) and the system itself (SY) may do anything in it, and nothing is taken
/// over from the folder around it.
const ONLY_ADMINS: &str = "O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";

/// What Windows allocated and this program has to give back.
struct Given(PSECURITY_DESCRIPTOR);

impl Drop for Given {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it for us, and it is given back once.
        unsafe { LocalFree(self.0) };
    }
}

/// Makes a folder that is an administrator's from its first moment. One that is there already must be an
/// administrator's: a person who made it first could put settings in it that the recorder, which is the system itself,
/// then follows, and could read and swap the recordings.
pub fn own_folder(path: &Path) -> Result<(), Fail> {
    use std::os::windows::ffi::OsStrExt;
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let rights: Vec<u16> = ONLY_ADMINS.encode_utf16().chain([0]).collect();
    let failed = |code: u32| {
        let e = std::io::Error::from_raw_os_error(code as i32);
        Fail::from(format!("could not protect {}: {e}", path.display()))
    };
    let mut only_admins = Given(std::ptr::null_mut());
    // SAFETY: the text ends with a zero, and the answer goes in a local value that is given back when it is dropped.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rights.as_ptr(),
            SDDL_REVISION_1,
            &raw mut only_admins.0,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: only reads this thread's last error.
        return Err(failed(unsafe { GetLastError() }));
    }
    let with = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: only_admins.0,
        bInheritHandle: 0,
    };
    // SAFETY: the name ends with a zero, and the rights live until the end of this function.
    if unsafe { CreateDirectoryW(name.as_ptr(), &raw const with) } != 0 {
        return Ok(());
    }
    // SAFETY: only reads this thread's last error.
    match unsafe { GetLastError() } {
        ERROR_ALREADY_EXISTS => {}
        code => return Err(failed(code)),
    }
    // A link to another folder is no folder here.
    if !std::fs::symlink_metadata(path)?.is_dir() || !is_an_admins(&name).map_err(failed)? {
        return Err(format!(
            "{} was not made by an administrator, so it cannot be trusted. Look at what is in it, delete it and try again",
            path.display()
        )
        .into());
    }
    let (mut there, mut list, mut usual) = (0, std::ptr::null_mut::<ACL>(), 0);
    // SAFETY: the rights are the ones made above, and the answers are local values.
    let ok = unsafe {
        GetSecurityDescriptorDacl(only_admins.0, &raw mut there, &raw mut list, &raw mut usual)
    };
    // An empty answer would mean "everybody may do everything".
    if ok == 0 || there == 0 || list.is_null() {
        return Err(format!("could not protect {}", path.display()).into());
    }
    // SAFETY: the name ends with a zero, and the list is a part of the rights, which still live.
    let code = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            list,
            std::ptr::null(),
        )
    };
    if code == 0 { Ok(()) } else { Err(failed(code)) }
}

/// Whether a file or folder belongs to the administrators or to the system itself. `name` ends with a zero.
fn is_an_admins(name: &[u16]) -> Result<bool, u32> {
    let (mut owner, mut all): (PSID, _) = (std::ptr::null_mut(), Given(std::ptr::null_mut()));
    // SAFETY: the name ends with a zero. The owner is a part of `all`, which is given back when it is dropped.
    unsafe {
        let code = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut all.0,
        );
        if code != 0 {
            return Err(code);
        }
        Ok(!owner.is_null()
            && [WinBuiltinAdministratorsSid, WinLocalSystemSid]
                .into_iter()
                .any(|who| IsWellKnownSid(owner, who) != 0))
    }
}

pub fn exists(pid: u32) -> bool {
    let mut code = 0;
    // SAFETY: the handle is checked, used once and closed; `code` is local.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let ok = GetExitCodeProcess(h, &raw mut code);
        CloseHandle(h);
        ok == 0 || code == STILL_ACTIVE as u32
    }
}

/// `\Device\HarddiskVolume3` for `C:`, for every letter in use.
fn drives() -> Vec<(String, String)> {
    let mut out = vec![];
    for letter in 'A'..='Z' {
        let drive = format!("{letter}:");
        let name: Vec<u16> = drive.encode_utf16().chain([0]).collect();
        let mut to = [0u16; 512];
        // SAFETY: `name` ends with a zero and `to` has the length given.
        let n = unsafe { QueryDosDeviceW(name.as_ptr(), to.as_mut_ptr(), to.len() as u32) };
        let device =
            String::from_utf16_lossy(to[..n as usize].split(|c| *c == 0).next().unwrap_or(&[]));
        if device.starts_with(r"\Device\") {
            out.push((device, drive));
        }
    }
    out
}

/// Asks something of a session, and says how many events it dropped so far, or nothing when there is no such session.
fn ask(session: &str, what: EVENT_TRACE_CONTROL) -> Option<u64> {
    #[repr(C)]
    struct Query {
        p: EVENT_TRACE_PROPERTIES,
        names: [u16; 2048],
    }
    // SAFETY: plain numbers, for which zero is a value.
    let mut q: Query = unsafe { std::mem::zeroed() };
    q.p.Wnode.BufferSize = size_of::<Query>() as u32;
    q.p.LoggerNameOffset = std::mem::offset_of!(Query, names) as u32;
    q.p.LogFileNameOffset = q.p.LoggerNameOffset + 2048;
    let name: Vec<u16> = session.encode_utf16().chain([0]).collect();
    // SAFETY: the structure says its own size, and holds room for both names after it.
    let r = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            &raw mut q.p,
            what,
        )
    };
    (r == 0).then(|| u64::from(q.p.EventsLost) + u64::from(q.p.RealTimeBuffersLost))
}

/// Windows counts 100 nanoseconds from the year 1601.
fn unix(t: i64) -> u64 {
    (t - 116_444_736_000_000_000).max(0) as u64 * 100
}

fn pointer(p: &Parser<'_, '_>, name: &str) -> Option<u64> {
    p.try_parse::<u64>(name).ok()
}

/// The addresses in an answer: `::ffff:192.0.2.1;2001:db8::1;type:  5 other.example.com;`.
fn named(name: &str, found: &str) -> Vec<(String, IpAddr)> {
    found
        .split(';')
        .filter_map(|a| a.trim().parse::<IpAddr>().ok())
        .map(|ip| (name.to_owned(), ip.to_canonical()))
        .collect()
}

fn text(p: &Parser<'_, '_>, name: &str) -> Option<String> {
    p.try_parse::<String>(name)
        .ok()
        .map(|s| s.trim_end_matches('\0').to_owned())
}

/// The command line of a program that runs.
fn command_of(pid: u32) -> Option<String> {
    // One length, one pointer, and up to 32,767 characters.
    let mut room = vec![0u64; 9000];
    let mut n = 0;
    // SAFETY: the handle is checked and closed, and Windows is told the size of `room`.
    let r = unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let r = NtQueryInformationProcess(
            h,
            60, // ProcessCommandLineInformation, since Windows 8.1.
            room.as_mut_ptr().cast(),
            (room.len() * 8) as u32,
            &raw mut n,
        );
        CloseHandle(h);
        r
    };
    let units = (room[0] & 0xffff) as usize / 2;
    // SAFETY: the text follows the length and the pointer (16 bytes), inside `room`, which is only bytes.
    let text = unsafe {
        std::slice::from_raw_parts(
            room.as_ptr().add(2).cast::<u16>(),
            units.min(room.len() * 4 - 8),
        )
    };
    (r >= 0).then(|| String::from_utf16_lossy(text))
}

/// The event cuts a long command line after 512 characters. The rest is still in the program, while it runs.
fn whole_command(pid: u32, given: String) -> String {
    if given.chars().count() < 500 {
        return given;
    }
    // The id may already be another program's.
    let start: String = given.chars().take(400).collect();
    command_of(pid)
        .filter(|now| now.starts_with(&start))
        .unwrap_or(given + "…")
}

/// When a process started, in nanoseconds since 1970.
pub fn born(pid: u32) -> Option<u64> {
    /// From 1601, where Windows begins, to 1970, in its steps of 100 ns.
    const TO_1970: u64 = 116_444_736_000_000_000;
    let mut t = [FILETIME::default(); 4];
    let [from, to, kernel, user] = &mut t;
    // SAFETY: the handle is checked and closed, and every pointer is to a local value of the size given.
    let ok = unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let ok = GetProcessTimes(h, from, to, kernel, user);
        CloseHandle(h);
        ok
    };
    let steps = u64::from(t[0].dwHighDateTime) << 32 | u64::from(t[0].dwLowDateTime);
    (ok != 0).then(|| steps.saturating_sub(TO_1970) * 100)
}

/// Every program that runs now. Windows also tells of these when a session begins, but not reliably before the first agent starts.
fn running() -> Result<Vec<Running>, Fail> {
    let mut one = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut out = vec![];
    // SAFETY: the handle is checked and closed, and `one` says its own size.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut more = Process32FirstW(h, &raw mut one);
        while more != 0 {
            let end = one.szExeFile.iter().position(|c| *c == 0);
            let name = String::from_utf16_lossy(&one.szExeFile[..end.unwrap_or(0)]);
            out.push((one.th32ProcessID, one.th32ParentProcessID, name));
            more = Process32NextW(h, &raw mut one);
        }
        CloseHandle(h);
    }
    let one = |(pid, parent, name): (u32, u32, String)| {
        let args = split(&command_of(pid).unwrap_or_default());
        Running {
            pid,
            // The number of a program that is gone can be a younger one's.
            parent: if born(parent) <= born(pid) { parent } else { 0 },
            program: image_of(pid).unwrap_or(name),
            args,
        }
    };
    Ok(out.into_iter().map(one).collect())
}

/// The files that a program has open to write to.
pub fn writes_to(pid: u32) -> Vec<String> {
    let all = handles(pid);
    let (mut out, mut next) = (vec![], 0);
    // Windows lets nobody ask about a pipe while somebody waits for it, for as long as that takes. So another thread
    // asks, and when it is stopped by one, the next goes on after that one.
    while next < all.len() {
        let (tell, told) = channel();
        let rest = all[next..].to_vec();
        std::thread::spawn(move || {
            for h in rest {
                if tell.send(file_of(pid, h)).is_err() {
                    return;
                }
            }
        });
        while let Ok(path) = told.recv_timeout(Duration::from_millis(500)) {
            next += 1;
            out.extend(path);
        }
        next += 1;
    }
    out
}

/// The things a program has open that it may write to.
fn handles(pid: u32) -> Vec<usize> {
    // `ProcessHandleInformation`: how many, nothing, and for each its number, two counts, what it is open for and its
    // kind, and two more. There since Windows 8.
    const HANDLES: i32 = 51;
    const TOO_SHORT: i32 = 0xC000_0004_u32.cast_signed();
    const EACH: usize = 5;
    let mut all = vec![0u64; 8 * 1024];
    // SAFETY: the handle is checked and closed, and Windows is told the size of `all`.
    let ok = unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        if h.is_null() {
            return vec![];
        }
        let ok = loop {
            let (size, mut n) = (size_of_val(&all[..]) as u32, 0);
            let r =
                NtQueryInformationProcess(h, HANDLES, all.as_mut_ptr().cast(), size, &raw mut n);
            if r != TOO_SHORT || all.len() > 4 << 20 {
                break r;
            }
            all.resize(all.len() * 2, 0);
        };
        CloseHandle(h);
        ok
    };
    if ok < 0 {
        return vec![];
    }
    let writes = |h: &&[u64; EACH]| h[3] as u32 & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0;
    let there = all[2..].as_chunks::<EACH>().0.iter().take(all[0] as usize);
    there.filter(writes).map(|h| h[0] as usize).collect()
}

/// The path of a file that another program has open, or nothing when it is no file.
fn file_of(pid: u32, handle: usize) -> Option<String> {
    let mut room = vec![0u16; 32 * 1024];
    let mut ours = std::ptr::null_mut();
    // SAFETY: both handles are checked and closed, and Windows is told the size of `room`.
    let n = unsafe {
        let h = OpenProcess(PROCESS_DUP_HANDLE, 0, pid);
        if h.is_null() {
            return None;
        }
        let to = GetCurrentProcess();
        let ok = DuplicateHandle(
            h,
            handle as _,
            to,
            &raw mut ours,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        );
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        let n = if GetFileType(ours) == FILE_TYPE_DISK {
            GetFinalPathNameByHandleW(ours, room.as_mut_ptr(), room.len() as u32, 0)
        } else {
            0
        };
        CloseHandle(ours);
        n as usize
    };
    let path = String::from_utf16_lossy(room.get(..n).filter(|p| !p.is_empty())?);
    Some(path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned())
}

/// The whole path of a program that runs.
fn image_of(pid: u32) -> Option<String> {
    let mut room = vec![0u16; 32 * 1024];
    let mut n = room.len() as u32;
    // SAFETY: the handle is checked and closed, and Windows is told the size of `room`.
    let ok = unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(h, 0, room.as_mut_ptr(), &raw mut n);
        CloseHandle(h);
        ok
    };
    (ok != 0).then(|| String::from_utf16_lossy(&room[..n as usize]))
}

/// The folder a program works in now, from its own memory: no event of Windows has it.
pub fn folder_of(pid: u32) -> Option<PathBuf> {
    from_memory(pid, false).0
}

/// The folder a program works in and, when asked for, the tool call that its environment says it is for.
fn from_memory(pid: u32, with_call: bool) -> (Option<PathBuf>, Option<Act>) {
    use std::os::windows::ffi::OsStringExt;
    // What a process with 64 bits starts with (`PEB`, `RTL_USER_PROCESS_PARAMETERS`): the same since Windows 7.
    const PARAMETERS: u64 = 0x20;
    const FOLDER: u64 = 0x38;
    const ENVIRONMENT: u64 = 0x80;
    const ENVIRONMENT_SIZE: u64 = 0x3F0;
    let mut basic = [0u64; 6];
    let mut n = 0;
    // SAFETY: the handle is checked and closed, and every call is told the size of the local value it writes to.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if h.is_null() {
            return (None, None);
        }
        let read = |at: u64, to: *mut std::ffi::c_void, size: usize| {
            ReadProcessMemory(h, at as *const _, to, size, std::ptr::null_mut()) != 0
        };
        let mut parameters = 0u64;
        let mut find = || {
            let mut name = [0u64; 2];
            // ProcessBasicInformation. The second number is where the `PEB` is.
            let size = size_of_val(&basic) as u32;
            if NtQueryInformationProcess(h, 0, basic.as_mut_ptr().cast(), size, &raw mut n) < 0
                || !read(basic[1] + PARAMETERS, (&raw mut parameters).cast(), 8)
                || !read(parameters + FOLDER, name.as_mut_ptr().cast(), 16)
            {
                return None;
            }
            // A length in bytes, and where the text is.
            let mut text = vec![0u16; (name[0] & 0xffff) as usize / 2];
            read(name[1], text.as_mut_ptr().cast(), text.len() * 2).then_some(text)
        };
        let text = find();
        let mut call = None;
        if with_call && text.is_some() {
            let (mut at, mut size) = (0u64, 0u64);
            if read(parameters + ENVIRONMENT, (&raw mut at).cast(), 8)
                && read(parameters + ENVIRONMENT_SIZE, (&raw mut size).cast(), 8)
            {
                // Keys are in there too, so nothing of it stays in memory.
                let mut all = zeroize::Zeroizing::new(vec![0u16; size.min(1 << 20) as usize / 2]);
                if read(at, all.as_mut_ptr().cast(), all.len() * 2) {
                    call = all.split(|c| *c == 0).find_map(call_in);
                }
            }
        }
        CloseHandle(h);
        let folder = text.map(|t| PathBuf::from(std::ffi::OsString::from_wide(&t)));
        // It ends with `\\`, which only a drive needs.
        let folder = folder.filter(|f| !f.as_os_str().is_empty());
        (folder.map(|f| f.components().collect()), call)
    }
}

/// Only a variable that has the name of a tool call's id is made into text.
fn call_in(variable: &[u16]) -> Option<Act> {
    let at = variable.iter().position(|c| *c == u16::from(b'='))?;
    let name = String::from_utf16_lossy(&variable[..at]);
    if !name.ends_with("_TOOL_CALL_ID") {
        return None;
    }
    agent_audit_core::hooks::call_id(&name, &String::from_utf16_lossy(&variable[at + 1..]))
}

/// A provider whose events become raw ones, and then rows for the recorder.
fn listen(
    guid: &str,
    any: u64,
    ids: &[u16],
    mut read: impl FnMut(&EventRecord, &Parser<'_, '_>) -> Vec<(u32, u32, Act)> + Send + Sync + 'static,
    tell: Sender<News>,
) -> Provider {
    let wanted = ids.to_vec();
    Provider::by_guid(guid)
        .any(any)
        .trace_flags(TraceFlags::empty())
        .add_filter(EventFilter::ByEventIds(ids.to_vec()))
        .add_callback(move |r: &EventRecord, schemas: &SchemaLocator| {
            // Older versions of Windows do not filter by themselves.
            if !wanted.contains(&r.event_id()) {
                return;
            }
            let Ok(schema) = schemas.event_schema(r) else {
                return;
            };
            for (pid, ppid, act) in read(r, &Parser::create(r, &schema)) {
                let _ = tell.send(News::Did(unix(r.raw_timestamp()), pid, ppid, act));
            }
        })
        .build()
}

pub fn record(
    what: What,
    agents: &Agents,
    sink: &mut Sink,
    ready: &mut dyn FnMut(),
) -> Result<(), Fail> {
    let (tell, news) = channel();
    // Sessions outlive a program that was stopped hard. Each run has its own, so two do not end each other.
    let name = match &what {
        What::Every => "Locksmith Agent Audit".to_owned(),
        What::One { pid, .. } => format!("Locksmith Agent Audit {pid}"),
    };
    let names = [format!("{name} programs"), format!("{name} actions")];
    for n in &names {
        let _ = stop_trace_by_name(n);
    }
    let sizes = TraceProperties {
        buffer_size: 256,
        min_buffer: 64,
        max_buffer: 512,
        flush_timer: Duration::from_secs(1),
        log_file_mode: LoggingMode::EVENT_TRACE_REAL_TIME_MODE,
    };

    let mut files = Decoder::new(drives());
    files.always = Some(crate::record::is_calls);
    let files = listen(
        FILES,
        0x1FB0,
        &[12, 13, 14, 15, 16, 26, 27, 28, 30],
        move |r, p| {
            let object = || pointer(p, "FileObject");
            let raw = match r.event_id() {
                12 => object()
                    .zip(text(p, "FileName"))
                    .map(|(object, path)| Raw::Open {
                        object,
                        path,
                        options: p.try_parse("CreateOptions").unwrap_or(0),
                    }),
                13 => object().map(|object| Raw::Done { object }),
                14 => object().map(|object| Raw::Close { object }),
                15 => object().map(|object| Raw::Read { object }),
                16 => object().map(|object| Raw::Write { object }),
                26 => text(p, "FilePath").map(|path| Raw::Delete { path }),
                27 => object()
                    .zip(text(p, "FilePath"))
                    .map(|(object, path)| Raw::Rename { object, path }),
                28 => text(p, "FilePath").map(|path| Raw::Link { path }),
                _ => object()
                    .zip(text(p, "FileName"))
                    .map(|(object, path)| Raw::New {
                        object,
                        path,
                        options: p.try_parse("CreateOptions").unwrap_or(0),
                    }),
            };
            raw.map(|raw| files.see(r.process_id(), raw))
                .unwrap_or_default()
        },
        tell.clone(),
    );
    let mut d = Decoder::default();
    let network = listen(
        NETWORK,
        0x30,
        &[12, 28, 42, 58],
        move |r, p| {
            let (Ok(ip), Ok(port)) = (p.try_parse::<IpAddr>("daddr"), p.try_parse::<u16>("dport"))
            else {
                return vec![];
            };
            let address = std::net::SocketAddr::new(ip, port.swap_bytes()).to_string();
            let raw = if matches!(r.event_id(), 12 | 28) {
                Raw::Tcp { address }
            } else {
                Raw::Udp { address }
            };
            d.see(p.try_parse("PID").unwrap_or_else(|_| r.process_id()), raw)
        },
        tell.clone(),
    );
    let (mut d, answers) = (Decoder::default(), tell.clone());
    let lookups = listen(
        NAMES,
        0,
        &[3006, 3008],
        move |r, p| {
            if r.event_id() == 3008 {
                let (name, found) = (text(p, "QueryName"), text(p, "QueryResults"));
                for (name, ip) in named(&name.unwrap_or_default(), &found.unwrap_or_default()) {
                    let _ = answers.send(News::Name(name, ip));
                }
                return vec![];
            }
            text(p, "QueryName")
                .map(|name| d.see(r.process_id(), Raw::Lookup { name }))
                .unwrap_or_default()
        },
        tell.clone(),
    );
    let (mut d, mut keys) = (Decoder::default(), Keys::default());
    let registry = listen(
        REGISTRY,
        0,
        &[1, 2, 3, 5, 6, 13],
        move |r, p| {
            let Some(object) = pointer(p, "KeyObject") else {
                return vec![];
            };
            if p.try_parse::<u32>("Status").unwrap_or(0) != 0 {
                return vec![];
            }
            let given = text(p, "KeyName").unwrap_or_default();
            let raw = match r.event_id() {
                1 | 2 => {
                    keys.open(
                        object,
                        pointer(p, "BaseObject").unwrap_or(0),
                        &text(p, "BaseName").unwrap_or_default(),
                        &text(p, "RelativeName").unwrap_or_default(),
                    );
                    // 1 is a key that was not there before.
                    if r.event_id() == 1 && p.try_parse::<u32>("Disposition").unwrap_or(0) == 1 {
                        Raw::Registry {
                            key: keys.name(object, ""),
                            value: String::new(),
                            deleted: false,
                        }
                    } else {
                        return vec![];
                    }
                }
                13 => {
                    keys.close(object);
                    return vec![];
                }
                3 => Raw::Registry {
                    key: keys.name(object, &given),
                    value: String::new(),
                    deleted: true,
                },
                e => Raw::Registry {
                    key: keys.name(object, &given),
                    value: text(p, "ValueName").unwrap_or_default(),
                    deleted: e == 6,
                },
            };
            d.see(r.process_id(), raw)
        },
        tell.clone(),
    );
    // The event with the command line has only the short name of the program. This one has the whole path.
    let images = Arc::new(Mutex::new(HashMap::<u32, (u64, String)>::new()));
    let clocks = Arc::new(Mutex::new(Clocks::default()));
    let (d, known, clock) = (Decoder::new(drives()), images.clone(), clocks.clone());
    let paths = Provider::by_guid(PROGRAMS)
        .any(0x10)
        .add_filter(EventFilter::ByEventIds(vec![1]))
        .add_callback(move |r: &EventRecord, schemas: &SchemaLocator| {
            if r.event_id() != 1 {
                return;
            }
            let Ok(schema) = schemas.event_schema(r) else {
                return;
            };
            let p = Parser::create(r, &schema);
            if let (Ok(pid), Some(image), Ok(mut k)) = (
                p.try_parse::<u32>("ProcessID"),
                text(&p, "ImageName"),
                known.lock(),
            ) {
                let t = unix(r.raw_timestamp());
                if let Ok(mut c) = clock.lock() {
                    c.started(pid, t, false);
                }
                if k.len() > 4096 {
                    k.retain(|_, (at, _)| at.abs_diff(t) < 60_000_000_000);
                }
                k.insert(pid, (t, d.path(&image)));
            }
        })
        .build();
    let (mut d, to, clock) = (Decoder::new(drives()), tell.clone(), clocks.clone());
    let programs = Provider::kernel(&PROCESS_PROVIDER)
        .add_callback(move |r: &EventRecord, schemas: &SchemaLocator| {
            let Ok(schema) = schemas.event_schema(r) else {
                return;
            };
            let p = Parser::create(r, &schema);
            let Ok(pid) = p.try_parse::<u32>("ProcessId") else {
                return;
            };
            let t = unix(r.raw_timestamp());
            let t = clock.lock().map_or(t, |mut c| {
                if r.opcode() == 1 {
                    c.started(pid, t, true);
                }
                c.right(t)
            });
            let mut call = None;
            if r.opcode() == 1 {
                let (folder, said) = from_memory(pid, true);
                call = said;
                let from = Origin {
                    folder,
                    whose: None,
                    app: None,
                };
                let _ = to.send(News::Began(t, pid, from));
            }
            let raw = match r.opcode() {
                1 => Raw::ProcessStart {
                    pid,
                    ppid: p.try_parse("ParentId").unwrap_or(0),
                    image: text(&p, "ImageFileName").unwrap_or_default(),
                    command: whole_command(pid, text(&p, "CommandLine").unwrap_or_default()),
                },
                2 => Raw::ProcessEnd {
                    pid,
                    code: p.try_parse("ExitStatus").unwrap_or(0),
                },
                _ => return,
            };
            let mut rows = d.see(pid, raw);
            if let (Some(act), Some((_, ppid, _))) = (call, rows.last()) {
                rows.push((pid, *ppid, act));
            }
            for (pid, ppid, act) in rows {
                let _ = to.send(News::Did(t, pid, ppid, act));
            }
        })
        .build();

    let refused = |e: ferrisetw::trace::TraceError| {
        Fail::from(format!(
            "Windows does not let Agent Audit watch the computer: {e:?}"
        ))
    };
    let _actions = UserTrace::new()
        .named(names[1].clone())
        .set_trace_properties(sizes)
        .enable(files)
        .enable(network)
        .enable(lookups)
        .enable(registry)
        .enable(paths)
        .start_and_process()
        .map_err(refused)?;
    let _programs = KernelTrace::new()
        .named(names[0].clone())
        .set_trace_properties(sizes)
        .enable(programs)
        .start_and_process()
        .map_err(refused)?;
    // A program of our own that both sessions tell of, so that their clocks are known from the first agent on.
    let _ = Command::new("cmd").args(["/c", "exit"]).status();
    for _ in 0..50 {
        if clocks.lock().is_ok_and(|c| c.known()) {
            break;
        }
        for n in &names {
            ask(n, EVENT_TRACE_CONTROL_FLUSH);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if matches!(what, What::Every) {
        let t = crate::hook::now();
        already_running(t, running()?, agents, &tell)?;
    }
    let sessions = names.clone();
    std::thread::spawn(move || {
        let mut said = 0;
        loop {
            // Windows hands events over once a second. New programs are wanted sooner: a long command is read from the
            // program itself, which may be gone by then.
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(50));
                ask(&names[0], EVENT_TRACE_CONTROL_FLUSH);
            }
            let dropped = |n: &String| ask(n, EVENT_TRACE_CONTROL_QUERY);
            let Some(n) = names.iter().map(dropped).sum::<Option<u64>>() else {
                let _ = tell.send(News::Broken(
                    "somebody stopped the event tracing that Agent Audit reads".into(),
                ));
                return;
            };
            if n > said && tell.send(News::Lost(n - said)).is_err() {
                return;
            }
            said = n;
        }
    });
    ready();
    // Each session hands over its events once a second.
    let p = Platform {
        late: Duration::from_millis(2500),
        mark: None,
        exists,
        stop: Box::new(move || {
            let stop = crate::scm::asked_to_stop();
            if stop {
                // What Windows did not hand over yet is in the recording too.
                for n in &sessions {
                    ask(n, EVENT_TRACE_CONTROL_FLUSH);
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            stop
        }),
        program: Box::new(move |t, pid| {
            let known = images.lock().ok()?;
            let (at, path) = known.get(&pid)?;
            // The same id a moment earlier or later is another program.
            (at.abs_diff(t) < 1_000_000_000).then(|| path.clone())
        }),
    };
    crate::whole::record(what, agents.clone(), sink, &news, &p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn an_answer_gives_its_addresses_a_name() {
        let got = named("a.test", "type:  5 b.test;::ffff:192.0.2.1;2001:db8::1;");
        let ips: Vec<_> = got.iter().map(|g| g.1.to_string()).collect();
        assert_eq!(ips, ["192.0.2.1", "2001:db8::1"]);
        assert_eq!(got[0].0, "a.test");
        assert!(named("a.test", "").is_empty());
    }

    #[test]
    fn programs_are_found_like_the_command_line_does() {
        assert!(
            find("cmd")
                .to_string_lossy()
                .to_lowercase()
                .ends_with("cmd.exe")
        );
        assert_eq!(find("no-such-program"), Path::new("no-such-program"));
        assert!(drives().iter().any(|d| d.1 == "C:"));
        assert!(exists(std::process::id()));
        assert_eq!(whole_command(4, "short".into()), "short");
        let all = running().unwrap();
        let me = all.iter().find(|r| r.pid == std::process::id()).unwrap();
        assert!(
            me.program.contains(r":\") && me.program.ends_with(".exe"),
            "{}",
            me.program
        );
        assert!(!me.args.is_empty() && all.iter().any(|r| r.pid == me.parent));
        assert!(whole_command(0, "x".repeat(511)).ends_with('…'));
        assert_eq!(unix(116_444_736_000_000_001), 100);
    }

    /// What Windows' own tool says about the rights of a folder.
    fn rights(p: &Path) -> String {
        let out = Command::new("icacls").arg(p).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn a_folder_somebody_else_made_first_is_not_used() {
        let d = tempfile::tempdir().unwrap();
        let theirs = d.path().join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        // Everyone, who is no administrator.
        let gave = Command::new("icacls")
            .arg(&theirs)
            .args(["/setowner", "*S-1-1-0"])
            .status();
        assert!(gave.unwrap().success());
        let e = own_folder(&theirs).unwrap_err().to_string();
        assert!(e.contains("was not made by an administrator"), "{e}");
        std::fs::write(d.path().join("file"), "").unwrap();
        assert!(own_folder(&d.path().join("file")).is_err());
        assert!(own_folder(&d.path().join("none/below")).is_err());
    }

    #[test]
    fn only_administrators_have_rights_in_the_folder() {
        let d = tempfile::tempdir().unwrap();
        let ours = d.path().join("ours");
        own_folder(&ours).unwrap();
        let first = rights(&ours);
        assert_eq!(first.matches("(OI)(CI)(F)").count(), 2, "{first}");
        assert!(!first.contains("(I)"), "{first}");
        // Rights that were added since go when the recorder starts again.
        let more = Command::new("icacls")
            .arg(&ours)
            .args(["/grant", "*S-1-1-0:(OI)(CI)F"])
            .status();
        assert!(more.unwrap().success());
        assert_ne!(rights(&ours), first);
        own_folder(&ours).unwrap();
        assert_eq!(rights(&ours), first);
    }
}
