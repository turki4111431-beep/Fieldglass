//! Windows process isolation for the optional passive analyzers.
use anyhow::{Context, Result, ensure};
use std::{
    ffi::{OsStr, OsString, c_void},
    io,
    mem::size_of,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Security::{
        Authorization::ConvertSidToStringSidW,
        FreeSid, GetTokenInformation,
        Isolation::{CreateAppContainerProfile, DeleteAppContainerProfile},
        PSID, SECURITY_CAPABILITIES, TOKEN_QUERY, TokenIsAppContainer,
    },
    System::{JobObjects::*, SystemInformation::GetSystemDirectoryW, Threading::*},
};

pub(crate) fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}
fn check(ok: i32, step: &'static str) -> Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error()).context(step);
    }
    Ok(())
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}
struct Attributes(LPPROC_THREAD_ATTRIBUTE_LIST);
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.0);
        }
    }
}

pub(crate) struct Sandbox {
    temp: tempfile::TempDir,
    profile: Vec<u16>,
    sid: PSID,
    system: PathBuf,
}
impl Sandbox {
    pub(crate) fn new() -> Result<Self> {
        let temp = tempfile::Builder::new()
            .prefix("fieldglass-offline-")
            .tempdir()?;
        crate::scope::local(temp.path())?;
        let name = format!(
            "Fieldglass.Offline.{}",
            temp.path().file_name().unwrap().to_string_lossy()
        );
        let profile = wide(OsStr::new(&name));
        let display = wide(OsStr::new("Fieldglass offline analyzer"));
        let mut sid = null_mut();
        let mut sys = vec![0; 32768];
        let len = unsafe { GetSystemDirectoryW(sys.as_mut_ptr(), sys.len() as u32) } as usize;
        ensure!(
            len > 0 && len < sys.len(),
            "Unable to identify the Windows system directory."
        );
        let system = PathBuf::from(OsString::from_wide(&sys[..len]));
        let hr = unsafe {
            CreateAppContainerProfile(
                profile.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        ensure!(
            hr >= 0 && !sid.is_null(),
            "Windows AppContainer creation failed (HRESULT {hr:#010x})."
        );
        let sandbox = Self {
            temp,
            profile,
            sid,
            system,
        };
        let mut ptr = null_mut();
        check(
            unsafe { ConvertSidToStringSidW(sandbox.sid, &mut ptr) },
            "Encode AppContainer identity",
        )?;
        let mut length = 0;
        unsafe {
            while *ptr.add(length) != 0 {
                length += 1;
            }
        }
        let sid_text = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(ptr, length)) };
        unsafe {
            LocalFree(ptr.cast());
        }
        sandbox.acl("/grant", &format!("*{sid_text}:(OI)(CI)M"))?;
        sandbox.acl("/setintegritylevel", "(OI)(CI)L")?;
        Ok(sandbox)
    }
    fn acl(&self, operation: &str, value: &str) -> Result<()> {
        let status = Command::new(self.system.join("icacls.exe"))
            .arg(self.path())
            .args([operation, value])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("Set sandbox directory access")?;
        ensure!(
            status.success(),
            "Unable to set private AppContainer workspace access."
        );
        Ok(())
    }
    pub(crate) fn path(&self) -> &Path {
        self.temp.path()
    }

    pub(crate) fn run(
        &self,
        exe: &Path,
        args: &[OsString],
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<u32> {
        let sink = std::fs::OpenOptions::new().write(true).open("NUL")?;
        self.run_with_output(exe, args, timeout, stop, &sink)
    }

    pub(crate) fn run_with_output(
        &self,
        exe: &Path,
        args: &[OsString],
        timeout: Duration,
        stop: &AtomicBool,
        console: &impl AsRawHandle,
    ) -> Result<u32> {
        ensure!(
            exe.starts_with(self.path()) && exe.is_file(),
            "Analyzer must be staged in its isolated workspace."
        );
        crate::profile::checkpoint(stop)?;
        let mut size = 0;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size);
        }
        ensure!(size > 0, "Windows process attributes are unavailable.");
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let attributes = storage.as_mut_ptr().cast();
        check(
            unsafe { InitializeProcThreadAttributeList(attributes, 2, 0, &mut size) },
            "Initialize AppContainer process attributes",
        )?;
        let attributes = Attributes(attributes);
        let caps = SECURITY_CAPABILITIES {
            AppContainerSid: self.sid,
            Capabilities: null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        check(
            unsafe {
                UpdateProcThreadAttribute(
                    attributes.0,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                    (&caps as *const SECURITY_CAPABILITIES).cast(),
                    size_of::<SECURITY_CAPABILITIES>(),
                    null_mut(),
                    null(),
                )
            },
            "Apply zero-capability AppContainer",
        )?;
        let stdin = std::fs::File::open("NUL")?;
        let inherited = [
            stdin.as_raw_handle() as HANDLE,
            console.as_raw_handle() as HANDLE,
        ];
        for handle in inherited {
            check(
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) },
                "Restrict analyzer inherited handles",
            )?;
        }
        check(
            unsafe {
                UpdateProcThreadAttribute(
                    attributes.0,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    inherited.as_ptr().cast(),
                    std::mem::size_of_val(&inherited),
                    null_mut(),
                    null(),
                )
            },
            "Whitelist analyzer console handles",
        )?;
        let job = Handle(unsafe { CreateJobObjectW(null(), null()) });
        ensure!(
            !job.0.is_null(),
            "Unable to create the analyzer process job."
        );
        let mut limit = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY;
        limit.BasicLimitInformation.ActiveProcessLimit = 4;
        limit.JobMemoryLimit = 1536 * 1024 * 1024;
        check(
            unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&limit as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            },
            "Set analyzer job limits",
        )?;
        let mut command = quote(exe.as_os_str());
        for arg in args {
            command.push(32);
            command.extend(quote(arg));
        }
        command.push(0);
        let root = self
            .system
            .parent()
            .context("Windows system root unavailable")?;
        let mut env = Vec::new();
        for (key, value) in [
            ("APPDATA", self.path()),
            ("HOME", self.path()),
            ("LOCALAPPDATA", self.path()),
            ("PATH", self.system.as_path()),
            ("SystemRoot", root),
            ("TEMP", self.path()),
            ("TMP", self.path()),
            ("USERPROFILE", self.path()),
            ("WINDIR", root),
        ] {
            env.extend(format!("{key}=").encode_utf16());
            env.extend(wide(value.as_os_str()));
        }
        env.push(0);
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.0;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inherited[0];
        startup.StartupInfo.hStdOutput = inherited[1];
        startup.StartupInfo.hStdError = inherited[1];
        let mut proc = PROCESS_INFORMATION::default();
        check(
            unsafe {
                CreateProcessW(
                    wide(exe.as_os_str()).as_ptr(),
                    command.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    CREATE_SUSPENDED
                        | CREATE_NO_WINDOW
                        | CREATE_UNICODE_ENVIRONMENT
                        | EXTENDED_STARTUPINFO_PRESENT,
                    env.as_ptr().cast::<c_void>(),
                    wide(self.path().as_os_str()).as_ptr(),
                    &startup.StartupInfo,
                    &mut proc,
                )
            },
            "Start suspended AppContainer analyzer",
        )?;
        let process = Handle(proc.hProcess);
        let thread = Handle(proc.hThread);
        if let Err(e) = check(
            unsafe { AssignProcessToJobObject(job.0, process.0) },
            "Attach analyzer to the terminating job",
        ) {
            unsafe {
                TerminateProcess(process.0, 1);
            }
            return Err(e);
        }
        let mut token = null_mut();
        check(
            unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) },
            "Read suspended analyzer token",
        )?;
        let token = Handle(token);
        let mut lowbox = 0u32;
        let mut needed = 0;
        check(
            unsafe {
                GetTokenInformation(
                    token.0,
                    TokenIsAppContainer,
                    (&mut lowbox as *mut u32).cast(),
                    4,
                    &mut needed,
                )
            },
            "Verify suspended analyzer token",
        )?;
        ensure!(lowbox == 1, "Process is not running as an AppContainer.");
        ensure!(
            unsafe { ResumeThread(thread.0) } != u32::MAX,
            "Unable to resume the isolated analyzer."
        );
        let start = Instant::now();
        let result = loop {
            if stop.load(Ordering::Relaxed) {
                break Err(anyhow::anyhow!("Analysis cancelled before saving a run"));
            }
            if start.elapsed() >= timeout {
                break Err(anyhow::anyhow!("Optional analyzer timed out."));
            }
            match unsafe { WaitForSingleObject(process.0, 40) } {
                WAIT_OBJECT_0 => {
                    let mut code = 0;
                    break check(
                        unsafe { GetExitCodeProcess(process.0, &mut code) },
                        "Read analyzer exit status",
                    )
                    .map(|_| code);
                }
                WAIT_TIMEOUT => (),
                _ => break Err(io::Error::last_os_error()).context("Wait for isolated analyzer"),
            }
        };
        unsafe {
            TerminateJobObject(job.0, 1);
            WaitForSingleObject(process.0, 2000);
        }
        result
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.sid);
            DeleteAppContainerProfile(self.profile.as_ptr());
        }
    }
}

fn quote(arg: &OsStr) -> Vec<u16> {
    // CommandLineToArgvW-compatible escaping. The image path is passed
    // separately to CreateProcessW, and no shell parses this string.
    let mut out = vec![34];
    let mut slashes = 0;
    for unit in arg.encode_wide() {
        if unit == 92 {
            slashes += 1;
            continue;
        }
        out.extend(std::iter::repeat_n(
            92,
            if unit == 34 { slashes * 2 + 1 } else { slashes },
        ));
        slashes = 0;
        out.push(unit);
    }
    out.extend(std::iter::repeat_n(92, slashes * 2));
    out.push(34);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        net::{SocketAddr, TcpListener, TcpStream},
    };

    #[test]
    fn probe_child() {
        let Ok(args) = fs::read_to_string("fieldglass-probe.txt") else {
            return;
        };
        if args == "wait" {
            std::thread::sleep(Duration::from_secs(10));
            fs::write("late.txt", "unexpected").unwrap();
            return;
        }
        let address: SocketAddr = args.parse().unwrap();
        let blocked = TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_err();
        fs::write("blocked.txt", if blocked { "blocked" } else { "connected" }).unwrap();
    }

    fn probe(sandbox: &Sandbox) -> PathBuf {
        let dest = sandbox.path().join("probe.exe");
        fs::copy(std::env::current_exe().unwrap(), &dest).unwrap();
        dest
    }
    fn probe_args() -> Vec<OsString> {
        ["--exact", "offline::tests::probe_child"]
            .into_iter()
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn appcontainer_blocks_local_connections_and_can_write_its_workspace() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let sandbox = Sandbox::new().unwrap();
        let addr = listener.local_addr().unwrap();
        fs::write(
            sandbox.path().join("fieldglass-probe.txt"),
            addr.to_string(),
        )
        .unwrap();
        assert_eq!(
            sandbox
                .run(
                    &probe(&sandbox),
                    &probe_args(),
                    Duration::from_secs(10),
                    &AtomicBool::new(false)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            fs::read_to_string(sandbox.path().join("blocked.txt")).unwrap(),
            "blocked"
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn sink_job_terminates_on_cancellation() {
        let sandbox = Sandbox::new().unwrap();
        fs::write(sandbox.path().join("fieldglass-probe.txt"), "wait").unwrap();
        let exe = probe(&sandbox);
        let stop = AtomicBool::new(false);
        std::thread::scope(|threads| {
            threads.spawn(|| {
                std::thread::sleep(Duration::from_millis(180));
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            let err = sandbox
                .run(&exe, &probe_args(), Duration::from_secs(10), &stop)
                .unwrap_err();
            assert!(err.to_string().contains("cancelled"));
        });
        assert!(!sandbox.path().join("late.txt").exists());
    }

    #[test]
    fn sink_job_terminates_on_timeout() {
        let sandbox = Sandbox::new().unwrap();
        fs::write(sandbox.path().join("fieldglass-probe.txt"), "wait").unwrap();
        let e = sandbox
            .run(
                &probe(&sandbox),
                &probe_args(),
                Duration::from_millis(120),
                &AtomicBool::new(false),
            )
            .unwrap_err();
        assert!(e.to_string().contains("timed out"));
        assert!(!sandbox.path().join("late.txt").exists());
    }
}
