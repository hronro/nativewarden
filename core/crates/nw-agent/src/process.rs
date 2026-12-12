//! Peer process inspection and core-dump hardening.
//!
//! Process names (and parent process names on Unix) are shown in SSH signing approval prompts
//! as a convenience hint (for example, `ssh` started by `git`). Because the peer runs as the
//! same OS user, this is advisory only.

use nw_core::SshPeer;

/// Returns best-effort process and parent-process names for `process_id`.
pub(crate) fn peer(process_id: u32) -> SshPeer {
    // Ignore PID 1 (init/launchd) as a parent since it provides no useful context.
    let parent = platform::parent_of(process_id).filter(|parent| *parent > 1);
    SshPeer {
        process: platform::name_of(process_id),
        parent: parent.and_then(platform::name_of),
        forwarded: false,
    }
}

/// Disables core dumps (and ptrace attachment on Linux) for the current process so vault
/// keys and decrypted passwords in memory are not written to disk on a crash.
///
/// Called at startup by agent hosts and AutoFill extensions. No-op on platforms without an
/// equivalent mechanism.
pub fn keep_memory_out_of_core_files() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        let _ = setrlimit(Resource::Core, none);
    }
    // On Linux, `RLIMIT_CORE = 0` does not stop piped crash handlers (like systemd-coredump).
    // Setting `PR_SET_DUMPABLE = 0` disables crash dumps altogether and also blocks same-user
    // ptrace attachment (the same hardening OpenSSH's `ssh-agent` uses).
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    }
}

/// Returns whether `process_id` is running the same executable name as this process, or
/// `None` if either process name cannot be queried.
pub(crate) fn runs_this_program(process_id: u32) -> Option<bool> {
    let theirs = platform::name_of(process_id)?;
    let ours = platform::name_of(std::process::id())?;
    Some(is_this_program(&theirs, &ours))
}

/// Compares a queried peer executable name against our own executable name.
fn is_this_program(theirs: &str, ours: &str) -> bool {
    // On Linux, a non-dumpable process hides `/proc/<pid>/exe` from other processes, leaving
    // only `/proc/<pid>/comm` truncated to 15 bytes.
    #[cfg(target_os = "linux")]
    if theirs.len() == platform::LONGEST_SHORT_NAME
        && ours.as_bytes().starts_with(theirs.as_bytes())
    {
        return true;
    }
    theirs == ours
}

/// Extracts the base executable name from `path`, stripping `.exe` if present.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn file_name(path: &std::path::Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{fs, path::Path};

    /// Maximum length of `/proc/<pid>/comm` on Linux (`TASK_COMM_LEN - 1`).
    pub(super) const LONGEST_SHORT_NAME: usize = 15;

    pub(super) fn name_of(process_id: u32) -> Option<String> {
        // Prefer `/proc/<pid>/exe`, falling back to truncated `/proc/<pid>/comm` (which is
        // all that is readable for non-dumpable processes).
        fs::read_link(format!("/proc/{process_id}/exe"))
            .ok()
            .and_then(|path| {
                // Strip the kernel suffix added when the binary was replaced on disk while running.
                let path = path.to_string_lossy();
                super::file_name(Path::new(path.trim_end_matches(" (deleted)")))
            })
            .or_else(|| {
                let name = fs::read_to_string(format!("/proc/{process_id}/comm")).ok()?;
                let name = name.trim();
                (!name.is_empty()).then(|| name.to_owned())
            })
    }

    pub(super) fn parent_of(process_id: u32) -> Option<u32> {
        // The comm field is enclosed in `(...)` and may contain spaces or parentheses; search
        // from the last `)` to locate the state and PPID fields reliably.
        let stat = fs::read_to_string(format!("/proc/{process_id}/stat")).ok()?;
        let (_, after_name) = stat.rsplit_once(')')?;
        let parent = after_name.split_whitespace().nth(1)?.parse().ok()?;
        (parent > 0).then_some(parent)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{ffi::OsStr, mem, os::unix::ffi::OsStrExt, path::Path};

    pub(super) fn name_of(process_id: u32) -> Option<String> {
        let mut path = [0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `path` has length `PROC_PIDPATHINFO_MAXSIZE`; `proc_pidpath` writes at most
        // `path.len()` bytes and returns 0 on error or missing process.
        let length = unsafe {
            libc::proc_pidpath(
                process_id as libc::c_int,
                path.as_mut_ptr().cast(),
                path.len() as u32,
            )
        };
        let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
        super::file_name(Path::new(OsStr::from_bytes(path.get(..length)?)))
    }

    pub(super) fn parent_of(process_id: u32) -> Option<u32> {
        // SAFETY: `libc::proc_bsdinfo` is a C struct of plain integer/byte fields where
        // all-zeroes is a valid bit pattern.
        let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
        let size = mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: `info` is a valid `proc_bsdinfo` of `size` bytes matching `PROC_PIDTBSDINFO`.
        let written = unsafe {
            libc::proc_pidinfo(
                process_id as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        (written == size && info.pbi_ppid > 0).then_some(info.pbi_ppid)
    }
}

#[cfg(windows)]
mod platform {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::Path};

    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    };

    pub(super) fn name_of(process_id: u32) -> Option<String> {
        // SAFETY: Win32 FFI call; null return is checked immediately below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process.is_null() {
            return None;
        }
        let mut path = [0_u16; 1024];
        let mut length = path.len() as u32;
        // SAFETY: `process` is a valid handle, `path` holds `length` UTF-16 code units, and
        // the call updates `length` with the number of units written.
        let found =
            unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) };
        // SAFETY: `process` was opened above and is not used after closing.
        unsafe { CloseHandle(process) };
        if found == 0 {
            return None;
        }
        let path = OsString::from_wide(path.get(..length as usize)?);
        super::file_name(Path::new(&path))
    }

    /// Omitted on Windows because finding a process's parent requires enumerating all
    /// processes, which is unnecessary for an advisory prompt hint.
    pub(super) fn parent_of(_process_id: u32) -> Option<u32> {
        None
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    pub(super) fn name_of(_process_id: u32) -> Option<String> {
        None
    }

    pub(super) fn parent_of(_process_id: u32) -> Option<u32> {
        None
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_named_after_the_program_it_runs() {
        // Querying the current test binary returns its own executable name.
        let own = std::env::current_exe().unwrap();
        let expected = file_name(&own).unwrap();
        let named = peer(std::process::id());
        assert_eq!(named.process.as_deref(), Some(expected.as_str()));
        assert!(!named.forwarded);
        // Parent process is reported on Unix platforms.
        if cfg!(not(windows)) {
            assert!(named.parent.is_some(), "{named:?}");
        }
        // PID 1 has no reported parent.
        assert_eq!(peer(1).parent, None);

        // Non-existent PID returns empty metadata without failing.
        let nobody = peer(u32::MAX - 7);
        assert_eq!(nobody, SshPeer::default());
        assert_eq!(runs_this_program(u32::MAX - 7), None);

        // Current process matches itself; its parent does not.
        assert_eq!(runs_this_program(std::process::id()), Some(true));
        if let Some(parent) = platform::parent_of(std::process::id()) {
            assert_ne!(runs_this_program(parent), Some(true));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_that_keeps_its_memory_out_of_core_files_is_not_to_be_dumped() {
        use rustix::process::{DumpableBehavior, dumpable_behavior};
        // Persists for the test binary; a process can still read its own `/proc/<pid>/exe`.
        keep_memory_out_of_core_files();
        assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
        assert_eq!(runs_this_program(std::process::id()), Some(true));
        let own = std::env::current_exe().unwrap();
        assert_eq!(platform::name_of(std::process::id()), file_name(&own));
    }

    #[test]
    fn a_program_known_by_its_short_name_is_still_told_to_be_this_one() {
        assert!(is_this_program("nw", "nw"));
        assert!(!is_this_program("sleep", "nw"));
        assert!(!is_this_program("nw", "nw-something-else"));
        // Linux `/proc/<pid>/comm` truncates executable names to 15 bytes.
        assert_eq!(
            is_this_program("nativewarden-cl", "nativewarden-cli"),
            cfg!(target_os = "linux")
        );
        assert!(!is_this_program("nativewarden-cl", "nativewarden"));
        assert!(!is_this_program("nativewarden", "nativewarden-cli"));
    }

    #[test]
    fn a_program_is_called_by_its_file_without_where_it_is() {
        use std::path::Path;
        assert_eq!(file_name(Path::new("/usr/bin/ssh")).as_deref(), Some("ssh"));
        assert_eq!(file_name(Path::new("ssh.exe")).as_deref(), Some("ssh"));
        assert_eq!(
            file_name(Path::new(
                "/Applications/Some App.app/Contents/MacOS/Some App"
            ))
            .as_deref(),
            Some("Some App")
        );
        assert_eq!(file_name(Path::new("/")), None);
    }
}
