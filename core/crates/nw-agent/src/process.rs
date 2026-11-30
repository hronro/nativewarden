//! Who is at the other end of a connection to the SSH agent: the name of the program, and of
//! the one that started it.
//!
//! This is for showing to the user, who is asked whether a key may be used and is helped by
//! knowing that it is `ssh`, started by `git`, that wants it. It is the operating system's
//! account of a process that runs as the same user, and so no more than a hint: such a
//! process can call itself what it likes. Where the system cannot be asked, nothing is said.

use nw_core::SshPeer;

/// What is known about the process with this id.
pub(crate) fn peer(process_id: u32) -> SshPeer {
    // The first process of the system starts whatever nobody else did: every app opened from
    // the Dock, for one. Naming it says nothing about who is asking.
    let parent = platform::parent_of(process_id).filter(|parent| *parent > 1);
    SshPeer {
        process: platform::name_of(process_id),
        parent: parent.and_then(platform::name_of),
        forwarded: false,
    }
}

/// Sees to it that a crash of this process leaves no core file behind.
///
/// A process that holds the vault's keys, or is handed a password to fill in, holds them in
/// its memory, and a core file is that memory written to disk for whoever comes to read it.
/// Whoever hosts the agent calls this as it starts, and so does what fills logins in. Where
/// the system has no such limit to set, nothing is done.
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
    // Linux hands the memory of a crashed process to a program where one is set up to take
    // it, as most desktop systems have one, and the limit above does not hold for what is
    // handed over that way. A process marked as not to be dumped is not handed over at all.
    // The mark also closes its memory to the other processes of the same user, which can no
    // longer attach to it as a debugger does: what an SSH agent does for the same reason.
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    }
}

/// Whether a process runs the program this one does, where the system says what each runs.
pub(crate) fn runs_this_program(process_id: u32) -> Option<bool> {
    let theirs = platform::name_of(process_id)?;
    let ours = platform::name_of(std::process::id())?;
    Some(is_this_program(&theirs, &ours))
}

/// Whether the name the system gives another process is the name of this one.
fn is_this_program(theirs: &str, ours: &str) -> bool {
    // On Linux a process that keeps its memory to itself, as the agent does, has the file it
    // runs kept from every other process as well, and is known to them only by the name it
    // goes by, which the system cuts short.
    #[cfg(target_os = "linux")]
    if theirs.len() == platform::LONGEST_SHORT_NAME
        && ours.as_bytes().starts_with(theirs.as_bytes())
    {
        return true;
    }
    theirs == ours
}

/// The name of a program, out of the path of its file.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn file_name(path: &std::path::Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{fs, path::Path};

    /// How many bytes of the name a process goes by the system keeps.
    pub(super) const LONGEST_SHORT_NAME: usize = 15;

    pub(super) fn name_of(process_id: u32) -> Option<String> {
        // The file the process runs, or failing that the name it goes by, which the system
        // cuts short. The file of a process that is not to be dumped is not said to anyone
        // but that process.
        fs::read_link(format!("/proc/{process_id}/exe"))
            .ok()
            .and_then(|path| {
                // A program that was replaced while it ran is marked as such.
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
        // The name is in brackets and may itself hold brackets and spaces; what follows the
        // last closing bracket is the state and then the parent.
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
        // SAFETY: the buffer is as long as it is said to be, and the call writes no more
        // than that. A process that does not exist, or may not be asked about, gives zero.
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
        // SAFETY: the structure is plain numbers and bytes, for which all zeros is a value.
        let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
        let size = mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: the buffer is a `proc_bsdinfo` of the size given, which is what this
        // flavour of the call fills in. It returns how much it wrote.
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
        // SAFETY: plain call; a null result is checked below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process.is_null() {
            return None;
        }
        let mut path = [0_u16; 1024];
        let mut length = path.len() as u32;
        // SAFETY: the handle was opened above, the buffer is as long as `length` says, and
        // the call sets `length` to how much of it was written.
        let found =
            unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) };
        // SAFETY: the handle was opened above and is not used again.
        unsafe { CloseHandle(process) };
        if found == 0 {
            return None;
        }
        let path = OsString::from_wide(path.get(..length as usize)?);
        super::file_name(Path::new(&path))
    }

    /// Windows does not say who started a process without a walk through all of them, which
    /// a hint is not worth.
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
        // This test is a program, and knows what it is called.
        let own = std::env::current_exe().unwrap();
        let expected = file_name(&own).unwrap();
        let named = peer(std::process::id());
        assert_eq!(named.process.as_deref(), Some(expected.as_str()));
        assert!(!named.forwarded);
        // Whatever ran the test started it, where the system says who did.
        if cfg!(not(windows)) {
            assert!(named.parent.is_some(), "{named:?}");
        }
        // What the system itself started is not said to have been started by anything.
        assert_eq!(peer(1).parent, None);

        // A process that is not there has no name, and nothing goes wrong asking.
        let nobody = peer(u32::MAX - 7);
        assert_eq!(nobody, SshPeer::default());
        assert_eq!(runs_this_program(u32::MAX - 7), None);

        // This process runs what it runs, and the one that started the test does not.
        assert_eq!(runs_this_program(std::process::id()), Some(true));
        if let Some(parent) = platform::parent_of(std::process::id()) {
            assert_ne!(runs_this_program(parent), Some(true));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_that_keeps_its_memory_out_of_core_files_is_not_to_be_dumped() {
        use rustix::process::{DumpableBehavior, dumpable_behavior};
        // The mark stays on this process, which is all the tests here. None of them minds:
        // a process is always told what it is itself.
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
        // Fifteen bytes are all Linux says of a process that keeps its file to itself.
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
