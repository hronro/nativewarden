//! The agent's transport on Windows: a named pipe.
//!
//! Pipe names are global to the machine, so two things have to be guarded against that a socket
//! file in a private directory gets for free:
//!
//! - **Other users connecting.** The pipe is created with a security descriptor that admits
//!   only the user running the agent (and the system account).
//! - **Another user creating the pipe first** and waiting for our client to send it the master
//!   password. The agent insists on creating the first instance of the name, and the client
//!   checks two things before it sends anything: that the pipe itself belongs to this user,
//!   and that the process at the other end runs as this user. The second alone would not
//!   do: the system names the process that created the pipe by its number, and a number can
//!   be another process's by the time it is looked up.

use std::{
    ffi::c_void,
    fs, io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use nw_core::{Core, OPENSSH_PIPE, Paths, SshPeer};
use tokio::{
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    sync::Notify,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_PIPE_BUSY, ERROR_SUCCESS, HANDLE, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SE_KERNEL_OBJECT,
        },
        EqualSid, GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
        TOKEN_USER, TokenOwner, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::Packaging::Appx::GetCurrentPackageFamilyName,
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

use crate::{
    process,
    server::{Host, Scope, connection},
    ssh,
};

/// How long a client waits when every instance of the pipe is busy with another client.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Lets the server identify the client but not act as it. Windows names this
/// `SECURITY_IDENTIFICATION`; the standard library adds the flag that makes it take effect.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// The revision of the security descriptor string format, `SDDL_REVISION_1`.
const SDDL_REVISION: u32 = 1;

/// What a client reads from and writes to: the pipe, opened like a file.
pub(crate) type Stream = fs::File;

/// Connects to the agent serving `paths`. Fails if none is listening, or if the process that
/// answers is not running as the current user.
/// The family name of the package this program is part of, if Windows runs it as part of
/// one: it does a program from the Microsoft Store, and it does not one that was unpacked
/// into a folder or set up by an installer.
pub(crate) fn package_family() -> Option<String> {
    // A family name is 64 characters at the longest, and the nothing that ends it.
    let mut name = [0u16; 65];
    let mut length = name.len() as u32;
    // SAFETY: `name` is `length` characters long, and both are there for the whole call.
    let status = unsafe { GetCurrentPackageFamilyName(&mut length, name.as_mut_ptr()) };
    if status != ERROR_SUCCESS {
        // The answer for a program that is no package's, and for anything else that went
        // wrong: such a program keeps its files where one that is no package's does.
        return None;
    }
    let end = name
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(name.len());
    String::from_utf16(&name[..end])
        .ok()
        .filter(|family| !family.is_empty())
}

pub(crate) fn connect(paths: &Paths) -> io::Result<Stream> {
    let name = paths.pipe_name();
    let deadline = Instant::now() + BUSY_TIMEOUT;
    let pipe = loop {
        let opened = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&name);
        match opened {
            Ok(pipe) => break pipe,
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    };

    if !belongs_to_current_user(&pipe).unwrap_or(false) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the agent's pipe was made by another user; refusing to talk to it",
        ));
    }

    let mut server_process = 0u32;
    // SAFETY: the handle is a pipe we own and the out-pointer is a valid `u32`.
    let found =
        unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as HANDLE, &mut server_process) };
    if found == 0 {
        return Err(io::Error::last_os_error());
    }
    let same_user = UserSid::of_process_id(server_process)
        .and_then(|server| Ok(server.equals(&UserSid::current()?)))
        .unwrap_or(false);
    if !same_user {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the agent's pipe is being served by another user; refusing to talk to it",
        ));
    }
    Ok(pipe)
}

/// Whether the pipe is one this user made: its owner is this user, or what the system makes
/// the owner of things this user creates.
///
/// For an ordinary user the two are the same. For someone running with an administrator's
/// rights, and for the system account, what they create belongs to the administrators'
/// group, so a pipe that belongs to that group or to the system is taken too: whoever can
/// make one of those can do as they like on the machine anyway. What this refuses is a pipe
/// that some other ordinary user made under the agent's name, to be handed what a client
/// sends.
fn belongs_to_current_user(pipe: &fs::File) -> io::Result<bool> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is a pipe we own, the out-pointers are valid, and the ones that are
    // not asked for are null, as the call allows. On success `owner` points into
    // `descriptor`, which the system allocated and which is freed below.
    let failed = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle() as HANDLE,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if failed != 0 {
        return Err(io::Error::from_raw_os_error(failed as i32));
    }
    let ours = (|| {
        if owner.is_null() {
            return Ok(false);
        }
        let user = UserSid::current()?;
        let default_owner = UserSid::of_current_process(TokenOwner)?;
        // SAFETY: `owner` is valid until the descriptor is freed, and so are the two
        // identifiers it is compared with for as long as their buffers live.
        Ok(unsafe {
            EqualSid(owner, user.sid()) != 0
                || EqualSid(owner, default_owner.sid()) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(owner, WinLocalSystemSid) != 0
        })
    })();
    // SAFETY: the descriptor was allocated by `GetSecurityInfo`, which documents `LocalFree`
    // as the way to release it, and neither it nor `owner` is used after this.
    unsafe { LocalFree(descriptor) };
    ours
}

/// Completes when the process is sent Ctrl-C.
pub(crate) fn asked_to_end() -> io::Result<impl Future<Output = ()> + Send> {
    Ok(async {
        if tokio::signal::ctrl_c().await.is_err() {
            // With no way to hear it, there is nothing to wait for but a client's request.
            std::future::pending::<()>().await;
        }
    })
}

/// Listens on the profile's pipe until a client asks it to stop. The caller holds the agent
/// lock.
pub(crate) async fn serve(core: Arc<Core>, host: Host) -> io::Result<()> {
    let name = core.paths().pipe_name();
    let mut security = PipeSecurity::for_current_user()?;
    // Insisting on the first instance makes this fail if anyone else already owns the name.
    let mut listener = create_instance(&name, &mut security, true)?;

    let stop = Arc::new(Notify::new());

    loop {
        tokio::select! {
            connected = listener.connect() => {
                if let Err(error) = connected {
                    eprintln!("could not accept a connection: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                // Each connection uses up one instance of the pipe, so put a fresh one in place
                // for the next client before serving this one.
                let stream = std::mem::replace(
                    &mut listener,
                    create_instance(&name, &mut security, false)?,
                );
                let core = core.clone();
                let stop = stop.clone();
                tokio::spawn(async move {
                    // A client that goes away mid-request is not worth reporting.
                    let _ = connection(stream, core, stop, Scope::Everything, host).await;
                });
            }
            _ = stop.notified() => break,
        }
    }
    Ok(())
}

/// Listens for `ssh` until the future is dropped, on two pipes at once.
///
/// One is the profile's own, which nothing else lays claim to, and which `ssh` finds when
/// `SSH_AUTH_SOCK` or its configuration says so. The other is the one `ssh` looks under when
/// it is told nothing, which is taken only if nobody has it: the system's own agent service
/// does when it is running, and so does any other program of this kind. So the system's
/// service does not have to be turned off for this agent to work, and where it is off, as
/// it is unless someone turned it on, `ssh` needs to be told nothing.
pub(crate) async fn serve_ssh(core: Arc<Core>) -> io::Result<()> {
    let own = core.paths().ssh_pipe_name();
    let mut security = PipeSecurity::for_current_user()?;
    let listener = create_instance(&own, &mut security, true)?;
    let on_own = serve_ssh_on(own, listener, security, core.clone());

    let mut security = PipeSecurity::for_current_user()?;
    let on_everyones = async {
        match create_instance(OPENSSH_PIPE, &mut security, true) {
            Ok(listener) => {
                serve_ssh_on(OPENSSH_PIPE.to_owned(), listener, security, core.clone()).await
            }
            // Somebody else has it, and keeps it.
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        served = on_own => served,
        served = on_everyones => served,
    }
}

/// How many instances of a pipe wait for `ssh` at once. Each client that connects uses one
/// up, and the next is not there until this side has put it there, so with one alone a
/// second client arriving in that moment finds the pipe busy. Several programs asking at
/// once is ordinary: git fetching from more than one place, or anything that runs `ssh` to
/// many servers. With a few waiting, that many can arrive together.
const WAITING_INSTANCES: usize = 4;

/// Serves one pipe name, with `first` as its first instance, until the future is dropped.
async fn serve_ssh_on(
    name: String,
    first: NamedPipeServer,
    mut security: PipeSecurity,
    core: Arc<Core>,
) -> io::Result<()> {
    let mut listeners = vec![first];
    while listeners.len() < WAITING_INSTANCES {
        listeners.push(create_instance(&name, &mut security, false)?);
    }
    drop(security);
    // Dropping the set, as happens when this future is dropped, stops every one of them.
    let mut acceptors = tokio::task::JoinSet::new();
    for listener in listeners {
        let security = PipeSecurity::for_current_user()?;
        acceptors.spawn(accept_ssh(name.clone(), listener, security, core.clone()));
    }
    // Each goes on until it cannot put a new instance in place of the one a client took.
    match acceptors.join_next().await {
        Some(Ok(ended)) => ended,
        _ => Ok(()),
    }
}

/// Takes one client after another on one instance of a pipe, putting a new instance in its
/// place each time.
async fn accept_ssh(
    name: String,
    mut listener: NamedPipeServer,
    mut security: PipeSecurity,
    core: Arc<Core>,
) -> io::Result<()> {
    loop {
        if let Err(error) = listener.connect().await {
            eprintln!("could not accept a connection: {error}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // The connection keeps the instance it came in on, so a fresh one takes its place
        // before this one is served.
        let stream =
            std::mem::replace(&mut listener, create_instance(&name, &mut security, false)?);
        let mut process_id = 0_u32;
        // SAFETY: the handle is a pipe we own and the out-pointer is a valid `u32`.
        let found = unsafe {
            GetNamedPipeClientProcessId(stream.as_raw_handle() as HANDLE, &mut process_id)
        };
        let peer = if found != 0 {
            process::peer(process_id)
        } else {
            SshPeer::default()
        };
        let core = core.clone();
        tokio::spawn(async move {
            // A client that goes away mid-request is not worth reporting.
            let _ = ssh::connection(stream, core, peer).await;
        });
    }
}

fn create_instance(
    name: &str,
    security: &mut PipeSecurity,
    first: bool,
) -> io::Result<NamedPipeServer> {
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    let attributes: *mut SECURITY_ATTRIBUTES = &mut security.attributes;
    // SAFETY: `attributes` points to a valid `SECURITY_ATTRIBUTES` whose security descriptor
    // stays allocated for as long as `security` lives, which is longer than this call.
    unsafe { options.create_with_security_attributes_raw(name, attributes.cast::<c_void>()) }
}

/// Security attributes for a pipe that only the current user and the system may open.
struct PipeSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

impl PipeSecurity {
    fn for_current_user() -> io::Result<Self> {
        let user = UserSid::current()?.to_string()?;
        // A protected access list (it inherits nothing) with two entries: full access for the
        // user and for the system account. Everyone else is denied by omission.
        let description: Vec<u16> = format!("D:P(A;;GA;;;{user})(A;;GA;;;SY)")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the string is NUL-terminated UTF-16 and the out-pointer is valid. On success
        // the descriptor is allocated by the system and freed in `drop`.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                description.as_ptr(),
                SDDL_REVISION,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            descriptor,
            attributes: SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
        })
    }
}

// SAFETY: the descriptor is an allocation that this value alone owns and frees, and the
// attributes only point into it. None of it belongs to the thread that made it, so the value
// may move to another, as it does when an app runs the agent on a pool of threads.
unsafe impl Send for PipeSecurity {}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by the conversion function above, which documents
        // `LocalFree` as the way to release it, and it is not used after this.
        unsafe { LocalFree(self.descriptor) };
    }
}

/// A security identifier out of a process's access token: the user it runs as, or whoever
/// comes to own what it creates.
struct UserSid {
    /// A `TOKEN_USER` or a `TOKEN_OWNER`, followed by the identifier it points to. Both
    /// begin with the pointer to the identifier. `u64` elements keep it aligned.
    token_user: Vec<u64>,
}

impl UserSid {
    fn current() -> io::Result<Self> {
        Self::of_current_process(TokenUser)
    }

    /// The identifier that `what` names in this process's own token: `TokenUser` or
    /// `TokenOwner`.
    fn of_current_process(what: TOKEN_INFORMATION_CLASS) -> io::Result<Self> {
        // SAFETY: this returns a pseudo-handle that is always valid and needs no closing.
        Self::of_process(unsafe { GetCurrentProcess() }, what)
    }

    fn of_process_id(process_id: u32) -> io::Result<Self> {
        // SAFETY: plain call; a null result is checked below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let sid = Self::of_process(process, TokenUser);
        // SAFETY: the handle was opened above and is not used again.
        unsafe { CloseHandle(process) };
        sid
    }

    fn of_process(process: HANDLE, what: TOKEN_INFORMATION_CLASS) -> io::Result<Self> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: `process` is a valid process handle and the out-pointer is valid.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut needed = 0u32;
        // The first call only reports how much room the answer needs; it is expected to fail.
        // SAFETY: a null buffer of length zero is allowed for exactly this purpose.
        unsafe { GetTokenInformation(token, what, ptr::null_mut(), 0, &mut needed) };
        let mut token_user = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        // SAFETY: the buffer is at least `needed` bytes long and suitably aligned.
        let filled = unsafe {
            GetTokenInformation(
                token,
                what,
                token_user.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        let error = io::Error::last_os_error();
        // SAFETY: the token handle was opened above and is not used again.
        unsafe { CloseHandle(token) };
        if filled == 0 || token_user.is_empty() {
            return Err(error);
        }
        Ok(Self { token_user })
    }

    fn sid(&self) -> PSID {
        // SAFETY: the buffer was filled by `GetTokenInformation` with a `TOKEN_USER` or a
        // `TOKEN_OWNER`. Each begins with a pointer to its identifier, which refers to
        // memory inside the same buffer, so reading it as the first is right for both.
        unsafe { (*self.token_user.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn equals(&self, other: &UserSid) -> bool {
        // SAFETY: both identifiers are valid for as long as their buffers live.
        unsafe { EqualSid(self.sid(), other.sid()) != 0 }
    }

    /// The identifier in its text form, such as `S-1-5-21-...`.
    fn to_string(&self) -> io::Result<String> {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the identifier is valid and the out-pointer is valid.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success `text` is a NUL-terminated UTF-16 string allocated by the system.
        let string = unsafe {
            let mut length = 0;
            while *text.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
        };
        // SAFETY: the conversion function documents `LocalFree` as the way to release it.
        unsafe { LocalFree(text.cast::<c_void>()) };
        Ok(string)
    }
}

/// The person's own part of the registry, as far as this program reads and writes it: the
/// keys that tell browsers where the command line is. See `crate::browsers`.
pub(crate) mod registry {
    use std::{io, ptr};

    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS},
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE,
            REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, RegQueryValueExW,
            RegSetValueExW,
        },
    };

    /// Text as Windows takes it: in sixteen bits a character, with a nothing at its end.
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// A key that is open, and is closed when it is let go of.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the key was opened by this module and is closed nowhere else.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn failed(status: u32) -> io::Error {
        io::Error::from_raw_os_error(status as i32)
    }

    fn open(key: &str, rights: u32) -> io::Result<Key> {
        let name = wide(key);
        let mut opened: HKEY = ptr::null_mut();
        // SAFETY: `name` ends with a nothing and lives for the call, as `opened` does.
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, rights, &mut opened) };
        if status == ERROR_SUCCESS {
            Ok(Key(opened))
        } else {
            Err(failed(status))
        }
    }

    /// Whether the person has this key.
    pub(crate) fn has_key(key: &str) -> bool {
        open(key, KEY_QUERY_VALUE).is_ok()
    }

    /// Makes the key if it is not there, and has it say `text`: as what a key says when it
    /// is asked for nothing by name.
    pub(crate) fn set_text(key: &str, text: &str) -> io::Result<()> {
        let name = wide(key);
        let mut opened: HKEY = ptr::null_mut();
        // SAFETY: `name` ends with a nothing; everything pointed to lives for the call.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                name.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                ptr::null(),
                &mut opened,
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(failed(status));
        }
        let key = Key(opened);
        let said = wide(text);
        // SAFETY: `said` is that many bytes long, the nothing at its end among them.
        let status = unsafe {
            RegSetValueExW(
                key.0,
                ptr::null(),
                0,
                REG_SZ,
                said.as_ptr().cast::<u8>(),
                (said.len() * 2) as u32,
            )
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(failed(status))
        }
    }

    /// What the key says when it is asked for nothing by name, if it is there and says
    /// text.
    pub(crate) fn text(key: &str) -> Option<String> {
        let key = open(key, KEY_QUERY_VALUE).ok()?;
        let mut said = vec![0u16; 1024];
        loop {
            let mut kind = 0u32;
            let mut bytes = (said.len() * 2) as u32;
            // SAFETY: `said` is `bytes` bytes long, and the rest lives for the call.
            let status = unsafe {
                RegQueryValueExW(
                    key.0,
                    ptr::null(),
                    ptr::null(),
                    &mut kind,
                    said.as_mut_ptr().cast::<u8>(),
                    &mut bytes,
                )
            };
            if status == ERROR_MORE_DATA && said.len() < 64 * 1024 {
                said = vec![0u16; said.len() * 4];
                continue;
            }
            if status != ERROR_SUCCESS || kind != REG_SZ {
                return None;
            }
            let length = (bytes as usize / 2).min(said.len());
            let end = said[..length]
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(length);
            return String::from_utf16(&said[..end]).ok();
        }
    }

    /// Takes a key away with everything under it, for a test that made keys of its own.
    #[cfg(test)]
    pub(crate) fn remove_tree(key: &str) -> io::Result<()> {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;

        let name = wide(key);
        // SAFETY: `name` ends with a nothing and lives for the call.
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, name.as_ptr()) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            return Err(failed(status));
        }
        remove_key(key)
    }

    /// Takes the key away. One that is not there is as good as taken away.
    pub(crate) fn remove_key(key: &str) -> io::Result<()> {
        let name = wide(key);
        // SAFETY: `name` ends with a nothing and lives for the call.
        let status = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, name.as_ptr()) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(failed(status))
        }
    }
}
