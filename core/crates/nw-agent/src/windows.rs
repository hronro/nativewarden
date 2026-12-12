//! Windows named pipe transport for the local agent and SSH agent, plus `HKCU` registry
//! helpers for browser native messaging.
//!
//! Because named pipe names share a machine-wide namespace, we enforce two safeguards:
//!
//! - **Restrict client access:** pipes are created with a DACL granting access only to the
//!   current user and `SYSTEM`.
//! - **Prevent pipe squatting:** servers require `FILE_FLAG_FIRST_PIPE_INSTANCE`, and clients
//!   verify both the pipe's kernel owner SID and the server process's user SID before sending
//!   any request (checking only the PID would be vulnerable to PID reuse).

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

/// Maximum time a client retries when all pipe instances are busy.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// `SECURITY_IDENTIFICATION` QoS flag: lets the server identify the client without
/// impersonating it.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// SDDL string format revision (`SDDL_REVISION_1`).
const SDDL_REVISION: u32 = 1;

/// Underlying stream type for [`crate::Client`].
pub(crate) type Stream = fs::File;

/// Returns the MSIX package family name if running inside a packaged app (such as from the
/// Microsoft Store), or `None` for unpackaged builds.
pub(crate) fn package_family() -> Option<String> {
    // Package family names are at most 64 characters plus a NUL terminator.
    let mut name = [0u16; 65];
    let mut length = name.len() as u32;
    // SAFETY: `name` has capacity `length` UTF-16 code units for the duration of the call.
    let status = unsafe { GetCurrentPackageFamilyName(&mut length, name.as_mut_ptr()) };
    if status != ERROR_SUCCESS {
        // Non-packaged process (or query failure): fall back to standard unpackaged paths.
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

/// Connects to the agent serving `paths`. Fails if no agent is listening or if the pipe is
/// owned/served by a different user.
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
            "refusing to connect: agent pipe is owned by another user",
        ));
    }

    let mut server_process = 0u32;
    // SAFETY: `pipe` is a valid pipe handle and `server_process` is a valid `u32` out-pointer.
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
            "refusing to connect: agent pipe is served by another user",
        ));
    }
    Ok(pipe)
}

/// Checks whether `pipe` is owned by the current user, the current token's default owner,
/// `BUILTIN\Administrators`, or `SYSTEM` (elevated processes create objects owned by
/// Administrators). Rejects pipes squatted by another unprivileged user.
fn belongs_to_current_user(pipe: &fs::File) -> io::Result<bool> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `pipe` is a valid kernel handle and unused out-pointers are null as permitted.
    // On success `owner` points inside `descriptor`, which is freed via `LocalFree` below.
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
        // SAFETY: `owner` remains valid until `descriptor` is freed, and `user`/`default_owner`
        // live for the duration of these comparisons.
        Ok(unsafe {
            EqualSid(owner, user.sid()) != 0
                || EqualSid(owner, default_owner.sid()) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(owner, WinLocalSystemSid) != 0
        })
    })();
    // SAFETY: `descriptor` was allocated by `GetSecurityInfo` and must be freed with `LocalFree`.
    unsafe { LocalFree(descriptor) };
    ours
}

/// Resolves when the process receives Ctrl-C.
pub(crate) fn asked_to_end() -> io::Result<impl Future<Output = ()> + Send> {
    Ok(async {
        if tokio::signal::ctrl_c().await.is_err() {
            // If Ctrl-C handling is unavailable, wait indefinitely for `Request::Stop`.
            std::future::pending::<()>().await;
        }
    })
}

/// Listens on the profile's named pipe until a client sends `Request::Stop`. Caller must
/// hold the agent lock file.
pub(crate) async fn serve(core: Arc<Core>, host: Host) -> io::Result<()> {
    let name = core.paths().pipe_name();
    let mut security = PipeSecurity::for_current_user()?;
    // Requiring first_pipe_instance fails if another process already squatted the name.
    let mut listener = create_instance(&name, &mut security, true)?;

    let stop = Arc::new(Notify::new());

    loop {
        tokio::select! {
            connected = listener.connect() => {
                if let Err(error) = connected {
                    eprintln!("failed to accept connection: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                // Replace the consumed pipe instance immediately so the next client can connect.
                let stream = std::mem::replace(
                    &mut listener,
                    create_instance(&name, &mut security, false)?,
                );
                let core = core.clone();
                let stop = stop.clone();
                tokio::spawn(async move {
                    // Ignore abrupt client disconnects.
                    let _ = connection(stream, core, stop, Scope::Everything, host).await;
                });
            }
            _ = stop.notified() => break,
        }
    }
    Ok(())
}

/// Listens for SSH agent clients on two named pipes until dropped:
///
/// 1. The profile-specific pipe (used when `SSH_AUTH_SOCK` / `IdentityAgent` is configured).
/// 2. The default Windows OpenSSH agent pipe (`OPENSSH_PIPE`), claimed opportunistically if
///    no other agent (such as Windows's built-in `ssh-agent` service) already owns it.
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
            // Another agent already owns the default OpenSSH pipe; leave it alone.
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        served = on_own => served,
        served = on_everyones => served,
    }
}

/// Number of pre-created pipe instances listening concurrently so bursty SSH clients (such as
/// parallel `git fetch` jobs) don't encounter `ERROR_PIPE_BUSY`.
const WAITING_INSTANCES: usize = 4;

/// Serves SSH connections on `name`, starting from `first`, until dropped.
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
    // Dropping the `JoinSet` aborts all acceptor tasks.
    let mut acceptors = tokio::task::JoinSet::new();
    for listener in listeners {
        let security = PipeSecurity::for_current_user()?;
        acceptors.spawn(accept_ssh(name.clone(), listener, security, core.clone()));
    }
    // Exit if any acceptor fails to recreate a pipe instance.
    match acceptors.join_next().await {
        Some(Ok(ended)) => ended,
        _ => Ok(()),
    }
}

/// Accept loop for a single listening SSH pipe instance.
async fn accept_ssh(
    name: String,
    mut listener: NamedPipeServer,
    mut security: PipeSecurity,
    core: Arc<Core>,
) -> io::Result<()> {
    loop {
        if let Err(error) = listener.connect().await {
            eprintln!("failed to accept connection: {error}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Replace the consumed pipe instance immediately before handling the connection.
        let stream =
            std::mem::replace(&mut listener, create_instance(&name, &mut security, false)?);
        let mut process_id = 0_u32;
        // SAFETY: `stream` is a valid pipe handle and `process_id` is a valid `u32` out-pointer.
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
            // Ignore abrupt client disconnects.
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

/// Security attributes restricting pipe access to the current user and `SYSTEM`.
struct PipeSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

impl PipeSecurity {
    fn for_current_user() -> io::Result<Self> {
        let user = UserSid::current()?.to_string()?;
        // Protected DACL (no inheritance) granting GENERIC_ALL only to the current user and SYSTEM.
        let description: Vec<u16> = format!("D:P(A;;GA;;;{user})(A;;GA;;;SY)")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `description` is NUL-terminated UTF-16 and `descriptor` is a valid out-pointer;
        // the allocated descriptor is freed in `Drop`.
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

// SAFETY: `PipeSecurity` exclusively owns its `LocalAlloc` descriptor and has no thread-affine
// state, so it can safely move across Tokio worker threads.
unsafe impl Send for PipeSecurity {}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: `self.descriptor` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
        // and must be freed with `LocalFree`.
        unsafe { LocalFree(self.descriptor) };
    }
}

/// Owned buffer holding a process token's `TOKEN_USER` or `TOKEN_OWNER` SID.
struct UserSid {
    /// Holds `TOKEN_USER` or `TOKEN_OWNER` plus trailing SID bytes (`Vec<u64>` ensures alignment).
    token_user: Vec<u64>,
}

impl UserSid {
    fn current() -> io::Result<Self> {
        Self::of_current_process(TokenUser)
    }

    /// Queries `TokenUser` or `TokenOwner` from the current process token.
    fn of_current_process(what: TOKEN_INFORMATION_CLASS) -> io::Result<Self> {
        // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle that does not need closing.
        Self::of_process(unsafe { GetCurrentProcess() }, what)
    }

    fn of_process_id(process_id: u32) -> io::Result<Self> {
        // SAFETY: Win32 FFI call; null return is checked below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let sid = Self::of_process(process, TokenUser);
        // SAFETY: `process` was opened above and is not used after closing.
        unsafe { CloseHandle(process) };
        sid
    }

    fn of_process(process: HANDLE, what: TOKEN_INFORMATION_CLASS) -> io::Result<Self> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: `process` is a valid process handle and `token` is a valid out-pointer.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut needed = 0u32;
        // First call queries the required buffer size; it is expected to fail with insufficient buffer.
        // SAFETY: Passing a null buffer with length 0 is documented for size queries.
        unsafe { GetTokenInformation(token, what, ptr::null_mut(), 0, &mut needed) };
        let mut token_user = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        // SAFETY: `token_user` is aligned and at least `needed` bytes long.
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
        // SAFETY: `token` was opened above and is not used after closing.
        unsafe { CloseHandle(token) };
        if filled == 0 || token_user.is_empty() {
            return Err(error);
        }
        Ok(Self { token_user })
    }

    fn sid(&self) -> PSID {
        // SAFETY: Both `TOKEN_USER` and `TOKEN_OWNER` start with a `PSID` pointer into this
        // same buffer, so casting through `TOKEN_USER` is valid for both.
        unsafe { (*self.token_user.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn equals(&self, other: &UserSid) -> bool {
        // SAFETY: Both SID pointers remain valid for the lifetime of `self` and `other`.
        unsafe { EqualSid(self.sid(), other.sid()) != 0 }
    }

    /// Formats the SID in string form (e.g., `S-1-5-21-...`).
    fn to_string(&self) -> io::Result<String> {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: `self.sid()` and `text` out-pointer are valid.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: On success `text` is a NUL-terminated UTF-16 string allocated by Windows.
        let string = unsafe {
            let mut length = 0;
            while *text.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
        };
        // SAFETY: `text` was allocated by `ConvertSidToStringSidW` and must be freed with `LocalFree`.
        unsafe { LocalFree(text.cast::<c_void>()) };
        Ok(string)
    }
}

/// Minimal `HKEY_CURRENT_USER` registry helpers for registering browser native messaging
/// host manifests (see `crate::browsers`).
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

    /// Encodes `text` as NUL-terminated UTF-16 for Win32 wide APIs.
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// RAII wrapper around an open registry key handle.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: Handle was opened by this module and is closed nowhere else.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn failed(status: u32) -> io::Error {
        io::Error::from_raw_os_error(status as i32)
    }

    fn open(key: &str, rights: u32) -> io::Result<Key> {
        let name = wide(key);
        let mut opened: HKEY = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated UTF-16 and `opened` is a valid out-pointer.
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, rights, &mut opened) };
        if status == ERROR_SUCCESS {
            Ok(Key(opened))
        } else {
            Err(failed(status))
        }
    }

    /// Returns whether `HKCU\<key>` exists.
    pub(crate) fn has_key(key: &str) -> bool {
        open(key, KEY_QUERY_VALUE).is_ok()
    }

    /// Creates `HKCU\<key>` if needed and sets its default (`(Default)`) `REG_SZ` value to `text`.
    pub(crate) fn set_text(key: &str, text: &str) -> io::Result<()> {
        let name = wide(key);
        let mut opened: HKEY = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated UTF-16 and `opened` is a valid out-pointer.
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
        // SAFETY: `said` is NUL-terminated UTF-16 of byte length `said.len() * 2`.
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

    /// Reads the default (`(Default)`) `REG_SZ` value of `HKCU\<key>`, if present.
    pub(crate) fn text(key: &str) -> Option<String> {
        let key = open(key, KEY_QUERY_VALUE).ok()?;
        let mut said = vec![0u16; 1024];
        loop {
            let mut kind = 0u32;
            let mut bytes = (said.len() * 2) as u32;
            // SAFETY: `said` holds `bytes` bytes and all pointers remain valid for the call.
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

    /// Recursively deletes `HKCU\<key>` and its subkeys (used by tests for cleanup).
    #[cfg(test)]
    pub(crate) fn remove_tree(key: &str) -> io::Result<()> {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;

        let name = wide(key);
        // SAFETY: `name` is NUL-terminated UTF-16 for the duration of the call.
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, name.as_ptr()) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            return Err(failed(status));
        }
        remove_key(key)
    }

    /// Deletes `HKCU\<key>`, succeeding if it does not exist.
    pub(crate) fn remove_key(key: &str) -> io::Result<()> {
        let name = wide(key);
        // SAFETY: `name` is NUL-terminated UTF-16 for the duration of the call.
        let status = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, name.as_ptr()) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(failed(status))
        }
    }
}
