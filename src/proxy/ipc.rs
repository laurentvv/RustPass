//! Local IPC transport between `rustpass-proxy` (Native Messaging host) and the `rustpass` GUI.
//!
//! Uses KeePassXC-Browser's standard per-user endpoint names so the official KeePassXC-Browser
//! extension works out of the box:
//! - **Windows**: Named Pipe `\\.\pipe\org.keepassxc.KeePassXC.BrowserServer_<USER>` with a DACL
//!   restricted to the current user (`D:(A;;GA;;;OW)`) and `PIPE_REJECT_REMOTE_CLIENTS`.
//! - **Linux**: Unix Domain Socket `$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer`
//!   (`0o600` permissions).
//! - **macOS**: Unix Domain Socket `$TMPDIR/org.keepassxc.KeePassXC.BrowserServer` (`0o600`).
//!
//! Framing: raw UTF-8 JSON objects (up to [`crate::proxy::MAX_NATIVE_MESSAGE_BYTES`]), compatible
//! with both `rustpass-proxy` and the official `keepassxc-proxy` binary.

use crate::error::{Result, RustPassError};
use crate::proxy::MAX_NATIVE_MESSAGE_BYTES;
use serde_json::Value;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Local IPC endpoint address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcEndpoint {
    /// Platform-native pipe name (`\\.\pipe\...`) or filesystem socket path.
    pub address: String,
}

impl IpcEndpoint {
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        let id = uuid::Uuid::new_v4().simple();
        #[cfg(windows)]
        {
            Self::custom(format!(r"\\.\pipe\rustpass_ipc_{id}"))
        }
        #[cfg(unix)]
        {
            Self::test_socket_in(&std::env::temp_dir(), &id.to_string())
        }
    }

    #[cfg(all(test, unix))]
    fn test_socket_in(dir: &std::path::Path, id: &str) -> Self {
        // Darwin's sun_path has 104 bytes including the terminating NUL.
        let name = format!("rp-{id}");
        let path = dir.join(&name);
        match path.to_str() {
            Some(s) if s.len() < 104 => Self::custom(s),
            _ => Self::custom(format!("/tmp/{name}")),
        }
    }

    /// Never fall back to a shared temporary directory for the prototype.
    pub fn firefox() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            #[cfg(target_os = "macos")]
            let base = std::env::var_os("TMPDIR").map(std::path::PathBuf::from);
            #[cfg(not(target_os = "macos"))]
            let base = dirs::runtime_dir();
            let base = base
                .filter(|p| p.is_absolute())
                .ok_or_else(|| std::io::Error::other("No private runtime directory"))?;
            let meta = base.symlink_metadata()?;
            if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
                return Err(std::io::Error::other("Expected private runtime directory"));
            }
            Ok(Self::custom(
                base.join("org.rustpass.browser").to_string_lossy(),
            ))
        }
        #[cfg(windows)]
        {
            Ok(Self::custom(
                Self::default_for_current_user().address.replace(
                    "org.keepassxc.KeePassXC.BrowserServer_",
                    "org.rustpass.browser_",
                ),
            ))
        }
    }

    /// Default KeePassXC-Browser compatible endpoint for the current OS user.
    #[must_use]
    pub fn default_for_current_user() -> Self {
        #[cfg(windows)]
        {
            let raw_user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
            let clean_user: String = raw_user
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .collect();
            let user = if clean_user.is_empty() {
                "user"
            } else {
                &clean_user
            };
            Self {
                address: format!(r"\\.\pipe\org.keepassxc.KeePassXC.BrowserServer_{user}"),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let base = std::env::var_os("TMPDIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            Self {
                address: base
                    .join("org.keepassxc.KeePassXC.BrowserServer")
                    .display()
                    .to_string(),
            }
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let base = dirs::runtime_dir().unwrap_or_else(std::env::temp_dir);
            Self {
                address: base
                    .join("org.keepassxc.KeePassXC.BrowserServer")
                    .display()
                    .to_string(),
            }
        }
    }

    /// Creates a custom endpoint (primarily for isolated integration tests).
    #[must_use]
    pub fn custom(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
        }
    }
}

/// Error returned when binding the GUI IPC server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcBindError {
    /// Another process (e.g. KeePassXC or another RustPass instance) already owns the endpoint.
    AlreadyInUse,
    /// Underlying OS error while creating the pipe or socket.
    Os(String),
}

impl std::fmt::Display for IpcBindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyInUse => f.write_str(
                "browser IPC endpoint is already in use (is KeePassXC or another RustPass instance running?)",
            ),
            Self::Os(msg) => f.write_str(msg),
        }
    }
}

/// Reads a single UTF-8 JSON object from `reader`, bounded to [`MAX_NATIVE_MESSAGE_BYTES`].
///
/// Returns `Ok(None)` on clean EOF before the start of a JSON object.
pub fn read_ipc_json<R: Read>(reader: &mut R) -> Result<Option<Value>> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut started = false;

    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if !started {
                    return Ok(None);
                }
                return Err(RustPassError::CorruptedFormat(
                    "Unexpected EOF inside IPC JSON message".to_string(),
                ));
            }
            Ok(_) => {
                let b = byte[0];
                if !started {
                    if b.is_ascii_whitespace() {
                        continue;
                    }
                    if b != b'{' {
                        return Err(RustPassError::CorruptedFormat(
                            "IPC message must be a JSON object starting with '{'".to_string(),
                        ));
                    }
                    started = true;
                    depth = 1;
                    buf.push(b);
                    continue;
                }

                if buf.len() >= MAX_NATIVE_MESSAGE_BYTES {
                    return Err(RustPassError::CorruptedFormat(
                        "IPC JSON message exceeds maximum allowed size".to_string(),
                    ));
                }
                buf.push(b);

                if in_string {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                } else {
                    match b {
                        b'"' => in_string = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                let val: Value = serde_json::from_slice(&buf).map_err(|e| {
                                    RustPassError::CorruptedFormat(format!(
                                        "Invalid IPC JSON payload: {e}"
                                    ))
                                })?;
                                return Ok(Some(val));
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                if !started {
                    return Ok(None);
                }
                return Err(RustPassError::Io(e));
            }
            Err(e) => return Err(RustPassError::Io(e)),
        }
    }
}

/// Serializes `value` as compact UTF-8 JSON and writes it to `writer`.
pub fn write_ipc_json<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    let encoded = serde_json::to_vec(value)
        .map_err(|e| RustPassError::CorruptedFormat(format!("IPC JSON serialize error: {e}")))?;
    if encoded.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(RustPassError::InvalidArgument(
            "IPC JSON response exceeds maximum allowed size".to_string(),
        ));
    }
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

/// Platform stream connected over local IPC (implements `Read + Write`).
pub struct IpcStream {
    #[cfg(windows)]
    inner: std::fs::File,
    #[cfg(unix)]
    inner: std::os::unix::net::UnixStream,
}

impl IpcStream {
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            inner: self.inner.try_clone()?,
        })
    }

    pub(crate) fn disconnect_server(&self) {
        #[cfg(unix)]
        let _ = self.inner.shutdown(std::net::Shutdown::Both);
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            // SAFETY: this live handle is a clone of the server pipe instance.
            unsafe {
                windows_sys::Win32::System::Pipes::DisconnectNamedPipe(
                    self.inner.as_raw_handle() as _
                );
            }
        }
    }

    /// Connects as a client (`rustpass-proxy`) to `endpoint`.
    pub fn connect(endpoint: &IpcEndpoint) -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&endpoint.address)?;
            Ok(Self { inner: file })
        }
        #[cfg(unix)]
        {
            let stream = std::os::unix::net::UnixStream::connect(&endpoint.address)?;
            Ok(Self { inner: stream })
        }
    }
}

impl Read for IpcStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for IpcStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Running local IPC server accepting connections in a background thread.
///
/// Shuts down cleanly on [`Drop`].
pub struct IpcServer {
    endpoint: IpcEndpoint,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl IpcServer {
    /// Starts listening on `endpoint` and spawns a worker thread for each incoming connection,
    /// calling `on_client(stream)`.
    pub fn start<F>(endpoint: IpcEndpoint, on_client: F) -> std::result::Result<Self, IpcBindError>
    where
        F: Fn(IpcStream) + Send + Sync + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(on_client);
        let thread = start_server_platform(&endpoint, Arc::clone(&stop), handler)?;
        Ok(Self {
            endpoint,
            stop,
            thread: Some(thread),
        })
    }

    /// Returns the bound endpoint address.
    #[must_use]
    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock the accept/ConnectNamedPipe call by making one short local connection.
        let _ = IpcStream::connect(&self.endpoint);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.endpoint.address);
        }
    }
}

// ---------------------------------------------------------------------------
// Windows Named Pipe Server
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn create_owner_only_pipe(
    name_wide: &[u16],
    first_instance: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, GetLastError, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    // Owner-only DACL: grants full access strictly to the current user (owner) and denies others.
    let sddl: Vec<u16> = "D:(A;;GA;;;OW)\0".encode_utf16().collect();
    let mut sd_ptr = std::ptr::null_mut();
    // SAFETY: sddl is NUL-terminated; SDDL_REVISION_1 = 1.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };

    let open_mode = PIPE_ACCESS_DUPLEX
        | if first_instance {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

    // SAFETY: `name_wide` is NUL-terminated and `sa` points to a valid security descriptor.
    let handle = unsafe {
        CreateNamedPipeW(
            name_wide.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            65_536,
            65_536,
            0,
            &sa,
        )
    };
    // SAFETY: `sd_ptr` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(sd_ptr);
    }

    if handle == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED && first_instance {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "named pipe already in use",
            ));
        }
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }

    // SAFETY: `handle` is a newly created valid pipe handle owned exclusively by this File.
    Ok(unsafe { std::fs::File::from_raw_handle(handle as _) })
}

#[cfg(windows)]
fn start_server_platform<F>(
    endpoint: &IpcEndpoint,
    stop: Arc<AtomicBool>,
    handler: Arc<F>,
) -> std::result::Result<std::thread::JoinHandle<()>, IpcBindError>
where
    F: Fn(IpcStream) + Send + Sync + 'static,
{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_PIPE_CONNECTED, GetLastError};
    use windows_sys::Win32::System::Pipes::ConnectNamedPipe;

    let name_wide: Vec<u16> = endpoint
        .address
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // Create the first pipe instance synchronously so `AlreadyInUse` is reported immediately.
    let first_pipe = create_owner_only_pipe(&name_wide, true).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            IpcBindError::AlreadyInUse
        } else {
            IpcBindError::Os(e.to_string())
        }
    })?;

    std::thread::Builder::new()
        .name("rustpass-browser-ipc".to_string())
        .spawn(move || {
            let mut next_pipe = Some(first_pipe);
            while !stop.load(Ordering::SeqCst) {
                let pipe = match next_pipe.take() {
                    Some(p) => p,
                    None => match create_owner_only_pipe(&name_wide, false) {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                // SAFETY: `pipe` is a valid server-side named pipe handle.
                let connected = unsafe {
                    let ok = ConnectNamedPipe(pipe.as_raw_handle() as _, std::ptr::null_mut());
                    ok != 0 || GetLastError() == ERROR_PIPE_CONNECTED
                };
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if !connected {
                    continue;
                }
                let handler = Arc::clone(&handler);
                let _ = std::thread::Builder::new()
                    .name("rustpass-browser-client".to_string())
                    .spawn(move || handler(IpcStream { inner: pipe }));
            }
        })
        .map_err(|e| IpcBindError::Os(e.to_string()))
}

// ---------------------------------------------------------------------------
// Unix Domain Socket Server (Linux + macOS)
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn start_server_platform<F>(
    endpoint: &IpcEndpoint,
    stop: Arc<AtomicBool>,
    handler: Arc<F>,
) -> std::result::Result<std::thread::JoinHandle<()>, IpcBindError>
where
    F: Fn(IpcStream) + Send + Sync + 'static,
{
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    let sock_path = Path::new(&endpoint.address);
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| IpcBindError::Os(e.to_string()))?;
    }

    if sock_path.exists() {
        match UnixStream::connect(sock_path) {
            Ok(_) => return Err(IpcBindError::AlreadyInUse),
            Err(_) => {
                let _ = std::fs::remove_file(sock_path);
            }
        }
    }

    let listener = UnixListener::bind(sock_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            IpcBindError::AlreadyInUse
        } else {
            IpcBindError::Os(e.to_string())
        }
    })?;
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600));

    std::thread::Builder::new()
        .name("rustpass-browser-ipc".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let handler = Arc::clone(&handler);
                    let _ = std::thread::Builder::new()
                        .name("rustpass-browser-client".to_string())
                        .spawn(move || handler(IpcStream { inner: stream }));
                }
            }
        })
        .map_err(|e| IpcBindError::Os(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[cfg(unix)]
    #[test]
    fn firefox_test_sockets_fit_darwin_even_with_long_tmpdir() {
        let id = uuid::Uuid::new_v4().simple().to_string();
        for dir in [
            "/private/var/folders/xy/012345678901234567890123456789/T",
            &"/ab".repeat(50),
            &"/é".repeat(30),
        ] {
            let ep = IpcEndpoint::test_socket_in(std::path::Path::new(dir), &id);
            assert!(ep.address.len() < 104);
            assert!(ep.address.ends_with(&id));
            std::os::unix::net::SocketAddr::from_pathname(&ep.address).unwrap();
        }
        assert_ne!(IpcEndpoint::for_test(), IpcEndpoint::for_test());
    }

    #[test]
    fn ipc_json_framing_handles_back_to_back_nested_objects_and_escapes() {
        let m1 = json!({ "action": "ping", "nested": { "braces": "a}b{\"c" } });
        let m2 = json!({ "action": "get-logins", "url": "https://example.com" });
        let mut wire = Vec::new();
        write_ipc_json(&mut wire, &m1).unwrap();
        write_ipc_json(&mut wire, &m2).unwrap();

        let mut cursor = Cursor::new(wire);
        assert_eq!(read_ipc_json(&mut cursor).unwrap(), Some(m1));
        assert_eq!(read_ipc_json(&mut cursor).unwrap(), Some(m2));
        assert_eq!(read_ipc_json(&mut cursor).unwrap(), None);
    }

    #[test]
    fn ipc_server_roundtrip_and_already_in_use_detection() {
        let ep = IpcEndpoint::for_test();
        let server = IpcServer::start(ep.clone(), |mut stream| {
            while let Ok(Some(req)) = read_ipc_json(&mut stream) {
                let resp = json!({ "echo": req["msg"], "ok": true });
                if write_ipc_json(&mut stream, &resp).is_err() {
                    break;
                }
            }
        })
        .expect("start server");

        // Second server on the same endpoint must report AlreadyInUse.
        assert!(matches!(
            IpcServer::start(ep.clone(), |_| {}),
            Err(IpcBindError::AlreadyInUse)
        ));

        let mut client = IpcStream::connect(&ep).expect("connect client");
        write_ipc_json(&mut client, &json!({ "msg": "hello-ipc" })).expect("write");
        let reply = read_ipc_json(&mut client).expect("read").expect("value");
        assert_eq!(reply["echo"], "hello-ipc");
        assert_eq!(reply["ok"], true);
        drop(client);
        drop(server);
    }
}
