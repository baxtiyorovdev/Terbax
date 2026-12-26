//! End-to-end SFTP tests against an in-process `russh` SSH server that exposes a
//! sandboxed `russh-sftp` subsystem backed by a temporary directory.
//!
//! The server can be told to deny access to path prefixes, throttle data packets, refuse
//! the `sftp` subsystem, toggle `posix-rename@openssh.com`, and drop the SSH transport
//! after a number of bytes to simulate interrupted transfers.

use crypto::SecretBytes;
use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status,
    StatusCode, Version,
};
use sftp_core::{
    EntryKind, FileCategory, OverwritePolicy, RemotePath, SftpConfig, SftpError, SftpManager,
    TransferProgress, TransferState, download_file, list_local_dir, safe_local_child,
};
use ssh_core::{
    AuthCredentials, CompressionPreference, ConnectionConfig, HostKeyDecision,
    HostKeyPromptHandler, HostKeySecurityWarning, HostKeyVerificationRequest, HostKeyVerifier,
    SharedRuntime, SshConnectionManager, SshSession,
};
use ssh_keys::generate_ed25519_keypair;
use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use storage::InMemoryKnownHostsRepository;
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const PASSWORD: &str = "sftp-password-7";
const HOME: &str = "/home/alice";

// ---------------------------------------------------------------------------
// Sandboxed SFTP server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Behavior {
    /// Every access (including reads and listings) under these prefixes is denied.
    denied_prefixes: Vec<String>,
    /// Mutations (create, write, delete, rename, chmod) under these prefixes are denied.
    read_only_prefixes: Vec<String>,
    /// Artificial delay applied to every READ/WRITE packet.
    throttle: Option<Duration>,
    /// Drop the SSH transport once this many bytes have been written in total.
    disconnect_after_write_bytes: Option<u64>,
    /// Drop the SSH transport once this many bytes have been read in total.
    disconnect_after_read_bytes: Option<u64>,
    /// Advertise and implement `posix-rename@openssh.com`.
    posix_rename: bool,
    /// Refuse the `sftp` subsystem request.
    refuse_sftp: bool,
}

#[derive(Debug)]
struct Shared {
    root: PathBuf,
    behavior: StdMutex<Behavior>,
    ssh_connections: AtomicUsize,
    sftp_channels: AtomicUsize,
    bytes_written: AtomicU64,
    bytes_read: AtomicU64,
}

impl Shared {
    fn behavior(&self) -> Behavior {
        self.behavior.lock().unwrap().clone()
    }

    fn set_behavior(&self, f: impl FnOnce(&mut Behavior)) {
        f(&mut self.behavior.lock().unwrap());
    }

    /// Host path for a remote path (test-only helper).
    fn host(&self, remote: &str) -> PathBuf {
        let mut out = self.root.clone();
        for c in remote.split('/').filter(|c| !c.is_empty()) {
            out.push(c);
        }
        out
    }
}

#[derive(Clone)]
struct ServerState {
    shared: Arc<Shared>,
}

struct SshHandler {
    shared: Arc<Shared>,
    channels: Arc<AsyncMutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for ServerState {
    type Handler = SshHandler;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self::Handler {
        self.shared.ssh_connections.fetch_add(1, Ordering::SeqCst);
        SshHandler {
            shared: Arc::clone(&self.shared),
            channels: Arc::new(AsyncMutex::new(HashMap::new())),
        }
    }

    fn handle_session_error(&mut self, _error: <Self::Handler as russh::server::Handler>::Error) {}
}

impl russh::server::Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "alice" && password == PASSWORD {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.lock().await.remove(&channel_id);
        match channel {
            Some(channel) if name == "sftp" && !self.shared.behavior().refuse_sftp => {
                self.shared.sftp_channels.fetch_add(1, Ordering::SeqCst);
                session.channel_success(channel_id)?;
                let handler = SandboxSftp {
                    shared: Arc::clone(&self.shared),
                    ssh: session.handle(),
                    handles: HashMap::new(),
                    next_handle: 1,
                };
                russh_sftp::server::run(channel.into_stream(), handler).await;
            }
            _ => session.channel_failure(channel_id)?,
        }
        Ok(())
    }
}

enum OpenHandle {
    File(fs::File),
    Dir { entries: Vec<File>, sent: bool },
}

struct SandboxSftp {
    shared: Arc<Shared>,
    ssh: russh::server::Handle,
    handles: HashMap<String, OpenHandle>,
    next_handle: u64,
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_owned(),
        language_tag: "en-US".to_owned(),
    }
}

fn io_status(err: &std::io::Error) -> StatusCode {
    match err.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn under(path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|p| path == p || path.starts_with(&format!("{p}/")))
}

impl SandboxSftp {
    fn map(&self, raw: &str) -> Result<PathBuf, StatusCode> {
        let mut out = self.shared.root.clone();
        for c in raw.split('/') {
            match c {
                "" | "." => {}
                ".." => return Err(StatusCode::PermissionDenied),
                name => out.push(name),
            }
        }
        Ok(out)
    }

    fn check_read(&self, raw: &str) -> Result<PathBuf, StatusCode> {
        if under(raw, &self.shared.behavior().denied_prefixes) {
            return Err(StatusCode::PermissionDenied);
        }
        self.map(raw)
    }

    fn check_write(&self, raw: &str) -> Result<PathBuf, StatusCode> {
        let b = self.shared.behavior();
        if under(raw, &b.denied_prefixes) || under(raw, &b.read_only_prefixes) {
            return Err(StatusCode::PermissionDenied);
        }
        self.map(raw)
    }

    fn new_handle(&mut self, h: OpenHandle) -> String {
        let id = format!("h{}", self.next_handle);
        self.next_handle += 1;
        self.handles.insert(id.clone(), h);
        id
    }

    async fn throttle(&self) {
        if let Some(delay) = self.shared.behavior().throttle {
            sleep(delay).await;
        }
    }

    async fn drop_transport(&self) {
        let _ = self
            .ssh
            .disconnect(
                russh::Disconnect::ByApplication,
                "simulated link failure".into(),
                "en".into(),
            )
            .await;
    }
}

impl russh_sftp::server::Handler for SandboxSftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut version = Version::new();
        if self.shared.behavior().posix_rename {
            version
                .extensions
                .insert("posix-rename@openssh.com".to_owned(), "1".to_owned());
        }
        Ok(version)
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let path = if path.is_empty() || path == "." {
            HOME.to_owned()
        } else {
            path
        };
        let mapped = self.check_read(&path)?;
        let real = fs::canonicalize(&mapped).map_err(|e| io_status(&e))?;
        let root = fs::canonicalize(&self.shared.root).map_err(|e| io_status(&e))?;
        let rel = real
            .strip_prefix(&root)
            .map_err(|_| StatusCode::PermissionDenied)?;
        let mut out = String::new();
        for c in rel.components() {
            out.push('/');
            out.push_str(&c.as_os_str().to_string_lossy());
        }
        if out.is_empty() {
            out.push('/');
        }
        Ok(Name {
            id,
            files: vec![File::dummy(out)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let p = self.check_read(&path)?;
        let meta = fs::metadata(p).map_err(|e| io_status(&e))?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let p = self.check_read(&path)?;
        let meta = fs::symlink_metadata(p).map_err(|e| io_status(&e))?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.handles.get(&key) {
            Some(OpenHandle::File(f)) => Ok(Attrs {
                id,
                attrs: FileAttributes::from(&f.metadata().map_err(|e| io_status(&e))?),
            }),
            _ => Err(StatusCode::Failure),
        }
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let p = self.check_write(&path)?;
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p, fs::Permissions::from_mode(mode & 0o7777))
                .map_err(|e| io_status(&e))?;
        }
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let p = self.check_read(&path)?;
        let mut entries = vec![
            File::new(".", FileAttributes::dummy()),
            File::new("..", FileAttributes::dummy()),
        ];
        for item in fs::read_dir(&p).map_err(|e| io_status(&e))? {
            let item = item.map_err(|e| io_status(&e))?;
            let meta = fs::symlink_metadata(item.path()).map_err(|e| io_status(&e))?;
            entries.push(File::new(
                item.file_name().to_string_lossy().into_owned(),
                FileAttributes::from(&meta),
            ));
        }
        let handle = self.new_handle(OpenHandle::Dir {
            entries,
            sent: false,
        });
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        match self.handles.get_mut(&key) {
            Some(OpenHandle::Dir { entries, sent }) => {
                if *sent {
                    Err(StatusCode::Eof)
                } else {
                    *sent = true;
                    Ok(Name {
                        id,
                        files: std::mem::take(entries),
                    })
                }
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let writing = pflags.intersects(
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::APPEND,
        );
        let p = if writing {
            self.check_write(&filename)?
        } else {
            self.check_read(&filename)?
        };
        let mut opts = fs::OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ))
            .write(pflags.contains(OpenFlags::WRITE))
            .append(pflags.contains(OpenFlags::APPEND))
            .truncate(pflags.contains(OpenFlags::TRUNCATE));
        if pflags.contains(OpenFlags::CREATE) {
            if pflags.contains(OpenFlags::EXCLUDE) {
                opts.create_new(true);
            } else {
                opts.create(true);
            }
        }
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(attrs.permissions.unwrap_or(0o644) & 0o7777);
        }
        let file = opts.open(&p).map_err(|e| io_status(&e))?;
        if file.metadata().map_err(|e| io_status(&e))?.is_dir() {
            return Err(StatusCode::Failure);
        }
        let handle = self.new_handle(OpenHandle::File(file));
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        self.throttle().await;
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(OpenHandle::File(file)) = self.handles.get_mut(&key) else {
            return Err(StatusCode::Failure);
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| io_status(&e))?;
        let mut buf = vec![0u8; len.min(256 * 1024) as usize];
        let n = file.read(&mut buf).map_err(|e| io_status(&e))?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        let total = self.shared.bytes_read.fetch_add(n as u64, Ordering::SeqCst) + n as u64;
        if self
            .shared
            .behavior()
            .disconnect_after_read_bytes
            .is_some_and(|limit| total >= limit)
        {
            self.drop_transport().await;
            return Err(StatusCode::ConnectionLost);
        }
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        self.throttle().await;
        let total = self
            .shared
            .bytes_written
            .fetch_add(data.len() as u64, Ordering::SeqCst)
            + data.len() as u64;
        if self
            .shared
            .behavior()
            .disconnect_after_write_bytes
            .is_some_and(|limit| total >= limit)
        {
            self.drop_transport().await;
            return Err(StatusCode::ConnectionLost);
        }
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let Some(OpenHandle::File(file)) = self.handles.get_mut(&key) else {
            return Err(StatusCode::Failure);
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| io_status(&e))?;
        file.write_all(&data).map_err(|e| io_status(&e))?;
        Ok(ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        self.handles.remove(&key);
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let p = self.check_write(&path)?;
        fs::create_dir(p).map_err(|e| io_status(&e))?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let p = self.check_write(&path)?;
        fs::remove_dir(p).map_err(|e| io_status(&e))?;
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let p = self.check_write(&filename)?;
        let meta = fs::symlink_metadata(&p).map_err(|e| io_status(&e))?;
        if meta.is_dir() {
            return Err(StatusCode::Failure);
        }
        fs::remove_file(p).map_err(|e| io_status(&e))?;
        Ok(ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let from = self.check_write(&oldpath)?;
        let to = self.check_write(&newpath)?;
        // OpenSSH semantics: plain SSH_FXP_RENAME never replaces an existing target.
        if fs::symlink_metadata(&to).is_ok() {
            return Err(StatusCode::Failure);
        }
        fs::rename(from, to).map_err(|e| io_status(&e))?;
        Ok(ok_status(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request != "posix-rename@openssh.com" || !self.shared.behavior().posix_rename {
            return Err(StatusCode::OpUnsupported);
        }
        let mut cursor = data.as_slice();
        let mut take_string = || -> Result<String, StatusCode> {
            if cursor.len() < 4 {
                return Err(StatusCode::BadMessage);
            }
            let len = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
            if cursor.len() < 4 + len {
                return Err(StatusCode::BadMessage);
            }
            let s = String::from_utf8_lossy(&cursor[4..4 + len]).into_owned();
            cursor = &cursor[4 + len..];
            Ok(s)
        };
        let old = take_string()?;
        let new = take_string()?;
        let from = self.check_write(&old)?;
        let to = self.check_write(&new)?;
        fs::rename(from, to).map_err(|e| io_status(&e))?;
        Ok(Packet::Status(ok_status(id)))
    }
}

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

struct TestServer {
    addr: SocketAddr,
    shared: Arc<Shared>,
    _root: tempfile::TempDir,
    shutdown: Option<russh::server::RunningServerHandle>,
    task: Option<JoinHandle<()>>,
}

impl TestServer {
    async fn start() -> Self {
        Self::start_with(russh::Preferred::default()).await
    }

    async fn start_with(preferred: russh::Preferred) -> Self {
        let root = tempfile::tempdir().expect("server root");
        fs::create_dir_all(root.path().join("home/alice")).unwrap();
        fs::create_dir_all(root.path().join("srv")).unwrap();
        let shared = Arc::new(Shared {
            root: root.path().to_path_buf(),
            behavior: StdMutex::new(Behavior {
                posix_rename: true,
                ..Behavior::default()
            }),
            ssh_connections: AtomicUsize::new(0),
            sftp_channels: AtomicUsize::new(0),
            bytes_written: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        });

        let generated = generate_ed25519_keypair("sftp-test-server", None).unwrap();
        let host_key: PrivateKey =
            russh::keys::decode_secret_key(generated.stored_pem.as_str().unwrap(), None).unwrap();
        let config = Arc::new(russh::server::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            methods: MethodSet::from(&[MethodKind::Password][..]),
            keys: vec![host_key],
            preferred,
            ..russh::server::Config::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = ServerState {
            shared: Arc::clone(&shared),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let running = server.run_on_socket(config, &listener);
            let _ = tx.send(running.handle());
            let _ = running.await;
        });
        let shutdown = rx.await.unwrap();
        Self {
            addr,
            shared,
            _root: root,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }

    fn host(&self, remote: &str) -> PathBuf {
        self.shared.host(remote)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(h) = self.shutdown.take() {
            h.shutdown("test done".to_owned());
        }
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

#[derive(Debug)]
struct TrustAll;

impl HostKeyPromptHandler for TrustAll {
    fn verify_unknown_host(
        &self,
        _request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        Box::pin(async { HostKeyDecision::TrustOnce })
    }

    fn notify_changed_host_key(&self, _warning: HostKeySecurityWarning) {}
}

struct Fixture {
    server: TestServer,
    ssh: SshConnectionManager,
    session: Arc<SshSession>,
    sftp: Arc<SftpManager>,
}

async fn fixture_with(config: SftpConfig) -> Fixture {
    let server = TestServer::start().await;
    fixture_on(server, config, CompressionPreference::Disabled).await
}

/// Fixture whose server accepts nothing but `algorithm`, so connecting at all proves
/// that the session negotiated it.
async fn compressed_fixture(algorithm: russh::compression::Name) -> Fixture {
    let server = TestServer::start_with(russh::Preferred {
        compression: vec![algorithm].into(),
        ..russh::Preferred::default()
    })
    .await;
    fixture_on(
        server,
        SftpConfig::default(),
        CompressionPreference::Enabled,
    )
    .await
}

async fn fixture_on(
    server: TestServer,
    config: SftpConfig,
    compression: CompressionPreference,
) -> Fixture {
    let runtime = SharedRuntime::current_or_new().unwrap();
    let ssh = SshConnectionManager::with_runtime(
        runtime.clone(),
        Arc::new(HostKeyVerifier::new(
            Arc::new(InMemoryKnownHostsRepository::new()),
            Arc::new(TrustAll),
        )),
        None,
    );
    let session = ssh
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", server.addr.port(), "alice")
                .with_compression(compression),
            AuthCredentials::Password(SecretBytes::from_string(PASSWORD.to_owned())),
        )
        .await
        .expect("SSH connect");
    let sftp = Arc::new(SftpManager::new(runtime, config));
    Fixture {
        server,
        ssh,
        session,
        sftp,
    }
}

async fn fixture() -> Fixture {
    fixture_with(SftpConfig::default()).await
}

fn rp(s: &str) -> RemotePath {
    RemotePath::parse(s).unwrap()
}

/// Deterministic pseudo-random payload (xorshift) so corruption is detectable.
fn payload(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn has_temp_files(dir: &Path) -> bool {
    names_in(dir).iter().any(|n| n.contains(".terbax-"))
}

async fn wait_for(mut cond: impl FnMut() -> bool) {
    timeout(Duration::from_secs(10), async {
        while !cond() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition reached in time");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directory_listing_metadata_navigation_and_session_reuse() {
    let f = fixture().await;
    let home = f.server.host(HOME);
    fs::create_dir(home.join("docs")).unwrap();
    fs::write(home.join("docs/inner.md"), b"# hi").unwrap();
    fs::write(home.join("notes.txt"), b"hello world").unwrap();
    set_mode(&home.join("notes.txt"), 0o640);
    fs::write(home.join("run.sh"), b"#!/bin/sh\n").unwrap();
    set_mode(&home.join("run.sh"), 0o755);
    std::os::unix::fs::symlink(home.join("docs"), home.join("link_to_docs")).unwrap();
    std::os::unix::fs::symlink(home.join("missing"), home.join("dangling")).unwrap();

    let client = f.sftp.client(&f.session).await.expect("open SFTP");
    let home_path = client.home_dir().await.unwrap();
    assert_eq!(home_path.as_str(), HOME);

    let entries = client.list_dir(&home_path).await.unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["docs", "link_to_docs", "dangling", "notes.txt", "run.sh"]
    );

    let notes = entries.iter().find(|e| e.name == "notes.txt").unwrap();
    assert_eq!(notes.kind, EntryKind::File);
    assert_eq!(notes.size, Some(11));
    assert_eq!(notes.permissions_string(), "-rw-r-----");
    assert!(notes.modified.is_some_and(|t| t > 0));
    assert_eq!(notes.category(), FileCategory::Text);
    assert_eq!(notes.path.as_str(), "/home/alice/notes.txt");

    let run = entries.iter().find(|e| e.name == "run.sh").unwrap();
    assert_eq!(run.permissions_string(), "-rwxr-xr-x");
    assert_eq!(run.category(), FileCategory::Code);

    let link = entries.iter().find(|e| e.name == "link_to_docs").unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.link_target_kind, Some(EntryKind::Directory));
    assert!(link.is_navigable_dir());
    let dangling = entries.iter().find(|e| e.name == "dangling").unwrap();
    assert_eq!(dangling.kind, EntryKind::Symlink);
    assert_eq!(dangling.link_target_kind, None);
    assert!(!dangling.is_navigable_dir());

    // Navigating through a symlink lands on (and displays) the real directory.
    let real = client.resolve_directory(&link.path).await.unwrap();
    assert_eq!(real.as_str(), "/home/alice/docs");
    let inner = client.list_dir(&real).await.unwrap();
    assert_eq!(inner.len(), 1);
    assert_eq!(inner[0].name, "inner.md");

    // Hierarchy navigation: parent and breadcrumbs.
    let parent = real.parent().unwrap();
    assert_eq!(parent, home_path);
    let crumbs: Vec<_> = real.breadcrumbs().into_iter().map(|c| c.label).collect();
    assert_eq!(crumbs, ["/", "home", "alice", "docs"]);
    let root_listing = client.list_dir(&RemotePath::root()).await.unwrap();
    let root_names: Vec<_> = root_listing.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(root_names, ["home", "srv"]);
    assert!(matches!(
        client.resolve_directory(&notes.path).await,
        Err(SftpError::NotADirectory(_))
    ));

    // Reuse: the same SSH session and the same SFTP channel serve every operation.
    let again = f.sftp.client(&f.session).await.unwrap();
    assert!(Arc::ptr_eq(&client, &again));
    assert_eq!(f.sftp.channels_opened(), 1);
    assert_eq!(f.server.shared.sftp_channels.load(Ordering::SeqCst), 1);
    assert_eq!(f.server.shared.ssh_connections.load(Ordering::SeqCst), 1);
    // The SSH session stays usable for other channels alongside SFTP.
    assert!(f.session.is_connected());

    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_rename_delete_and_permissions() {
    let f = fixture().await;
    let home = f.server.host(HOME);
    let client = f.sftp.client(&f.session).await.unwrap();
    let home_path = rp(HOME);
    fs::write(home.join("a.txt"), b"A").unwrap();
    fs::write(home.join("b.txt"), b"B").unwrap();

    // Create directories (never replacing existing entries).
    let build = client.create_dir(&home_path, "build").await.unwrap();
    assert_eq!(build.as_str(), "/home/alice/build");
    assert!(home.join("build").is_dir());
    assert!(matches!(
        client.create_dir(&home_path, "build").await,
        Err(SftpError::AlreadyExists(_))
    ));
    assert!(matches!(
        client.create_dir(&home_path, "a.txt").await,
        Err(SftpError::AlreadyExists(_))
    ));

    // Rename within the same directory; refuses to clobber.
    let renamed = client
        .rename_entry(&home_path.join("a.txt").unwrap(), "a-renamed.txt")
        .await
        .unwrap();
    assert_eq!(renamed.as_str(), "/home/alice/a-renamed.txt");
    assert_eq!(fs::read(home.join("a-renamed.txt")).unwrap(), b"A");
    assert!(matches!(
        client.rename_entry(&renamed, "b.txt").await,
        Err(SftpError::AlreadyExists(_))
    ));
    assert_eq!(fs::read(home.join("b.txt")).unwrap(), b"B");
    assert!(matches!(
        client
            .rename_entry(&home_path.join("nope").unwrap(), "x")
            .await,
        Err(SftpError::NotFound(_))
    ));
    assert!(matches!(
        client
            .move_entry(&build, &build.join("inside").unwrap())
            .await,
        Err(SftpError::InvalidPath(_))
    ));

    // Permissions.
    client.set_permissions(&renamed, 0o600).await.unwrap();
    assert_eq!(mode_of(&home.join("a-renamed.txt")), 0o600);
    let entry = client.lstat(&renamed).await.unwrap();
    assert_eq!(entry.permissions_string(), "-rw-------");
    std::os::unix::fs::symlink(home.join("b.txt"), home.join("b-link")).unwrap();
    assert!(matches!(
        client
            .set_permissions(&home_path.join("b-link").unwrap(), 0o777)
            .await,
        Err(SftpError::SymlinkRefused(_))
    ));
    assert_ne!(mode_of(&home.join("b.txt")), 0o777);

    // Delete a file and an empty directory.
    client.remove(&renamed, false).await.unwrap();
    assert!(!home.join("a-renamed.txt").exists());
    let summary = client.remove(&build, false).await.unwrap();
    assert_eq!(summary.dirs_removed, 1);

    // Non-empty directory requires recursive deletion; symlinks inside are never followed.
    fs::create_dir_all(home.join("tree/nested/deeper")).unwrap();
    fs::write(home.join("tree/one"), b"1").unwrap();
    fs::write(home.join("tree/nested/two"), b"2").unwrap();
    fs::create_dir(f.server.host("/srv/precious")).unwrap();
    fs::write(f.server.host("/srv/precious/keep.txt"), b"keep").unwrap();
    std::os::unix::fs::symlink(
        f.server.host("/srv/precious"),
        home.join("tree/nested/escape"),
    )
    .unwrap();
    let tree = home_path.join("tree").unwrap();
    assert!(client.remove(&tree, false).await.is_err());
    assert!(home.join("tree/one").exists());
    let summary = client.remove(&tree, true).await.unwrap();
    assert_eq!(summary.files_removed, 3); // one, two, escape (the link itself)
    assert_eq!(summary.dirs_removed, 3); // tree, nested, deeper
    assert!(!home.join("tree").exists());
    assert_eq!(
        fs::read(f.server.host("/srv/precious/keep.txt")).unwrap(),
        b"keep"
    );

    // Deleting a symlink removes only the link.
    client
        .remove(&home_path.join("b-link").unwrap(), true)
        .await
        .unwrap();
    assert!(home.join("b.txt").exists());

    // Root deletion is always refused.
    assert!(matches!(
        client.remove(&RemotePath::root(), true).await,
        Err(SftpError::InvalidPath(_))
    ));
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recursive_delete_limits_are_checked_before_deleting() {
    let f = fixture_with(SftpConfig {
        max_recursive_entries: 5,
        ..SftpConfig::default()
    })
    .await;
    let home = f.server.host(HOME);
    fs::create_dir(home.join("big")).unwrap();
    for i in 0..10 {
        fs::write(home.join(format!("big/f{i}")), b"x").unwrap();
    }
    let client = f.sftp.client(&f.session).await.unwrap();
    assert!(matches!(
        client.remove(&rp("/home/alice/big"), true).await,
        Err(SftpError::LimitExceeded(_))
    ));
    assert_eq!(names_in(&home.join("big")).len(), 10, "nothing deleted");
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_and_download_large_files_stream_with_progress() {
    let f = fixture_with(SftpConfig {
        chunk_size: 32 * 1024,
        ..SftpConfig::default()
    })
    .await;
    let local = tempfile::tempdir().unwrap();
    let size = 12 * 1024 * 1024 + 123; // not a multiple of the chunk size
    let data = payload(size, 42);
    let src = local.path().join("big.bin");
    fs::write(&src, &data).unwrap();

    let notifications = Arc::new(StdMutex::new(Vec::<TransferProgress>::new()));
    let sink = Arc::clone(&notifications);
    let handle = f.sftp.start_upload(
        Arc::clone(&f.session),
        src.clone(),
        rp("/home/alice/big.bin"),
        OverwritePolicy::Fail,
        Some(Arc::new(move |p: &TransferProgress| {
            sink.lock().unwrap().push(p.clone());
        })),
    );
    let id = handle.id();
    let sent = handle.wait().await.expect("upload succeeds");
    assert_eq!(sent, size as u64);
    let remote_file = f.server.host("/home/alice/big.bin");
    assert_eq!(fs::read(&remote_file).unwrap(), data);
    assert!(!has_temp_files(&f.server.host(HOME)));

    let seen = notifications.lock().unwrap().clone();
    assert!(seen.len() >= 3, "progress was reported incrementally");
    assert!(seen.iter().any(|p| p.state == TransferState::Running
        && p.bytes_transferred > 0
        && p.bytes_transferred < size as u64));
    let last = seen.last().unwrap();
    assert_eq!(last.state, TransferState::Completed);
    assert_eq!(last.bytes_transferred, size as u64);
    assert_eq!(last.total_bytes, Some(size as u64));
    assert_eq!(last.fraction(), Some(1.0));
    let listed = f.sftp.transfers();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id);
    assert_eq!(listed[0].state, TransferState::Completed);

    // Download it back into a different local directory.
    let dest_dir = tempfile::tempdir().unwrap();
    let dest = safe_local_child(dest_dir.path(), "big.bin").unwrap();
    let got = f
        .sftp
        .start_download(
            Arc::clone(&f.session),
            rp("/home/alice/big.bin"),
            dest.clone(),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .expect("download succeeds");
    assert_eq!(got, size as u64);
    assert_eq!(fs::read(&dest).unwrap(), data);
    assert_eq!(names_in(dest_dir.path()), ["big.bin"], "no temp files left");

    // Zero-byte files round-trip too.
    let empty = local.path().join("empty.txt");
    fs::write(&empty, b"").unwrap();
    f.sftp
        .start_upload(
            Arc::clone(&f.session),
            empty,
            rp("/home/alice/empty.txt"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap();
    assert_eq!(
        fs::read(f.server.host("/home/alice/empty.txt")).unwrap(),
        b""
    );

    // Local listing used by the local pane.
    let local_entries = list_local_dir(local.path()).unwrap();
    assert!(
        local_entries
            .iter()
            .any(|e| e.name == "big.bin" && e.size == Some(size as u64))
    );

    // Only one SFTP channel (and one SSH connection) served all transfers.
    assert_eq!(f.sftp.channels_opened(), 1);
    assert_eq!(f.server.shared.ssh_connections.load(Ordering::SeqCst), 1);
    f.ssh.disconnect_all().await;
}

/// Compressing random bytes makes them slightly larger. russh 0.55 cut such packets short,
/// which corrupted the zlib stream and dropped the whole SSH session.
async fn incompressible_files_round_trip(algorithm: russh::compression::Name) {
    let f = compressed_fixture(algorithm).await;
    let local = tempfile::tempdir().unwrap();
    // Sizes around the packet boundaries as well as the ~400 KB file from the bug report.
    for (i, size) in [1, 1000, 32 * 1024, 400_000, 3 * 1024 * 1024 + 7]
        .into_iter()
        .enumerate()
    {
        let data = payload(size, 7 + i as u64);
        let name = format!("random-{size}.bin");
        let src = local.path().join(&name);
        fs::write(&src, &data).unwrap();
        let remote = format!("{HOME}/{name}");
        let sent = f
            .sftp
            .start_upload(
                Arc::clone(&f.session),
                src,
                rp(&remote),
                OverwritePolicy::Fail,
                None,
            )
            .wait()
            .await
            .unwrap_or_else(|e| panic!("upload of {size} random bytes failed: {e}"));
        assert_eq!(sent, size as u64);
        assert!(
            fs::read(f.server.host(&remote)).unwrap() == data,
            "{size} uploaded bytes differ"
        );

        let dest = local.path().join(format!("back-{name}"));
        f.sftp
            .start_download(
                Arc::clone(&f.session),
                rp(&remote),
                dest.clone(),
                OverwritePolicy::Fail,
                None,
            )
            .wait()
            .await
            .unwrap_or_else(|e| panic!("download of {size} random bytes failed: {e}"));
        assert!(
            fs::read(&dest).unwrap() == data,
            "{size} downloaded bytes differ"
        );
    }
    assert!(!has_temp_files(&f.server.host(HOME)));
    assert!(f.session.is_connected());
    // The first session survived every transfer.
    assert_eq!(f.server.shared.ssh_connections.load(Ordering::SeqCst), 1);
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incompressible_files_survive_zlib_openssh_compression() {
    incompressible_files_round_trip(russh::compression::ZLIB_LEGACY).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incompressible_files_survive_zlib_compression() {
    incompressible_files_round_trip(russh::compression::ZLIB).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overwrite_requires_explicit_confirmation_and_never_follows_symlinks() {
    let f = fixture().await;
    let home = f.server.host(HOME);
    let local = tempfile::tempdir().unwrap();
    let src = local.path().join("report.txt");
    fs::write(&src, b"new contents").unwrap();
    fs::write(home.join("report.txt"), b"old").unwrap();
    set_mode(&home.join("report.txt"), 0o640);

    let upload = |policy| {
        f.sftp.start_upload(
            Arc::clone(&f.session),
            src.clone(),
            rp("/home/alice/report.txt"),
            policy,
            None,
        )
    };
    let err = upload(OverwritePolicy::Fail).wait().await.unwrap_err();
    assert!(matches!(err, SftpError::AlreadyExists(_)));
    assert_eq!(fs::read(home.join("report.txt")).unwrap(), b"old");
    assert!(!has_temp_files(&home));

    // Confirmed overwrite via atomic posix-rename; permissions of the old file are kept.
    upload(OverwritePolicy::Overwrite).wait().await.unwrap();
    assert_eq!(fs::read(home.join("report.txt")).unwrap(), b"new contents");
    assert_eq!(mode_of(&home.join("report.txt")), 0o640);

    // Fallback path when the server lacks posix-rename.
    f.server.shared.set_behavior(|b| b.posix_rename = false);
    f.sftp.close_session(f.session.id()).await; // reopen so the server re-advertises
    fs::write(&src, b"third").unwrap();
    upload(OverwritePolicy::Overwrite).wait().await.unwrap();
    assert_eq!(fs::read(home.join("report.txt")).unwrap(), b"third");
    assert!(!has_temp_files(&home));
    assert_eq!(f.sftp.channels_opened(), 2);

    // Remote symlink targets and directories are never written through.
    std::os::unix::fs::symlink(f.server.host("/srv"), home.join("srv-link")).unwrap();
    let err = f
        .sftp
        .start_upload(
            Arc::clone(&f.session),
            src.clone(),
            rp("/home/alice/srv-link"),
            OverwritePolicy::Overwrite,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::SymlinkRefused(_)));
    fs::create_dir(home.join("adir")).unwrap();
    let err = f
        .sftp
        .start_upload(
            Arc::clone(&f.session),
            src.clone(),
            rp("/home/alice/adir"),
            OverwritePolicy::Overwrite,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::NotAFile(_)));

    // Downloads: existing local file needs confirmation; local symlinks are refused.
    let dest_dir = tempfile::tempdir().unwrap();
    let dest = dest_dir.path().join("report.txt");
    fs::write(&dest, b"local original").unwrap();
    let download = |policy, target: PathBuf| {
        f.sftp.start_download(
            Arc::clone(&f.session),
            rp("/home/alice/report.txt"),
            target,
            policy,
            None,
        )
    };
    let err = download(OverwritePolicy::Fail, dest.clone())
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::AlreadyExists(_)));
    assert_eq!(fs::read(&dest).unwrap(), b"local original");
    download(OverwritePolicy::Overwrite, dest.clone())
        .wait()
        .await
        .unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"third");

    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, b"do not touch").unwrap();
    let link = dest_dir.path().join("linked.txt");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let err = download(OverwritePolicy::Overwrite, link)
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::SymlinkRefused(_)));
    assert_eq!(fs::read(&victim).unwrap(), b"do not touch");
    assert_eq!(names_in(dest_dir.path()), ["linked.txt", "report.txt"]);

    // Downloading a remote symlink that resolves to a regular file reads the target.
    std::os::unix::fs::symlink(home.join("report.txt"), home.join("report-link")).unwrap();
    let via_link = dest_dir.path().join("via-link.txt");
    f.sftp
        .start_download(
            Arc::clone(&f.session),
            rp("/home/alice/report-link"),
            via_link.clone(),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap();
    assert_eq!(fs::read(&via_link).unwrap(), b"third");
    // ...but a symlink to a directory is not a downloadable file.
    let err = f
        .sftp
        .start_download(
            Arc::clone(&f.session),
            rp("/home/alice/srv-link"),
            dest_dir.path().join("dir.bin"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::NotAFile(_)));
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_transfers_leave_no_partial_files() {
    let f = fixture_with(SftpConfig {
        chunk_size: 16 * 1024,
        max_in_flight_requests: 2,
        ..SftpConfig::default()
    })
    .await;
    f.server
        .shared
        .set_behavior(|b| b.throttle = Some(Duration::from_millis(3)));
    let home = f.server.host(HOME);
    let local = tempfile::tempdir().unwrap();
    let src = local.path().join("slow.bin");
    fs::write(&src, payload(4 * 1024 * 1024, 7)).unwrap();

    // Upload cancellation.
    let handle = f.sftp.start_upload(
        Arc::clone(&f.session),
        src.clone(),
        rp("/home/alice/slow.bin"),
        OverwritePolicy::Fail,
        None,
    );
    let rx = handle.subscribe();
    wait_for(|| rx.borrow().bytes_transferred > 64 * 1024).await;
    assert!(f.sftp.cancel_transfer(handle.id()));
    let id = handle.id();
    assert!(matches!(handle.wait().await, Err(SftpError::Cancelled)));
    assert_eq!(
        f.sftp
            .transfers()
            .iter()
            .find(|t| t.id == id)
            .unwrap()
            .state,
        TransferState::Cancelled
    );
    assert!(!home.join("slow.bin").exists());
    wait_for(|| !has_temp_files(&home)).await;
    assert!(
        !f.sftp.cancel_transfer(id),
        "finished transfers cannot be cancelled"
    );

    // Download cancellation.
    fs::write(home.join("remote.bin"), payload(4 * 1024 * 1024, 9)).unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let handle = f.sftp.start_download(
        Arc::clone(&f.session),
        rp("/home/alice/remote.bin"),
        dest_dir.path().join("remote.bin"),
        OverwritePolicy::Fail,
        None,
    );
    let rx = handle.subscribe();
    wait_for(|| rx.borrow().bytes_transferred > 64 * 1024).await;
    handle.cancel();
    assert!(matches!(handle.wait().await, Err(SftpError::Cancelled)));
    assert!(names_in(dest_dir.path()).is_empty(), "temp file removed");

    // The session and channel remain healthy after cancellations.
    f.server.shared.set_behavior(|b| b.throttle = None);
    let client = f.sftp.client(&f.session).await.unwrap();
    assert!(client.list_dir(&rp(HOME)).await.is_ok());
    assert_eq!(f.sftp.channels_opened(), 1);
    f.sftp.clear_finished_transfers();
    assert!(f.sftp.transfers().is_empty());
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_transfers_fail_cleanly_and_recover_after_reconnect() {
    let f = fixture_with(SftpConfig {
        request_timeout: Duration::from_secs(5),
        ..SftpConfig::default()
    })
    .await;
    let home = f.server.host(HOME);
    let local = tempfile::tempdir().unwrap();
    let data = payload(3 * 1024 * 1024, 11);
    let src = local.path().join("payload.bin");
    fs::write(&src, &data).unwrap();

    // The SSH transport drops after ~1 MiB of uploaded data.
    f.server
        .shared
        .set_behavior(|b| b.disconnect_after_write_bytes = Some(1024 * 1024));
    let err = f
        .sftp
        .start_upload(
            Arc::clone(&f.session),
            src.clone(),
            rp("/home/alice/payload.bin"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(err.is_connection_loss(), "unexpected error {err:?}");
    assert!(
        !home.join("payload.bin").exists(),
        "final file never appears"
    );
    let state = f.sftp.transfers()[0].state.clone();
    assert!(matches!(state, TransferState::Failed(_)));

    // The SSH session reports the lost transport; SFTP refuses to use the dead session.
    wait_for(|| !f.session.is_connected()).await;
    assert!(matches!(
        f.sftp.client(&f.session).await,
        Err(SftpError::SessionUnavailable(_))
    ));

    // After reconnecting the same SSH session, a fresh SFTP channel is opened on the new
    // transport and the retried upload succeeds.
    f.server
        .shared
        .set_behavior(|b| b.disconnect_after_write_bytes = None);
    f.session.reconnect().await.expect("reconnect");
    f.sftp
        .start_upload(
            Arc::clone(&f.session),
            src.clone(),
            rp("/home/alice/payload.bin"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .expect("retry succeeds");
    assert_eq!(fs::read(home.join("payload.bin")).unwrap(), data);
    assert_eq!(f.sftp.channels_opened(), 2);

    // Interrupted download: no partial local file, no leftover temp file.
    f.server.shared.bytes_read.store(0, Ordering::SeqCst);
    f.server
        .shared
        .set_behavior(|b| b.disconnect_after_read_bytes = Some(512 * 1024));
    let dest_dir = tempfile::tempdir().unwrap();
    let dest = dest_dir.path().join("payload.bin");
    let result = download_file(
        &f.sftp.client(&f.session).await.unwrap(),
        &rp("/home/alice/payload.bin"),
        &dest,
        OverwritePolicy::Fail,
        &sftp_core::TransferControl::new(
            TransferProgress::new(
                sftp_core::TransferId(99),
                sftp_core::TransferDirection::Download,
                dest.clone(),
                rp("/home/alice/payload.bin"),
            ),
            None,
            Duration::from_millis(100),
        )
        .0,
    )
    .await;
    assert!(result.is_err());
    assert!(!dest.exists());
    assert!(names_in(dest_dir.path()).is_empty());
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permission_failures_are_reported_without_side_effects() {
    let f = fixture().await;
    fs::create_dir_all(f.server.host("/srv/readonly")).unwrap();
    fs::write(f.server.host("/srv/readonly/existing.txt"), b"ro").unwrap();
    fs::create_dir_all(f.server.host("/srv/secret")).unwrap();
    fs::write(f.server.host("/srv/secret/key.pem"), b"secret").unwrap();
    f.server.shared.set_behavior(|b| {
        b.read_only_prefixes = vec!["/srv/readonly".to_owned()];
        b.denied_prefixes = vec!["/srv/secret".to_owned()];
    });
    let client = f.sftp.client(&f.session).await.unwrap();

    // Read-only directory: listing works, every mutation is denied.
    let ro = rp("/srv/readonly");
    assert_eq!(client.list_dir(&ro).await.unwrap().len(), 1);
    assert!(matches!(
        client.create_dir(&ro, "new").await,
        Err(SftpError::PermissionDenied(_))
    ));
    let existing = ro.join("existing.txt").unwrap();
    assert!(matches!(
        client.rename_entry(&existing, "moved.txt").await,
        Err(SftpError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.remove(&existing, false).await,
        Err(SftpError::PermissionDenied(_))
    ));
    assert!(matches!(
        client.set_permissions(&existing, 0o777).await,
        Err(SftpError::PermissionDenied(_))
    ));
    let local = tempfile::tempdir().unwrap();
    let src = local.path().join("up.txt");
    fs::write(&src, b"data").unwrap();
    let err = f
        .sftp
        .start_upload(
            Arc::clone(&f.session),
            src.clone(),
            ro.join("up.txt").unwrap(),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::PermissionDenied(_)), "{err:?}");
    assert_eq!(names_in(&f.server.host("/srv/readonly")), ["existing.txt"]);

    // Denied directory: listing and downloads are refused.
    assert!(matches!(
        client.list_dir(&rp("/srv/secret")).await,
        Err(SftpError::PermissionDenied(_))
    ));
    let err = f
        .sftp
        .start_download(
            Arc::clone(&f.session),
            rp("/srv/secret/key.pem"),
            local.path().join("key.pem"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::PermissionDenied(_)), "{err:?}");
    assert!(!local.path().join("key.pem").exists());

    // Local failures: missing destination directory and missing upload source.
    let err = f
        .sftp
        .start_download(
            Arc::clone(&f.session),
            rp("/srv/readonly/existing.txt"),
            local.path().join("missing-dir/existing.txt"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::NotFound(_)), "{err:?}");
    let err = f
        .sftp
        .start_upload(
            Arc::clone(&f.session),
            local.path().join("does-not-exist"),
            rp("/home/alice/x"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::NotFound(_)), "{err:?}");

    // Channel remains usable after permission errors.
    assert!(client.list_dir(&rp(HOME)).await.is_ok());
    assert!(!client.is_closed());
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_paths_are_rejected_before_reaching_the_server() {
    let f = fixture().await;
    let client = f.sftp.client(&f.session).await.unwrap();
    let home = rp(HOME);

    for bad in [
        "",
        "..",
        ".",
        "a/b",
        "../../etc/passwd",
        "bad\0name",
        "line\nbreak",
    ] {
        assert!(
            matches!(
                client.create_dir(&home, bad).await,
                Err(SftpError::InvalidPath(_))
            ),
            "{bad:?}"
        );
    }
    assert!(RemotePath::parse("/../etc").is_err());
    assert!(RemotePath::parse("etc/passwd").is_err());
    assert!(home.resolve("../../../root").is_err());
    assert!(matches!(
        client.list_dir(&rp("/home/alice/missing")).await,
        Err(SftpError::NotFound(_))
    ));

    // Local traversal through hostile names is impossible.
    let local = tempfile::tempdir().unwrap();
    for hostile in ["../escape.txt", "..", "/etc/passwd", "a/../../b"] {
        assert!(
            safe_local_child(local.path(), hostile).is_err(),
            "{hostile:?}"
        );
    }
    let err = f
        .sftp
        .start_download(
            Arc::clone(&f.session),
            rp("/home/alice"),
            local.path().join(".."),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::InvalidPath(_)), "{err:?}");
    // Uploading to "/" or downloading a directory is refused.
    fs::write(local.path().join("f.txt"), b"x").unwrap();
    let err = f
        .sftp
        .start_upload(
            Arc::clone(&f.session),
            local.path().join("f.txt"),
            RemotePath::root(),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::InvalidPath(_)), "{err:?}");
    let err = f
        .sftp
        .start_download(
            Arc::clone(&f.session),
            rp("/home"),
            local.path().join("home"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::NotAFile(_)), "{err:?}");
    // Uploading a local directory is refused.
    let err = f
        .sftp
        .start_upload(
            Arc::clone(&f.session),
            local.path().to_path_buf(),
            rp("/home/alice/dir"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::NotAFile(_)), "{err:?}");
    assert_eq!(f.server.shared.bytes_written.load(Ordering::SeqCst), 0);
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_subsystem_and_disconnected_sessions_are_clean_errors() {
    let f = fixture().await;
    f.server.shared.set_behavior(|b| b.refuse_sftp = true);
    let err = f.sftp.client(&f.session).await.unwrap_err();
    assert!(matches!(err, SftpError::SessionUnavailable(_)), "{err:?}");
    assert_eq!(f.sftp.cached_channel_count().await, 0);

    f.server.shared.set_behavior(|b| b.refuse_sftp = false);
    assert!(f.sftp.client(&f.session).await.is_ok());
    assert_eq!(f.sftp.cached_channel_count().await, 1);

    f.session.disconnect().await.unwrap();
    assert!(matches!(
        f.sftp.client(&f.session).await,
        Err(SftpError::SessionUnavailable(_))
    ));
    assert_eq!(
        f.sftp.cached_channel_count().await,
        0,
        "stale channel dropped"
    );
    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_and_download_folders_recursively_with_progress_and_empty_dirs() {
    let f = fixture().await;
    let local = tempfile::tempdir().unwrap();
    let src_dir = local.path().join("project");
    fs::create_dir_all(src_dir.join("src/nested")).unwrap();
    fs::create_dir_all(src_dir.join("empty_sub")).unwrap();

    let main_bytes = payload(140 * 1024, 0x1122_3344);
    let nested_bytes = b"nested config = true\n".to_vec();
    fs::write(src_dir.join("README.md"), b"# Project\n").unwrap();
    fs::write(src_dir.join("src/main.bin"), &main_bytes).unwrap();
    fs::write(src_dir.join("src/nested/app.toml"), &nested_bytes).unwrap();
    fs::write(src_dir.join("src/empty.txt"), b"").unwrap();
    // Internal symlink must be skipped (never followed).
    let outside = local.path().join("secret.txt");
    fs::write(&outside, b"do-not-upload").unwrap();
    std::os::unix::fs::symlink(&outside, src_dir.join("secret_link")).unwrap();

    let expected_bytes = 10u64 + main_bytes.len() as u64 + nested_bytes.len() as u64;
    let up_events = Arc::new(StdMutex::new(Vec::<TransferProgress>::new()));
    let up_sink = Arc::clone(&up_events);
    let handle = f.sftp.start_upload_dir(
        Arc::clone(&f.session),
        src_dir.clone(),
        rp("/home/alice/project"),
        OverwritePolicy::Fail,
        Some(Arc::new(move |p: &TransferProgress| {
            up_sink.lock().unwrap().push(p.clone());
        })),
    );
    let uploaded = handle.wait().await.expect("upload folder");
    assert_eq!(uploaded, expected_bytes);

    let remote_root = f.server.host("/home/alice/project");
    assert!(remote_root.join("empty_sub").is_dir());
    assert_eq!(
        fs::read(remote_root.join("README.md")).unwrap(),
        b"# Project\n"
    );
    assert_eq!(
        fs::read(remote_root.join("src/main.bin")).unwrap(),
        main_bytes
    );
    assert_eq!(
        fs::read(remote_root.join("src/nested/app.toml")).unwrap(),
        nested_bytes
    );
    assert_eq!(fs::read(remote_root.join("src/empty.txt")).unwrap(), b"");
    assert!(!remote_root.join("secret_link").exists());
    assert!(!has_temp_files(&remote_root));
    assert!(!has_temp_files(&remote_root.join("src")));

    let final_up = up_events.lock().unwrap().last().cloned().unwrap();
    assert!(final_up.is_dir);
    assert_eq!(final_up.state, TransferState::Completed);
    assert_eq!(final_up.total_files, Some(4));
    assert_eq!(final_up.files_transferred, 4);
    assert_eq!(final_up.total_bytes, Some(expected_bytes));
    assert_eq!(final_up.bytes_transferred, expected_bytes);

    // Add a remote symlink inside the folder and verify download skips it too.
    let remote_secret = f.server.host("/srv/outside_secret");
    fs::write(&remote_secret, b"do-not-download").unwrap();
    std::os::unix::fs::symlink(&remote_secret, remote_root.join("remote_link")).unwrap();

    let dl_root = local.path().join("downloads");
    fs::create_dir(&dl_root).unwrap();
    let dl_events = Arc::new(StdMutex::new(Vec::<TransferProgress>::new()));
    let dl_sink = Arc::clone(&dl_events);
    let handle = f.sftp.start_download_dir(
        Arc::clone(&f.session),
        rp("/home/alice/project"),
        dl_root.join("project"),
        OverwritePolicy::Fail,
        Some(Arc::new(move |p: &TransferProgress| {
            dl_sink.lock().unwrap().push(p.clone());
        })),
    );
    let downloaded = handle.wait().await.expect("download folder");
    assert_eq!(downloaded, expected_bytes);

    let dest = dl_root.join("project");
    assert!(dest.join("empty_sub").is_dir());
    assert_eq!(fs::read(dest.join("README.md")).unwrap(), b"# Project\n");
    assert_eq!(fs::read(dest.join("src/main.bin")).unwrap(), main_bytes);
    assert_eq!(
        fs::read(dest.join("src/nested/app.toml")).unwrap(),
        nested_bytes
    );
    assert_eq!(fs::read(dest.join("src/empty.txt")).unwrap(), b"");
    assert!(!dest.join("remote_link").exists());
    assert!(!has_temp_files(&dest));
    assert!(!has_temp_files(&dest.join("src")));

    let final_dl = dl_events.lock().unwrap().last().cloned().unwrap();
    assert!(final_dl.is_dir);
    assert_eq!(final_dl.state, TransferState::Completed);
    assert_eq!(final_dl.total_files, Some(4));
    assert_eq!(final_dl.files_transferred, 4);
    assert_eq!(final_dl.bytes_transferred, expected_bytes);

    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_transfer_conflicts_merge_and_safety_checks() {
    let f = fixture().await;
    let local = tempfile::tempdir().unwrap();
    let src_dir = local.path().join("bundle");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    fs::write(src_dir.join("shared.txt"), b"new-content").unwrap();
    fs::write(src_dir.join("sub/added.txt"), b"added").unwrap();

    let remote_bundle = f.server.host("/home/alice/bundle");
    fs::create_dir_all(&remote_bundle).unwrap();
    fs::write(remote_bundle.join("shared.txt"), b"old-content").unwrap();
    fs::write(remote_bundle.join("keep.txt"), b"keep-me").unwrap();

    // Without Overwrite, uploading onto an existing folder fails cleanly.
    let err = f
        .sftp
        .start_upload_dir(
            Arc::clone(&f.session),
            src_dir.clone(),
            rp("/home/alice/bundle"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::AlreadyExists(_)), "{err:?}");
    assert_eq!(
        fs::read(remote_bundle.join("shared.txt")).unwrap(),
        b"old-content"
    );

    // With Overwrite, merges into existing remote folder, replacing conflicts and keeping extras.
    f.sftp
        .start_upload_dir(
            Arc::clone(&f.session),
            src_dir.clone(),
            rp("/home/alice/bundle"),
            OverwritePolicy::Overwrite,
            None,
        )
        .wait()
        .await
        .expect("merge upload");
    assert_eq!(
        fs::read(remote_bundle.join("shared.txt")).unwrap(),
        b"new-content"
    );
    assert_eq!(
        fs::read(remote_bundle.join("keep.txt")).unwrap(),
        b"keep-me"
    );
    assert_eq!(
        fs::read(remote_bundle.join("sub/added.txt")).unwrap(),
        b"added"
    );

    // Uploading a folder onto a remote regular file or symlink is always refused.
    fs::write(f.server.host("/home/alice/regular"), b"x").unwrap();
    std::os::unix::fs::symlink(
        f.server.host("/home/alice/bundle"),
        f.server.host("/home/alice/dirlink"),
    )
    .unwrap();
    let err = f
        .sftp
        .start_upload_dir(
            Arc::clone(&f.session),
            src_dir.clone(),
            rp("/home/alice/regular"),
            OverwritePolicy::Overwrite,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::NotADirectory(_)), "{err:?}");
    let err = f
        .sftp
        .start_upload_dir(
            Arc::clone(&f.session),
            src_dir.clone(),
            rp("/home/alice/dirlink"),
            OverwritePolicy::Overwrite,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::SymlinkRefused(_)), "{err:?}");

    // Download conflict & merge checks.
    let local_bundle = local.path().join("dl_bundle");
    fs::create_dir(&local_bundle).unwrap();
    fs::write(local_bundle.join("shared.txt"), b"local-old").unwrap();
    fs::write(local_bundle.join("local_only.txt"), b"stay").unwrap();

    let err = f
        .sftp
        .start_download_dir(
            Arc::clone(&f.session),
            rp("/home/alice/bundle"),
            local_bundle.clone(),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::AlreadyExists(_)), "{err:?}");
    assert_eq!(
        fs::read(local_bundle.join("shared.txt")).unwrap(),
        b"local-old"
    );

    f.sftp
        .start_download_dir(
            Arc::clone(&f.session),
            rp("/home/alice/bundle"),
            local_bundle.clone(),
            OverwritePolicy::Overwrite,
            None,
        )
        .wait()
        .await
        .expect("merge download");
    assert_eq!(
        fs::read(local_bundle.join("shared.txt")).unwrap(),
        b"new-content"
    );
    assert_eq!(fs::read(local_bundle.join("keep.txt")).unwrap(), b"keep-me");
    assert_eq!(
        fs::read(local_bundle.join("local_only.txt")).unwrap(),
        b"stay"
    );
    assert_eq!(
        fs::read(local_bundle.join("sub/added.txt")).unwrap(),
        b"added"
    );

    // Downloading a folder onto a local symlink is refused even with Overwrite.
    let local_link = local.path().join("local_dir_link");
    std::os::unix::fs::symlink(&local_bundle, &local_link).unwrap();
    let err = f
        .sftp
        .start_download_dir(
            Arc::clone(&f.session),
            rp("/home/alice/bundle"),
            local_link,
            OverwritePolicy::Overwrite,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::SymlinkRefused(_)), "{err:?}");

    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_folder_transfer_stops_cleanly_without_partial_files() {
    let f = fixture_with(SftpConfig {
        chunk_size: 16 * 1024,
        max_in_flight_requests: 1,
        ..SftpConfig::default()
    })
    .await;
    f.server
        .shared
        .set_behavior(|b| b.throttle = Some(Duration::from_millis(15)));

    let local = tempfile::tempdir().unwrap();
    let src_dir = local.path().join("big_folder");
    fs::create_dir(&src_dir).unwrap();
    fs::write(src_dir.join("a.bin"), payload(256 * 1024, 1)).unwrap();
    fs::write(src_dir.join("b.bin"), payload(256 * 1024, 2)).unwrap();

    let handle = f.sftp.start_upload_dir(
        Arc::clone(&f.session),
        src_dir,
        rp("/home/alice/big_folder"),
        OverwritePolicy::Fail,
        None,
    );
    let rx = handle.subscribe();
    wait_for(|| rx.borrow().bytes_transferred >= 16 * 1024).await;
    handle.cancel();
    let err = handle.wait().await.unwrap_err();
    assert_eq!(err, SftpError::Cancelled);
    assert!(!has_temp_files(&f.server.host("/home/alice/big_folder")));

    f.ssh.disconnect_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_transfer_enforces_depth_and_entry_limits() {
    let f = fixture_with(SftpConfig {
        max_recursive_depth: 2,
        max_recursive_entries: 10,
        ..SftpConfig::default()
    })
    .await;
    let local = tempfile::tempdir().unwrap();
    let deep = local.path().join("deep");
    fs::create_dir_all(deep.join("a/b/c")).unwrap();
    fs::write(deep.join("a/b/c/file.txt"), b"deep").unwrap();

    let err = f
        .sftp
        .start_upload_dir(
            Arc::clone(&f.session),
            deep,
            rp("/home/alice/deep"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::LimitExceeded(_)), "{err:?}");
    assert!(!f.server.host("/home/alice/deep").exists());

    // Remote depth limit for download_dir.
    let remote_deep = f.server.host("/home/alice/rdeep");
    fs::create_dir_all(remote_deep.join("x/y/z")).unwrap();
    fs::write(remote_deep.join("x/y/z/f.txt"), b"deep").unwrap();
    let err = f
        .sftp
        .start_download_dir(
            Arc::clone(&f.session),
            rp("/home/alice/rdeep"),
            local.path().join("rdeep_out"),
            OverwritePolicy::Fail,
            None,
        )
        .wait()
        .await
        .unwrap_err();
    assert!(matches!(err, SftpError::LimitExceeded(_)), "{err:?}");
    assert!(!local.path().join("rdeep_out").exists());

    f.ssh.disconnect_all().await;
}
