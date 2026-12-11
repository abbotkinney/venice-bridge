//! Linux-only local IPC host for the Venice mesh runtime.
//!
//! This binary intentionally exposes only an AF_UNIX stream socket. It does
//! not open a TCP/HTTP listener, enroll peers, or change Venice wire formats.

#[cfg(not(target_os = "linux"))]
compile_error!("venice-mesh-host currently requires Linux AF_UNIX peer credentials");

use std::collections::{BTreeMap, VecDeque};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::os::raw::{c_int, c_void};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use venice_rust_bus::mesh_ipc::{
    encode, BoundedFrameQueue, FrameDecoder, IpcFrame, MessageKind, QueueError,
    MAX_PAYLOAD_LEN,
};
use venice_rust_bus::mesh_runtime::{MeshRuntime, RuntimeError};

const MAX_CLIENTS: usize = 16;
const INGRESS_MAX_FRAMES: usize = 128;
const INGRESS_MAX_BYTES: usize = 8 * 1024 * 1024;
const CLIENT_EGRESS_MAX_FRAMES: usize = 64;
const CLIENT_EGRESS_MAX_BYTES: usize = 4 * 1024 * 1024;
const CLIENT_PENDING_HIGH_WATER: usize = 16;
const CLIENT_PENDING_LOW_WATER: usize = 8;
const INGRESS_BYTE_HIGH_WATER: usize = 6 * 1024 * 1024;
const INGRESS_BYTE_LOW_WATER: usize = 4 * 1024 * 1024;
const READ_CHUNK: usize = 8192;
const MAX_READS_PER_CLIENT_PER_TICK: usize = 4;
const MAX_INGRESS_PER_TICK: usize = 32;
const MAX_DELIVERIES_PER_TICK: usize = 128;
const PUMP_INTERVAL: Duration = Duration::from_millis(20);
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(2);
const MAX_FRAME_LEN_DEFAULT: usize = 16 * 1024;

static RUNNING: AtomicBool = AtomicBool::new(true);
static SHUTDOWN_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn signal_handler(signal_number: c_int) {
    SHUTDOWN_SIGNAL.store(signal_number, Ordering::SeqCst);
    RUNNING.store(false, Ordering::SeqCst);
}

extern "C" {
    fn signal(signal: c_int, handler: extern "C" fn(c_int)) -> usize;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        option: c_int,
        value: *mut c_void,
        length: *mut u32,
    ) -> c_int;
    fn geteuid() -> u32;
    fn getegid() -> u32;
}

const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const SOL_SOCKET: c_int = 1;
const SO_PEERCRED: c_int = 17;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct UCred {
    pid: c_int,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Copy, Debug)]
struct PeerCredentials {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let mut credentials = UCred { pid: 0, uid: 0, gid: 0 };
    let mut length = std::mem::size_of::<UCred>() as u32;
    // SAFETY: the fd is a live Unix stream; the kernel writes exactly the
    // SO_PEERCRED structure when the supplied size is correct.
    let result = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut credentials as *mut UCred).cast::<c_void>(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<UCred>() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected SO_PEERCRED size"));
    }
    Ok(PeerCredentials { pid: credentials.pid, uid: credentials.uid, gid: credentials.gid })
}

#[derive(Debug)]
struct Config {
    socket_path: PathBuf,
    data_dir: PathBuf,
    udp_bind: std::net::SocketAddr,
    max_frame_len: usize,
    peers: Vec<(u64, std::net::SocketAddr)>,
    allowed_uids: Vec<u32>,
    allowed_gids: Vec<u32>,
    shutdown_drain: Duration,
}

impl Config {
    fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let socket_path = env::var_os("VENICE_MESH_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/venice-bridge/mesh.sock"));
        let data_dir = env::var_os("VENICE_MESH_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./venice-mesh-data"));
        let udp_bind = env::var("VENICE_MESH_UDP_BIND")
            .unwrap_or_else(|_| "127.0.0.1:39013".to_string())
            .parse()?;
        let max_frame_len = env::var("VENICE_MESH_MAX_FRAME_LEN")
            .ok().map(|v| v.parse()).transpose()?.unwrap_or(MAX_FRAME_LEN_DEFAULT);
        if max_frame_len == 0 || max_frame_len > MAX_PAYLOAD_LEN {
            return Err("VENICE_MESH_MAX_FRAME_LEN must be between 1 and 65536".into());
        }
        let peers = parse_peers(&env::var("VENICE_MESH_PEERS").unwrap_or_default())?;
        let allowed_uids = parse_ids(&env::var("VENICE_MESH_ALLOWED_UIDS").unwrap_or_else(|_| "0".into()))?;
        let allowed_gids = parse_ids(&env::var("VENICE_MESH_ALLOWED_GIDS").unwrap_or_default())?;
        Ok(Self {
            socket_path,
            data_dir,
            udp_bind,
            max_frame_len,
            peers,
            allowed_uids,
            allowed_gids,
            shutdown_drain: SHUTDOWN_DRAIN,
        })
    }

    fn authorize(&self, credentials: PeerCredentials) -> bool {
        self.allowed_uids.contains(&credentials.uid)
            || self.allowed_gids.iter().any(|gid| *gid == credentials.gid)
    }
}

fn parse_ids(value: &str) -> Result<Vec<u32>, Box<dyn std::error::Error>> {
    value.split(',').filter(|part| !part.trim().is_empty())
        .map(|part| Ok(part.trim().parse()?)).collect()
}

fn parse_peers(value: &str) -> Result<Vec<(u64, std::net::SocketAddr)>, Box<dyn std::error::Error>> {
    let mut peers = Vec::new();
    for item in value.split(',').filter(|part| !part.trim().is_empty()) {
        let (id, address) = item.split_once('=').ok_or("peer must use id=socket-address syntax")?;
        peers.push((id.trim().parse()?, address.trim().parse()?));
    }
    Ok(peers)
}

struct PendingPublish {
    client_id: u64,
    request_id: u64,
    payload: Vec<u8>,
}

struct Client {
    stream: UnixStream,
    decoder: FrameDecoder,
    subscribed: bool,
    outbox: BoundedFrameQueue,
    write_queue: VecDeque<(Vec<u8>, usize)>,
    write_bytes: usize,
    pending_publishes: usize,
    read_paused: bool,
}

impl Client {
    fn new(stream: UnixStream, _credentials: PeerCredentials) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::new(),
            subscribed: false,
            outbox: BoundedFrameQueue::new(CLIENT_EGRESS_MAX_FRAMES, CLIENT_EGRESS_MAX_BYTES),
            write_queue: VecDeque::new(),
            write_bytes: 0,
            pending_publishes: 0,
            read_paused: false,
        }
    }

    fn enqueue(&mut self, frame: IpcFrame) -> Result<(), QueueError> {
        if self.outbox.len().saturating_add(self.write_queue.len()) >= CLIENT_EGRESS_MAX_FRAMES
            || self.outbox.queued_bytes().saturating_add(self.write_bytes).saturating_add(frame.encoded_len()) > CLIENT_EGRESS_MAX_BYTES
        {
            return Err(QueueError::Full);
        }
        self.outbox.try_push(frame).map_err(|(error, _frame)| error)
    }

    fn flush_outbox(&mut self) -> io::Result<()> {
        while self.write_queue.len() < CLIENT_EGRESS_MAX_FRAMES {
            let Some(frame) = self.outbox.pop() else { break };
            let bytes = encode(&frame).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            if self.write_bytes.saturating_add(bytes.len()) > CLIENT_EGRESS_MAX_BYTES {
                self.outbox.try_push(frame).map_err(|_| {
                    io::Error::new(io::ErrorKind::Other, "could not restore frame to bounded outbox")
                })?;
                break;
            }
            self.write_bytes += bytes.len();
            self.write_queue.push_back((bytes, 0));
        }

        loop {
            let write_result = {
                let Some((bytes, offset)) = self.write_queue.front_mut() else { break };
                self.stream.write(&bytes[*offset..]).map(|written| {
                    *offset += written;
                    (written, *offset == bytes.len())
                })
            };
            match write_result {
                Ok((0, _)) => return Err(io::Error::new(io::ErrorKind::WriteZero, "IPC socket closed")),
                Ok((written, complete)) => {
                    self.write_bytes = self.write_bytes.saturating_sub(written);
                    if complete {
                        self.write_queue.pop_front();
                    } else {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

struct Host {
    config: Config,
    listener: UnixListener,
    socket_device: u64,
    socket_inode: u64,
    runtime: MeshRuntime,
    clients: BTreeMap<u64, Client>,
    next_client_id: u64,
    ingress: VecDeque<PendingPublish>,
    ingress_bytes: usize,
    started: Instant,
    last_pump: Instant,
    pump_errors: u64,
    pump_successes: u64,
    publish_accepted: u64,
    publish_rejected: u64,
    busy_rejected: u64,
    delivered: u64,
    slow_disconnects: u64,
    ingress_read_paused: bool,
    last_successful_pump: Option<Instant>,
    last_pump_error_code: Option<&'static str>,
}

impl Host {
    fn bind(config: Config) -> Result<Self, Box<dyn std::error::Error>> {
        prepare_socket_path(&config.socket_path)?;
        let listener = UnixListener::bind(&config.socket_path)?;
        fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o660))?;
        let socket_metadata = fs::symlink_metadata(&config.socket_path)?;
        if !socket_metadata.file_type().is_socket() {
            return Err("bound IPC path is no longer a socket".into());
        }
        let socket_device = socket_metadata.dev();
        let socket_inode = socket_metadata.ino();
        listener.set_nonblocking(true)?;

        let runtime = MeshRuntime::open(
            config.udp_bind,
            config.max_frame_len,
            &config.data_dir,
            &config.peers,
        )?;
        eprintln!(
            "venice-mesh-host ready socket={} udp={} peers={}",
            config.socket_path.display(),
            runtime.local_addr()?,
            config.peers.len()
        );
        Ok(Self {
            config, listener, socket_device, socket_inode, runtime, clients: BTreeMap::new(), next_client_id: 1,
            ingress: VecDeque::new(), ingress_bytes: 0, started: Instant::now(),
            last_pump: Instant::now(), pump_errors: 0, pump_successes: 0,
            publish_accepted: 0, publish_rejected: 0, busy_rejected: 0,
            delivered: 0, slow_disconnects: 0, ingress_read_paused: false,
            last_successful_pump: None, last_pump_error_code: None,
        })
    }

    fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        while RUNNING.load(Ordering::SeqCst) {
            self.accept_clients();
            self.service_clients();
            self.process_ingress();
            self.pump_runtime();
            self.fanout_delivered();
            self.flush_clients();
            std::thread::sleep(Duration::from_millis(5));
        }
        self.shutdown();
        Ok(())
    }

    fn accept_clients(&mut self) {
        loop {
            match self.listener.accept() {
                Ok((stream, _address)) => {
                    if self.clients.len() >= MAX_CLIENTS {
                        drop(stream);
                        continue;
                    }
                    let credentials = match peer_credentials(&stream) {
                        Ok(value) if self.config.authorize(value) => value,
                        Ok(value) => {
                            eprintln!("denied local IPC peer uid={} gid={}", value.uid, value.gid);
                            drop(stream);
                            continue;
                        }
                        Err(error) => {
                            eprintln!("SO_PEERCRED failed: {error}");
                            drop(stream);
                            continue;
                        }
                    };
                    if stream.set_nonblocking(true).is_err() {
                        continue;
                    }
                    let id = self.next_client_id;
                    self.next_client_id = self.next_client_id.saturating_add(1);
                    self.clients.insert(id, Client::new(stream, credentials));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    eprintln!("IPC accept error: {error}");
                    break;
                }
            }
        }
    }

    fn service_clients(&mut self) {
        if self.ingress.len() >= INGRESS_MAX_FRAMES || self.ingress_bytes >= INGRESS_BYTE_HIGH_WATER {
            self.ingress_read_paused = true;
        } else if self.ingress.len() <= INGRESS_MAX_FRAMES / 2
            && self.ingress_bytes <= INGRESS_BYTE_LOW_WATER
        {
            self.ingress_read_paused = false;
        }
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        let mut disconnected = Vec::new();
        let mut pending = Vec::new();
        let status_snapshot = self.status_payload();

        for id in ids {
            let Some(client) = self.clients.get_mut(&id) else { continue };
            if self.ingress_read_paused || client.read_paused {
                continue;
            }
            let mut failed = false;
            for _ in 0..MAX_READS_PER_CLIENT_PER_TICK {
                let mut chunk = [0u8; READ_CHUNK];
                match client.stream.read(&mut chunk) {
                    Ok(0) => { failed = true; break; }
                    Ok(length) => match client.decoder.feed(&chunk[..length]) {
                        Ok(frames) => {
                            for frame in frames {
                                match frame.kind {
                                    MessageKind::StatusGet if frame.payload.is_empty() => {
                                        if client.enqueue(IpcFrame::new(MessageKind::Status, frame.request_id, status_snapshot.clone())).is_err() {
                                            failed = true;
                                            break;
                                        }
                                    }
                                    MessageKind::Subscribe if frame.payload.is_empty() => {
                                        client.subscribed = true;
                                        if client.enqueue(IpcFrame::new(MessageKind::Status, frame.request_id, b"subscribed=true".to_vec())).is_err() {
                                            failed = true;
                                            break;
                                        }
                                    }
                                    MessageKind::FramePublish => {
                                        if client.pending_publishes >= CLIENT_PENDING_HIGH_WATER {
                                            client.read_paused = true;
                                            if client.enqueue(error_frame(frame.request_id, "BUSY")).is_err() {
                                                failed = true;
                                                break;
                                            }
                                            continue;
                                        }
                                        if frame.payload.is_empty() {
                                            if client.enqueue(error_frame(frame.request_id, "BAD_FRAME")).is_err() {
                                                failed = true;
                                                break;
                                            }
                                            continue;
                                        }
                                        if self.ingress.len().saturating_add(pending.len()) >= INGRESS_MAX_FRAMES
                                            || self.ingress_bytes.saturating_add(frame.payload.len()) > INGRESS_MAX_BYTES
                                        {
                                            self.busy_rejected = self.busy_rejected.saturating_add(1);
                                            if client.enqueue(error_frame(frame.request_id, "BUSY")).is_err() {
                                                failed = true;
                                                break;
                                            }
                                            continue;
                                        }
                                        self.ingress_bytes += frame.payload.len();
                                        client.pending_publishes = client.pending_publishes.saturating_add(1);
                                        if client.pending_publishes >= CLIENT_PENDING_HIGH_WATER {
                                            client.read_paused = true;
                                        }
                                        pending.push(PendingPublish {
                                            client_id: id,
                                            request_id: frame.request_id,
                                            payload: frame.payload,
                                        });
                                    }
                                    _ => {
                                        self.publish_rejected = self.publish_rejected.saturating_add(1);
                                        if client.enqueue(error_frame(frame.request_id, "UNSUPPORTED_KIND")).is_err() {
                                            failed = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            eprintln!("invalid IPC frame from client {id}: {error}");
                            failed = true;
                            break;
                        }
                    },
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => { failed = true; break; }
                }
            }
            if failed { disconnected.push(id); }
        }

        for item in pending {
            self.ingress.push_back(item);
        }
        for id in disconnected {
            self.clients.remove(&id);
        }
    }

    fn process_ingress(&mut self) {
        for _ in 0..MAX_INGRESS_PER_TICK {
            let Some(item) = self.ingress.pop_front() else { break };
            self.ingress_bytes = self.ingress_bytes.saturating_sub(item.payload.len());
            let result = self.runtime.publish_frame(&item.payload);
            let response = match result {
                Ok(()) => {
                    self.publish_accepted = self.publish_accepted.saturating_add(1);
                    IpcFrame::new(MessageKind::PublishAck, item.request_id, Vec::new())
                }
                Err(error) => {
                    self.publish_rejected = self.publish_rejected.saturating_add(1);
                    error_frame(item.request_id, runtime_error_code(&error))
                }
            };
            let response_failed = match self.clients.get_mut(&item.client_id) {
                Some(client) => {
                    client.pending_publishes = client.pending_publishes.saturating_sub(1);
                    if client.pending_publishes <= CLIENT_PENDING_LOW_WATER {
                        client.read_paused = false;
                    }
                    client.enqueue(response).is_err()
                }
                None => false,
            };
            if response_failed {
                self.slow_disconnects = self.slow_disconnects.saturating_add(1);
                self.clients.remove(&item.client_id);
            }
        }
    }

    fn pump_runtime(&mut self) {
        if self.last_pump.elapsed() < PUMP_INTERVAL { return; }
        self.last_pump = Instant::now();
        match self.runtime.pump() {
            Ok(_) => {
                self.pump_successes = self.pump_successes.saturating_add(1);
                self.last_successful_pump = Some(Instant::now());
                self.last_pump_error_code = None;
            }
            Err(error) => {
                self.pump_errors = self.pump_errors.saturating_add(1);
                self.last_pump_error_code = Some("TRANSPORT");
                eprintln!("mesh pump degraded: {error}");
            }
        }
    }

    fn fanout_delivered(&mut self) {
        for _ in 0..MAX_DELIVERIES_PER_TICK {
            let Some(payload) = self.runtime.pop_delivered() else { break };
            self.delivered = self.delivered.saturating_add(1);
            let ids: Vec<u64> = self.clients.iter()
                .filter_map(|(id, client)| client.subscribed.then_some(*id)).collect();
            let mut slow = Vec::new();
            for id in ids {
                if let Some(client) = self.clients.get_mut(&id) {
                    if client.enqueue(IpcFrame::new(MessageKind::FrameDelivered, 0, payload.clone())).is_err() {
                        slow.push(id);
                    }
                }
            }
            for id in slow {
                self.clients.remove(&id);
                self.slow_disconnects = self.slow_disconnects.saturating_add(1);
            }
        }
    }

    fn flush_clients(&mut self) {
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        let mut disconnected = Vec::new();
        for id in ids {
            if let Some(client) = self.clients.get_mut(&id) {
                if client.flush_outbox().is_err() {
                    disconnected.push(id);
                }
            }
        }
        for id in disconnected {
            self.clients.remove(&id);
            self.slow_disconnects = self.slow_disconnects.saturating_add(1);
        }
    }

    fn status_payload(&self) -> Vec<u8> {
        let runtime = self.runtime.stats();
        let total_egress_frames: usize = self.clients.values()
            .map(|client| client.outbox.len() + client.write_queue.len()).sum();
        let max_client_egress_frames = self.clients.values()
            .map(|client| client.outbox.len() + client.write_queue.len()).max().unwrap_or(0);
        let last_successful_pump_ago_ms = self.last_successful_pump
            .map(|instant| instant.elapsed().as_millis().to_string())
            .unwrap_or_else(|| "never".to_string());
        let last_pump_error = self.last_pump_error_code.unwrap_or("none");
        format!(
            "ready=true\nuptime_ms={}\nclients={}\ningress_depth={}\ningress_bytes={}\ntotal_egress_frames={}\nmax_client_egress_frames={}\npublish_accepted={}\npublish_rejected={}\nbusy_rejected={}\npump_successes={}\npump_errors={}\nlast_successful_pump_ago_ms={}\nlast_pump_error_code={}\ntransport_frames_moved={}\ndelivered_dequeued={}\nslow_disconnects={}\nruntime_pump_errors={}",
            self.started.elapsed().as_millis(),
            self.clients.len(),
            self.ingress.len(),
            self.ingress_bytes,
            total_egress_frames,
            max_client_egress_frames,
            self.publish_accepted,
            self.publish_rejected,
            self.busy_rejected,
            self.pump_successes,
            self.pump_errors,
            last_successful_pump_ago_ms,
            last_pump_error,
            runtime.transport_frames_moved,
            self.delivered,
            self.slow_disconnects,
            runtime.pump_errors,
        ).into_bytes()
    }

    fn shutdown(&mut self) {
        let signal_number = SHUTDOWN_SIGNAL.load(Ordering::SeqCst);
        eprintln!("venice-mesh-host shutting down on signal {signal_number}; draining accepted ingress for at most {}ms", self.config.shutdown_drain.as_millis());
        let deadline = Instant::now() + self.config.shutdown_drain;
        while !self.ingress.is_empty() && Instant::now() < deadline {
            self.process_ingress();
        }
        let _ = self.runtime.pump();
        self.fanout_delivered();
        // Repeatedly service nonblocking writes while the original shutdown
        // deadline remains. A blocked client cannot extend shutdown forever.
        loop {
            self.flush_clients();
            let pending_writes = self.clients.values().any(|client| {
                !client.outbox.is_empty() || !client.write_queue.is_empty()
            });
            if !pending_writes || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        self.clients.clear();
        if let Err(error) = remove_owned_socket(
            &self.config.socket_path,
            self.socket_device,
            self.socket_inode,
        ) {
            eprintln!("could not remove owned IPC socket path: {error}");
        }
        eprintln!("venice-mesh-host stopped; no remote-delivery guarantee implied");
    }
}

fn remove_owned_socket(path: &Path, expected_device: u64, expected_inode: u64) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    // Do not unlink a path that was replaced after this process bound its
    // listener. In particular, never remove an ordinary file during shutdown.
    if !metadata.file_type().is_socket()
        || metadata.dev() != expected_device
        || metadata.ino() != expected_inode
    {
        return Ok(false);
    }
    fs::remove_file(path)?;
    Ok(true)
}

fn error_frame(request_id: u64, code: &str) -> IpcFrame {
    IpcFrame::new(MessageKind::Error, request_id, code.as_bytes().to_vec())
}

fn runtime_error_code(error: &RuntimeError) -> &'static str {
    match error {
        RuntimeError::InvalidFrame | RuntimeError::ControlFrameNotAllowed => "BAD_FRAME",
        RuntimeError::Transport(venice_rust_bus::transport::TransportError::FrameTooLarge { .. }) => "TOO_LARGE",
        RuntimeError::Transport(_) | RuntimeError::Io(_) => "INTERNAL",
    }
}

fn prepare_socket_path(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path needs a parent directory"))?;
    let parent_existed = parent.exists();
    fs::create_dir_all(parent)?;
    if !parent_existed {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            // Never unlink a live listener: doing so would allow a second host
            // to bind a new inode while existing clients remain on the old one.
            match UnixStream::connect(path) {
                Ok(stream) => {
                    drop(stream);
                    Err(io::Error::new(io::ErrorKind::AddrInUse, "mesh host socket already has a listener"))
                }
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused
                    || error.kind() == io::ErrorKind::NotFound => fs::remove_file(path),
                Err(error) => Err(error),
            }
        }
        Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "refusing to replace a non-socket path")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // SAFETY: handler only stores to an atomic flag and is async-signal-safe.
    unsafe {
        signal(SIGINT, signal_handler);
        signal(SIGTERM, signal_handler);
    }
    let config = Config::from_env()?;
    let mut host = Host::bind(config)?;
    host.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_socket_cleanup_removes_only_the_listener_inode() {
        let directory = std::env::temp_dir()
            .join(format!("venice-mesh-host-owned-socket-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();

        let owned_path = directory.join("owned.sock");
        let listener = UnixListener::bind(&owned_path).unwrap();
        let owned = fs::symlink_metadata(&owned_path).unwrap();
        assert!(remove_owned_socket(&owned_path, owned.dev(), owned.ino()).unwrap());
        drop(listener);
        assert!(!owned_path.exists());

        let replaced_path = directory.join("replaced.sock");
        let old_listener = UnixListener::bind(&replaced_path).unwrap();
        let old_identity = fs::symlink_metadata(&replaced_path).unwrap();
        fs::remove_file(&replaced_path).unwrap();
        fs::write(&replaced_path, b"do not delete this replacement").unwrap();
        assert!(!remove_owned_socket(&replaced_path, old_identity.dev(), old_identity.ino()).unwrap());
        assert_eq!(fs::read(&replaced_path).unwrap(), b"do not delete this replacement");
        drop(old_listener);

        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn shutdown_egress_flush_stops_at_the_configured_deadline() {
        let directory = std::env::temp_dir()
            .join(format!("venice-mesh-host-flush-deadline-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let config = Config {
            socket_path: directory.join("mesh.sock"),
            data_dir: directory.join("data"),
            udp_bind: "127.0.0.1:0".parse().unwrap(),
            max_frame_len: MAX_FRAME_LEN_DEFAULT,
            peers: Vec::new(),
            allowed_uids: vec![unsafe { geteuid() }],
            allowed_gids: Vec::new(),
            shutdown_drain: Duration::from_millis(40),
        };
        let mut host = Host::bind(config).unwrap();
        let (stream, _nonreading_peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut client = Client::new(
            stream,
            PeerCredentials { pid: 1, uid: 0, gid: 0 },
        );
        // Seed a valid bounded write backlog directly so the test does not
        // depend on the kernel's socket send-buffer size.
        for _ in 0..CLIENT_EGRESS_MAX_FRAMES {
            client.write_queue.push_back((vec![0xA5; 60_000], 0));
        }
        client.write_bytes = CLIENT_EGRESS_MAX_FRAMES * 60_000;
        host.clients.insert(1, client);

        let started = Instant::now();
        host.shutdown();
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(30));
        assert!(elapsed < Duration::from_millis(500), "shutdown took {elapsed:?}");
        assert!(host.clients.is_empty());

        drop(host);
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn signal_handler_records_shutdown_reason_and_stops_run_loop() {
        RUNNING.store(true, Ordering::SeqCst);
        SHUTDOWN_SIGNAL.store(0, Ordering::SeqCst);
        signal_handler(SIGTERM);
        assert!(!RUNNING.load(Ordering::SeqCst));
        assert_eq!(SHUTDOWN_SIGNAL.load(Ordering::SeqCst), SIGTERM);
        // Restore process-global test state for other tests in this binary.
        SHUTDOWN_SIGNAL.store(0, Ordering::SeqCst);
        RUNNING.store(true, Ordering::SeqCst);
    }

    #[test]
    fn host_accepts_authorized_client_and_answers_status_request() {
        let directory = std::env::temp_dir()
            .join(format!("venice-mesh-host-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let socket_path = directory.join("mesh.sock");
        let data_dir = directory.join("data");
        let config = Config {
            socket_path: socket_path.clone(),
            data_dir,
            udp_bind: "127.0.0.1:0".parse().unwrap(),
            max_frame_len: MAX_FRAME_LEN_DEFAULT,
            peers: Vec::new(),
            allowed_uids: vec![unsafe { geteuid() }],
            allowed_gids: Vec::new(),
            shutdown_drain: Duration::from_millis(50),
        };

        let mut host = Host::bind(config).unwrap();
        let mut client = UnixStream::connect(&socket_path).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        host.accept_clients();
        assert_eq!(host.clients.len(), 1);

        let request = IpcFrame::new(MessageKind::StatusGet, 77, Vec::new());
        client.write_all(&encode(&request).unwrap()).unwrap();
        host.service_clients();
        host.flush_clients();

        let response = venice_rust_bus::mesh_ipc::read_frame(&mut client).unwrap();
        assert_eq!(response.kind, MessageKind::Status);
        assert_eq!(response.request_id, 77);
        let status = String::from_utf8(response.payload).unwrap();
        assert!(status.contains("ready=true"));
        assert!(status.contains("clients=1"));

        host.shutdown();
        drop(host);
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn local_socket_peer_credentials_match_current_process() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let credentials = peer_credentials(&stream).unwrap();
        assert_eq!(credentials.pid, std::process::id() as i32);
        // Compare socket credentials with the kernel's effective credentials.
        assert_eq!(credentials.uid, unsafe { geteuid() });
        assert_eq!(credentials.gid, unsafe { getegid() });
    }

    #[test]
    fn client_flushes_encoded_response_to_connected_local_peer() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut client = Client::new(
            stream,
            PeerCredentials { pid: 1, uid: 0, gid: 0 },
        );
        let expected = IpcFrame::new(MessageKind::PublishAck, 0x1234, Vec::new());
        client.enqueue(expected.clone()).unwrap();
        client.flush_outbox().unwrap();

        let mut decoder = FrameDecoder::new();
        let mut bytes = [0u8; 128];
        let length = peer.read(&mut bytes).unwrap();
        let decoded = decoder.feed(&bytes[..length]).unwrap();
        assert_eq!(decoded, vec![expected]);
        assert!(client.write_queue.is_empty());
        assert_eq!(client.write_bytes, 0);
    }

    #[test]
    fn client_outbox_enforces_frame_and_byte_budgets() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let mut client = Client::new(
            stream,
            PeerCredentials { pid: 1, uid: 0, gid: 0 },
        );
        for request_id in 0..CLIENT_EGRESS_MAX_FRAMES as u64 {
            client.enqueue(IpcFrame::new(MessageKind::Status, request_id, vec![0; 8])).unwrap();
        }
        let rejected = client.enqueue(IpcFrame::new(MessageKind::Status, 999, Vec::new()));
        assert!(matches!(rejected, Err(QueueError::Full)));
        assert_eq!(client.outbox.len(), CLIENT_EGRESS_MAX_FRAMES);
    }

    #[test]
    fn parses_peer_allowlist_without_discovery() {
        assert_eq!(
            parse_peers("1=127.0.0.1:39014,2=[::1]:39015").unwrap(),
            vec![
                (1, "127.0.0.1:39014".parse().unwrap()),
                (2, "[::1]:39015".parse().unwrap()),
            ]
        );
    }

    #[test]
    fn parses_uid_gid_allowlists() {
        assert_eq!(parse_ids("0,1000,1001").unwrap(), vec![0, 1000, 1001]);
        assert_eq!(parse_ids("").unwrap(), Vec::<u32>::new());
    }

    #[test]
    fn authorizes_configured_uid_or_primary_gid_only() {
        let config = Config {
            socket_path: PathBuf::from("/tmp/mesh.sock"),
            data_dir: PathBuf::from("/tmp/mesh-data"),
            udp_bind: "127.0.0.1:39013".parse().unwrap(),
            max_frame_len: MAX_FRAME_LEN_DEFAULT,
            peers: Vec::new(),
            allowed_uids: vec![1000],
            allowed_gids: vec![2000],
            shutdown_drain: SHUTDOWN_DRAIN,
        };

        assert!(config.authorize(PeerCredentials { pid: 10, uid: 1000, gid: 9 }));
        assert!(config.authorize(PeerCredentials { pid: 11, uid: 7, gid: 2000 }));
        assert!(!config.authorize(PeerCredentials { pid: 12, uid: 7, gid: 9 }));
    }

    #[test]
    fn empty_peer_credential_allowlists_deny_everyone() {
        let config = Config {
            socket_path: PathBuf::from("/tmp/mesh.sock"),
            data_dir: PathBuf::from("/tmp/mesh-data"),
            udp_bind: "127.0.0.1:39013".parse().unwrap(),
            max_frame_len: MAX_FRAME_LEN_DEFAULT,
            peers: Vec::new(),
            allowed_uids: Vec::new(),
            allowed_gids: Vec::new(),
            shutdown_drain: SHUTDOWN_DRAIN,
        };

        assert!(!config.authorize(PeerCredentials { pid: 1, uid: 0, gid: 0 }));
    }

    #[test]
    fn refuses_to_unlink_a_live_socket_and_removes_a_stale_one() {
        let directory = std::env::temp_dir().join(format!("venice-mesh-host-live-{}", std::process::id()));
        let path = directory.join("mesh.sock");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();

        prepare_socket_path(&path).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        assert_eq!(prepare_socket_path(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(listener);

        prepare_socket_path(&path).unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn refuses_to_replace_a_regular_file_at_the_socket_path() {
        let directory = std::env::temp_dir().join(format!("venice-mesh-host-file-{}", std::process::id()));
        let path = directory.join("mesh.sock");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        fs::write(&path, b"keep").unwrap();

        assert_eq!(prepare_socket_path(&path).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn two_clients_publish_relay_receive_and_slow_subscriber_is_disconnected() {
        use crate::mesh::{build, T_SOS};
        use crate::mesh_runtime::MeshRuntime;

        let directory = std::env::temp_dir()
            .join(format!("venice-mesh-host-multi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();

        let host_udp_reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let host_udp_addr = host_udp_reservation.local_addr().unwrap();
        drop(host_udp_reservation);
        let remote_udp_reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote_udp_addr = remote_udp_reservation.local_addr().unwrap();
        drop(remote_udp_reservation);

        let socket_path = directory.join("mesh.sock");
        let config = Config {
            socket_path: socket_path.clone(),
            data_dir: directory.join("host-data"),
            udp_bind: host_udp_addr,
            max_frame_len: MAX_FRAME_LEN_DEFAULT,
            peers: vec![(2, remote_udp_addr)],
            allowed_uids: vec![unsafe { geteuid() }],
            allowed_gids: Vec::new(),
            shutdown_drain: Duration::from_millis(100),
        };
        let mut host = Host::bind(config).unwrap();
        let mut remote = MeshRuntime::open(
            remote_udp_addr,
            MAX_FRAME_LEN_DEFAULT,
            &directory.join("remote-data"),
            &[(1, host_udp_addr)],
        ).unwrap();

        // Establish both configured peer handles before exercising application traffic.
        host.runtime.pump().unwrap();
        remote.pump().unwrap();
        host.runtime.pump().unwrap();

        let mut publisher = UnixStream::connect(&socket_path).unwrap();
        let mut subscriber = UnixStream::connect(&socket_path).unwrap();
        publisher.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        subscriber.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        host.accept_clients();
        assert_eq!(host.clients.len(), 2);

        subscriber.write_all(&encode(&IpcFrame::new(
            MessageKind::Subscribe, 200, Vec::new(),
        )).unwrap()).unwrap();
        let published = build(
            T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 0x501, 0, b"publisher-to-mesh",
        );
        publisher.write_all(&encode(&IpcFrame::new(
            MessageKind::FramePublish, 201, published.clone(),
        )).unwrap()).unwrap();

        host.service_clients();
        host.process_ingress();
        host.flush_clients();
        assert_eq!(host.publish_accepted, 1);
        host.last_pump = Instant::now() - PUMP_INTERVAL;
        host.pump_runtime();
        remote.pump().unwrap();
        assert_eq!(remote.pop_delivered(), Some(published));

        // A distinct remote frame traverses the reverse UDP path and fans out
        // to the subscribed local IPC client.
        let reply = build(
            T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 0x502, 0, b"remote-to-subscriber",
        );
        remote.publish_frame(&reply).unwrap();
        remote.pump().unwrap();
        host.last_pump = Instant::now() - PUMP_INTERVAL;
        host.pump_runtime();
        host.fanout_delivered();
        host.flush_clients();

        let publisher_ack = venice_rust_bus::mesh_ipc::read_frame(&mut publisher).unwrap();
        assert_eq!(publisher_ack.kind, MessageKind::PublishAck);
        assert_eq!(publisher_ack.request_id, 201);
        let subscribe_ack = venice_rust_bus::mesh_ipc::read_frame(&mut subscriber).unwrap();
        assert_eq!(subscribe_ack.kind, MessageKind::Status);
        assert_eq!(subscribe_ack.request_id, 200);
        let delivery = venice_rust_bus::mesh_ipc::read_frame(&mut subscriber).unwrap();
        assert_eq!(delivery.kind, MessageKind::FrameDelivered);
        assert_eq!(delivery.payload, reply);

        // Fill the subscriber's bounded outbox. The next delivery must remove
        // the slow client rather than silently dropping an event.
        let subscriber_id = *host.clients.iter()
            .find(|(_, client)| client.subscribed)
            .map(|(id, _)| id).unwrap();
        {
            let client = host.clients.get_mut(&subscriber_id).unwrap();
            for request_id in 0..CLIENT_EGRESS_MAX_FRAMES as u64 {
                client.enqueue(IpcFrame::new(MessageKind::Status, request_id, Vec::new())).unwrap();
            }
        }
        let second_reply = build(
            T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 0x503, 0, b"slow subscriber test",
        );
        remote.publish_frame(&second_reply).unwrap();
        remote.pump().unwrap();
        host.last_pump = Instant::now() - PUMP_INTERVAL;
        host.pump_runtime();
        host.fanout_delivered();
        assert!(!host.clients.contains_key(&subscriber_id));
        assert_eq!(host.slow_disconnects, 1);

        // A publish already in ingress at shutdown is processed within the
        // bounded drain window and retained locally; this is not a remote ACK.
        let shutdown_frame = build(
            T_SOS, 0, 8, (0xAABBCCDDu64 << 24) | 0x504, 0, b"shutdown-drain",
        );
        host.ingress_bytes += shutdown_frame.len();
        host.ingress.push_back(PendingPublish {
            client_id: 9999,
            request_id: 900,
            payload: shutdown_frame.clone(),
        });
        host.shutdown();
        assert!(host.ingress.is_empty());
        assert_eq!(host.publish_accepted, 2);
        assert_eq!(
            host.runtime.stored_frame((0xAABBCCDDu64 << 24) | 0x504),
            Some(shutdown_frame),
        );

        drop(remote);
        drop(host);
        fs::remove_dir_all(&directory).unwrap();
    }

}
