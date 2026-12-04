use crate::common::*;
use crate::peer::*;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{INVALID_ID_FORMAT, TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    sodiumoxide::crypto::{box_, box_::PublicKey, box_::SecretKey, secretbox, sign},
    sodiumoxide::hex,
    tcp::Encrypt,
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;

use crate::jwt;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    ScheduledRelayServers(String),
    RelayServers(Arc<RelayServers>, RelayServers, HashMap<String, i32>),
    /// 从当前中继列表里剔除指定地址（管理员手动下线）。
    RelayRemove(Vec<String>),
}

const REG_TIMEOUT: i64 = 30_000;

/// 集群 agent 热更新中继列表用的发送端（在 start() 中注入）。
/// 用 once_cell 而非 OnceLock，兼容较老的 rustc。
static RELAY_UPDATE_TX: once_cell::sync::OnceCell<Sender> =
    once_cell::sync::OnceCell::new();

/// 记录热更新通道（由 RendezvousServer::start() 调用）。
fn set_relay_update_tx(tx: Sender) {
    let _ = RELAY_UPDATE_TX.set(tx);
}

/// 供集群 agent 调用：把调度后的中继列表热更新到正在运行的 hbbs，无需重启。
///
/// 走与启动时相同的 parse_relay_servers 路径，因此 relay_servers0
/// （健康检查基准）与 relay_servers（实际下发）会一起更新。
///
/// 列表**顺序即调度优先级**：api-server 已按分数排好序，选中继时按顺序优先，
/// 不再做轮转（轮转会让"人工权重/调度权重"在选路上完全看不出效果）。
pub fn apply_relay_list(list: Vec<String>) -> bool {
    if normalize_relay_entries(&list.join(",")).is_empty() {
        return false;
    }
    match RELAY_UPDATE_TX.get() {
        Some(tx) => try_queue_data(tx, Data::ScheduledRelayServers(list.join(","))),
        None => false,
    }
}

/// 供集群 agent 调用：从当前中继列表里剔除指定地址（管理员手动下线的中继）。
///
/// 为什么需要它：调度结果为空时 agent 按设计保留旧列表，于是"下线"永远不生效
/// （空列表分支不会去覆盖）。这里给一条**只减不增**的路径：把下线地址从保留的
/// 列表里删掉，删到空则保留原列表（避免把中继全清空导致客户端无中继可用）。
pub fn remove_relay_list(remove: Vec<String>) -> bool {
    if remove.is_empty() {
        return false;
    }
    match RELAY_UPDATE_TX.get() {
        Some(tx) => try_queue_data(tx, Data::RelayRemove(remove)),
        None => false,
    }
}
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
struct SafeWsSink {
    sink: WsSink,
    encrypt: Option<Encrypt>,
}

struct SafeTcpStreamSink {
    sink: TcpStreamSink,
    encrypt: Option<Encrypt>,
}
type SharedWsSink = Arc<Mutex<SafeWsSink>>;

enum Sink {
    // TcpStream(TcpStreamSink),
    // Ws(WsSink),
    Wss(SharedWsSink),
    Tss(SafeTcpStreamSink),
}

impl Sink {
    async fn send(&mut self, msg: &RendezvousMessage) -> bool {
        let Ok(mut bytes) = msg.write_to_bytes() else {
            return false;
        };
        match self {
            Sink::Wss(s) => {
                let mut s = s.lock().await;
                if let Some(key) = s.encrypt.as_mut() {
                    bytes = key.enc(&bytes);
                }
                s.sink
                    .send(tungstenite::Message::Binary(bytes.into()))
                    .await
                    .is_ok()
            }
            Sink::Tss(s) => {
                if let Some(key) = s.encrypt.as_mut() {
                    bytes = key.enc(&bytes);
                }
                s.sink.send(Bytes::from(bytes)).await.is_ok()
            }
        }
    }

    fn clone_ws(&self) -> Option<Sink> {
        match self {
            Sink::Wss(s) => Some(Sink::Wss(s.clone())),
            Sink::Tss(_) => None,
        }
    }
}
type Sender = mpsc::Sender<Data>;
type Receiver = mpsc::Receiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
#[derive(Clone, Debug, PartialEq, Eq)]
struct RelayInfo {
    address: String,
    capacity: i32,
}
type RelayInfos = Vec<RelayInfo>;

fn preferred_scheduled_relay<'a>(
    servers: &'a RelayServers,
    infos: &[RelayInfo],
    loads: &HashMap<String, i32>,
) -> Option<&'a str> {
    servers.iter().find_map(|address| {
        let capacity = infos.iter().find(|info| info.address == *address)?.capacity;
        let load = loads.get(&relay_connect_address(address)).copied().unwrap_or(0);
        (i64::from(load) * 10 < i64::from(capacity) * 8).then_some(address.as_str())
    })
}
/// Cached load: (host_with_port, connections)
type RelayLoads = Arc<Mutex<HashMap<String, i32>>>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
const MAX_RELAY_UUID_LEN: usize = 128;

// The peer sends this uuid to whatever relay_server names, so keep control bytes out of it.
fn validate_relay_uuid(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_RELAY_UUID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid relay UUID");
    }
    Ok(())
}

// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

fn relay_request_for_peer(request: RequestRelay, addr: SocketAddr) -> RequestRelay {
    RequestRelay {
        socket_addr: AddrMangle::encode(addr).into(),
        token: Default::default(),
        // The peer expects permission overrides and audit context to come from the server.
        control_permissions: MessageField::none(),
        controlled_context: MessageField::none(),
        ..request
    }
}

// An online query for about 5000 ids is the largest message a client sends here.
const DEFAULT_MAX_MESSAGE_KB: usize = 64;
// A knob that can be turned to unbounded is not a bound.
const MAX_MESSAGE_KB_CAP: usize = 64 << 10;
// tungstenite's default, so raising MAX_MESSAGE_KB does not widen a frame past it.
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
// Every connection pays its read buffer up front, and tungstenite's default is 128 KiB.
const WS_BUFFER_SIZE: usize = 8 << 10;
static MAX_MESSAGE: Lazy<usize> =
    Lazy::new(|| max_message_kb(&get_arg("MAX_MESSAGE_KB")) << 10);

fn max_message_kb(arg: &str) -> usize {
    match arg.parse::<usize>() {
        Ok(kb) if kb > 0 => kb.min(MAX_MESSAGE_KB_CAP),
        _ => DEFAULT_MAX_MESSAGE_KB,
    }
}

fn set_always_use_relay(value: &str) -> Result<(), ()> {
    match value.to_ascii_uppercase().as_str() {
        "Y" => {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
            Ok(())
        }
        "N" => {
            ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
            Ok(())
        }
        _ => Err(()),
    }
}

fn parse_relay_entry(value: &str) -> Option<RelayInfo> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (address, capacity) = if value.starts_with('[') {
        let bracket = value.find(']')?;
        let ip = &value[1..bracket];
        ip.parse::<Ipv6Addr>().ok()?;
        let suffix = &value[bracket + 1..];
        let parts: Vec<&str> = suffix.strip_prefix(':')?.split(':').collect();
        match parts.as_slice() {
            [port] => {
                port.parse::<u16>().ok()?;
                (value.to_owned(), 100)
            }
            [port, capacity] => {
                port.parse::<u16>().ok()?;
                (format!("[{}]:{}", ip, port), capacity.parse::<i32>().ok()?)
            }
            _ => return None,
        }
    } else {
        let colon_count = value.bytes().filter(|byte| *byte == b':').count();
        match colon_count {
            0 => (value.to_owned(), 100),
            1 => {
                let (host, port) = value.rsplit_once(':')?;
                if host.is_empty() {
                    return None;
                }
                port.parse::<u16>().ok()?;
                (value.to_owned(), 100)
            }
            2 => {
                let (address, capacity) = value.rsplit_once(':')?;
                let (host, port) = address.rsplit_once(':')?;
                if host.is_empty() {
                    return None;
                }
                port.parse::<u16>().ok()?;
                (address.to_owned(), capacity.parse::<i32>().ok()?)
            }
            _ => return None,
        }
    };
    if capacity <= 0 {
        return None;
    }
    Some(RelayInfo { address, capacity })
}

fn relay_connect_address(address: &str) -> String {
    if address.starts_with('[') || address.matches(':').count() == 1 {
        address.to_owned()
    } else {
        format!("{}:{}", address, config::RELAY_PORT)
    }
}

fn normalize_relay_entries(relay_servers: &str) -> RelayInfos {
    let mut infos = Vec::new();
    for entry in relay_servers.split(',') {
        match parse_relay_entry(entry) {
            Some(info)
                if !infos
                    .iter()
                    .any(|item: &RelayInfo| item.address == info.address) =>
            {
                infos.push(info);
            }
            Some(_) => {}
            None if !entry.trim().is_empty() => {
                log::warn!("Ignoring malformed relay server entry");
            }
            None => {}
        }
    }
    infos
}

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry {
    tm: Instant,
    from_ip: String,
    to_ip: String,
    to_id: String,
}
static PUNCH_REQS: Lazy<TokioMutex<VecDeque<PunchReqEntry>>> = Lazy::new(|| TokioMutex::new(VecDeque::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
static PUNCH_REQ_MAX: Lazy<usize> =
    Lazy::new(|| get_arg("MAX_PUNCH_REQUESTS").parse().unwrap_or(10_000));

async fn record_punch_req(from_ip: String, to_ip: String, to_id: String) {
    let max = *PUNCH_REQ_MAX;
    if max == 0 { return; }
    let mut lock = PUNCH_REQS.lock().await;
    let mut dup = false;
    for e in lock.iter().rev().take(30) { // only check recent tail subset for speed
        if e.from_ip == from_ip && e.to_id == to_id {
            if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC { dup = true; }
            break;
        }
    }
    if !dup {
        if lock.len() >= max { lock.pop_front(); }
        lock.push_back(PunchReqEntry { tm: Instant::now(), from_ip, to_ip, to_id });
    }
}

const PENDING_SINK_TTL_SEC: u64 = 60;
const HOUSEKEEPING_INTERVAL_SEC: u64 = 60;
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);
static DROPPED_INTERNAL_MESSAGES: AtomicUsize = AtomicUsize::new(0);

fn try_queue_data(tx: &Sender, data: Data) -> bool {
    match tx.try_send(data) {
        Ok(()) => true,
        Err(err) => {
            let dropped = DROPPED_INTERNAL_MESSAGES.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                log::warn!(
                    "Internal hbbs queue full/closed; dropped {} messages (latest: {})",
                    dropped,
                    err
                );
            }
            false
        }
    }
}

struct PendingSink {
    connection_id: u64,
    created_at: Instant,
    sink: Sink,
}

#[derive(Clone)]
struct WsRoute {
    connection_id: u64,
    sink: SharedWsSink,
}

static MUST_LOGIN: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionAuthError {
    LicenseMismatch,
    LoginRequired,
    InvalidToken,
    ServerMisconfigured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyExchangeError {
    InvalidKeyCount,
    InvalidPublicKeyLength,
    InvalidCiphertextLength,
    DecryptionFailed,
    InvalidSymmetricKeyLength,
}

fn validate_connection_auth(
    supplied_licence_key: &str,
    supplied_token: &str,
    configured_licence_key: &str,
    must_login: bool,
) -> Result<(), ConnectionAuthError> {
    validate_connection_auth_with(
        supplied_licence_key,
        supplied_token,
        configured_licence_key,
        must_login,
        jwt::is_configured(),
        |token| jwt::verify_token(token).is_ok(),
    )
}

fn validate_connection_auth_with(
    supplied_licence_key: &str,
    supplied_token: &str,
    configured_licence_key: &str,
    must_login: bool,
    jwt_configured: bool,
    verify_token: impl FnOnce(&str) -> bool,
) -> Result<(), ConnectionAuthError> {
    if !configured_licence_key.is_empty() && supplied_licence_key != configured_licence_key {
        return Err(ConnectionAuthError::LicenseMismatch);
    }
    if !must_login {
        return Ok(());
    }
    if !jwt_configured {
        return Err(ConnectionAuthError::ServerMisconfigured);
    }
    if supplied_token.is_empty() {
        return Err(ConnectionAuthError::LoginRequired);
    }
    if verify_token(supplied_token) {
        Ok(())
    } else {
        Err(ConnectionAuthError::InvalidToken)
    }
}

/// 在线 peer 数（最近 REG_TIMEOUT 内有注册/心跳）。
///
/// 由 io_loop 每 3s 从 PeerMap 刷新一次；集群 agent 心跳通过 [`online_peers`]
/// 注册的 getter 实时读取。原实现里 `node_agent::ONLINE_PEERS` 从未被写入，
/// hbbs 上报的 peers 恒为 0。
static ONLINE_PEERS: AtomicUsize = AtomicUsize::new(0);

/// 供 `node_agent::set_peers_getter` 注册的取值函数（必须是无捕获的 fn）。
pub fn online_peers() -> usize {
    ONLINE_PEERS.load(Ordering::Relaxed)
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Vec<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
    secure_tcp_pk_b: PublicKey,
    secure_tcp_sk_b: SecretKey,
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, PendingSink>>>,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    relay_infos: RelayInfos,
    cluster_relay_order: bool,
    relay_loads: RelayLoads,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
    ws_map: Arc<Mutex<HashMap<String, WsRoute>>>,
    relay_check_running: Arc<AtomicBool>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
}

impl RendezvousServer {
    pub fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        Self::start_with_bind(None, port, serial, key, rmem)
    }

    #[tokio::main(flavor = "multi_thread")]
    pub async fn start_with_bind(
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
    ) -> ResultType<()> {
        let (key, sk) = Self::get_server_sk(key)?;
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        let mut socket = create_udp_listener(bind_addr, port, rmem).await?;
        let internal_queue_capacity = get_arg("INTERNAL_QUEUE_CAPACITY")
            .parse::<usize>()
            .unwrap_or(8192)
            .clamp(256, 131_072);
        let (tx, mut rx) = mpsc::channel::<Data>(internal_queue_capacity);
        log::info!("INTERNAL_QUEUE_CAPACITY={}", internal_queue_capacity);
        set_relay_update_tx(tx.clone());
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask: Vec<Ipv4Network> = get_arg("mask")
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        let local_ip = if mask.is_empty() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        // For privacy use per connection key pair
        let (secure_tcp_pk_b, secure_tcp_sk_b) = box_::gen_keypair();
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            relay_infos: Default::default(),
            cluster_relay_order: false,
            relay_loads: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
                secure_tcp_pk_b,
                secure_tcp_sk_b,
            }),
            ws_map: Arc::new(Mutex::new(HashMap::new())),
            relay_check_running: Arc::new(AtomicBool::new(false)),
        };
        log::info!("masks ({}): {:?}", rs.inner.mask.len(), rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        let mut listener = create_tcp_listener(bind_addr, port).await?;
        let mut listener2 = create_tcp_listener(bind_addr, nat_port).await?;
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        log::info!("Listening on tcp/udp {}", listener.local_addr()?);
        log::info!(
            "Listening on tcp {}, extra port for NAT test",
            listener2.local_addr()?
        );
        log::info!("Listening on websocket {}", listener3.local_addr()?);
        log::info!("MAX_MESSAGE_KB={}", *MAX_MESSAGE >> 10);
        let test_addr = get_arg("TEST_HBBS");
        if get_arg("ALWAYS_USE_RELAY").to_uppercase() == "Y" {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );

        let must_login = get_arg("must-login");
        log::debug!("must_login={}", must_login);
        if must_login.to_uppercase() == "Y"
            || (must_login == ""
                && std::env::var("MUST_LOGIN")
                    .unwrap_or_default()
                    .to_uppercase()
                    == "Y")
        {
            MUST_LOGIN.store(true, Ordering::SeqCst);
        }

        log::info!(
            "MUST_LOGIN={}",
            if MUST_LOGIN.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        if MUST_LOGIN.load(Ordering::SeqCst) && !jwt::is_configured() {
            bail!("MUST_LOGIN=Y requires a non-empty RUSTDESK_API_JWT_KEY");
        }
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut listener_console,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(bind_addr, port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(bind_addr, port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(bind_addr, nat_port).await?;
                    }
                    LoopFailure::ConsoleListener => {
                        drop(listener_console.take());
                        listener_console = listen_console(bind_addr, nat_port as _).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(bind_addr, ws_port).await?;
                    }
                }
                // Avoid a hot recreate/error loop under EMFILE/ENFILE or other
                // persistent listener failures.
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        listener_console: &mut Option<TcpListener>,
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        let mut timer_housekeeping = interval(Duration::from_secs(HOUSEKEEPING_INTERVAL_SEC));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    ONLINE_PEERS.store(self.pm.online_count(REG_TIMEOUT).await, Ordering::Relaxed);
                    if self.relay_servers0.len() > 1
                        && self
                            .relay_check_running
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                            .is_ok()
                    {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        let running = self.relay_check_running.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                            running.store(false, Ordering::Release);
                        });
                    }
                }
                _ = timer_housekeeping.tick() => {
                    self.housekeeping().await;
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => { allow_err!(socket.send(msg.as_ref(), addr).await); }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); self.cluster_relay_order = false; }
                        Data::ScheduledRelayServers(rs) => { self.parse_relay_servers(&rs); self.cluster_relay_order = true; }
                        Data::RelayServers(baseline, rs, loads) => {
                            self.apply_relay_health(&baseline, rs, loads).await;
                        }
                        Data::RelayRemove(addrs) => { self.remove_relay_servers(&addrs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            if let Err(err) = self.handle_udp(&bytes, addr.into(), socket, key).await {
                                log::error!("udp failure: {}", err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = accept_or_pending(listener_console.as_ref()) => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("console listener.accept failed: {}", err);
                           return LoopFailure::ConsoleListener;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        key: &str,
    ) -> ResultType<()> {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let request_pk = self.update_addr(rp.id, addr).await;
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let response = self.handle_register_pk(rk, addr, false).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    if self.pm.is_in_memory(&ph.id).await {
                        self.handle_udp_punch_hole_request(addr, ph, key).await?;
                    } else {
                        // Keep database lookups off the UDP receive loop.
                        let mut me = self.clone();
                        let key = key.to_owned();
                        tokio::spawn(async move {
                            allow_err!(me.handle_udp_punch_hole_request(addr, ph, &key).await);
                        });
                    }
                }
                Some(rendezvous_message::Union::PunchHoleSent(_phs)) => {
                    // UDP PunchHoleSent is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::LocalAddr(_la)) => {
                    // UDP LocalAddr is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    // CRITICAL: respond to TestNatRequest over UDP so the client
                    // can learn its NAT external port for the punch socket.
                    // Without this, the client's test_udp_uat always reports
                    // port=0, causing it to fall back to TCP punch and breaking
                    // Phase 3 relay upgrade (Phase 3 STUN reports a different
                    // port than the actual punch socket, so the peer's packets
                    // never reach us).
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_test_nat_response(res);
                    socket.send(&msg_out, addr).await?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
        connection_id: u64,
        ws_peer_id: &mut Option<String>,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            // log::debug!("Received TCP message from {}: {:?}", addr, msg_in);
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let peer_id = rp.id.clone();
                        let mut request_pk = self.update_addr(peer_id.clone(), addr).await;
                        if ws {
                            let route_owner = self.ws_route_owner(&peer_id).await;
                            if route_owner.is_some_and(|owner| owner > connection_id) {
                                // A newer WebSocket already owns this RustDesk ID.
                                log::info!(
                                    "Closing superseded WebSocket connection {} for peer {}",
                                    connection_id,
                                    peer_id
                                );
                                return false;
                            }
                            if route_owner != Some(connection_id) {
                                // A WebSocket reconnect needs RegisterPk even when the
                                // persisted peer key/IP did not change, otherwise there is
                                // no route to this new connection.
                                request_pk = true;
                            }
                        }
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        Self::send_to_sink(sink, msg_out).await;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                        }
                        // WebSocket registration and heartbeats share a persistent connection.
                        return ws;
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    self.store_pending_sink(addr, sink, ws, connection_id).await;
                    allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(rf)) => {
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!(
                            "Drop RequestRelay from {addr}: {err} (length {})",
                            rf.uuid.len()
                        );
                        return false;
                    }
                    if let Err(err) = validate_connection_auth(
                        &rf.licence_key,
                        &rf.token,
                        key,
                        MUST_LOGIN.load(Ordering::SeqCst),
                    ) {
                        self.remove_pending_if_owner(addr, connection_id).await;
                        log::warn!(
                            "Relay request authorization failed from {} for peer {}: {:?}",
                            addr,
                            rf.id,
                            err
                        );
                        return false;
                    }
                    self.store_pending_sink(addr, sink, ws, connection_id).await;
                    let target_id = rf.id.clone();
                    if let Some(peer) = self.pm.get_in_memory(&target_id).await {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_request_relay(relay_request_for_peer(rf, addr));
                        let peer_addr = peer.read().await.socket_addr;
                        if !self.send_to_ws_peer(&target_id, &msg_out).await {
                            try_queue_data(&self.tx, Data::Msg(msg_out.into(), peer_addr));
                        }
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server) {
                        log::warn!(
                            "Drop RelayResponse from {addr}: {err} (length {})",
                            rr.uuid.len()
                        );
                        return false;
                    }
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    rr.socket_addr = Default::default();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip()).await;
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let peer_id = rk.id.clone();
                    let response = self.handle_register_pk(rk, addr, ws).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            return false;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            if ws {
                                if !self
                                    .register_ws_route(peer_id.clone(), connection_id, sink)
                                    .await
                                {
                                    return false;
                                }
                                if let Some(old_id) = ws_peer_id.replace(peer_id.clone()) {
                                    if old_id != peer_id {
                                        self.remove_ws_route_if_owner(&old_id, connection_id).await;
                                    }
                                }
                            }
                            return true;
                        }
                    }
                }
                Some(rendezvous_message::Union::KeyExchange(ex)) => {
                    if ws {
                        log::warn!(
                            "Rejecting KeyExchange received over WebSocket from {}",
                            addr
                        );
                        return false;
                    }
                    match derive_key_from_exchange(&ex, self.inner.secure_tcp_sk_b.0) {
                        Ok(key) => {
                            if let Some(Sink::Tss(s)) = sink.as_mut() {
                                s.encrypt = Some(Encrypt::new(key));
                                log::debug!("KeyExchange symmetric key successfully derived");
                                return true;
                            }
                            log::warn!("KeyExchange completed without a TCP sink for {}", addr);
                            return false;
                        }
                        Err(err) => {
                            log::warn!("Invalid KeyExchange from {}: {:?}", addr, err);
                            return false;
                        }
                    }
                }
                Some(rendezvous_message::Union::OnlineRequest(or)) => {
                    let states = self.peers_online_state(or.peers).await;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_online_response(OnlineResponse {
                        states: states.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                    // Windows clients can query presence repeatedly over the same WebSocket.
                    return ws;
                }
                _ => {}
            }
        }
        false
    }

    async fn peers_online_state(&mut self, peers: Vec<String>) -> BytesMut {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            let ws_online = self.has_live_ws_route(peer_id).await;
            let recently_registered = if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                (peer.read().await.last_reg_time.elapsed().as_millis() as i64) < REG_TIMEOUT
            } else {
                false
            };
            if recently_registered || ws_online {
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                states[states_idx] |= 0x01 << bit_idx;
            }
        }
        states
    }

    async fn handle_register_pk(
        &mut self,
        rk: RegisterPk,
        addr: SocketAddr,
        ws: bool,
    ) -> Result<register_pk_response::Result, register_pk_response::Result> {
        if rk.uuid.is_empty() || rk.pk.is_empty() {
            return Err(INVALID_ID_FORMAT);
        }
        let id = rk.id;
        let ip = addr.ip().to_string();
        if id.len() < 6 || id.len() > MAX_PEER_ID_LEN {
            return Err(UUID_MISMATCH);
        } else if !self.check_ip_blocker(&ip, &id).await {
            return Err(TOO_FREQUENT);
        }
        let peer = self.pm.get_or(&id).await;
        let (changed, ip_changed) = {
            let peer = peer.read().await;
            if peer.uuid.is_empty() {
                (true, false)
            } else {
                if peer.uuid == rk.uuid {
                    if peer.info.ip != ip && peer.pk != rk.pk {
                        log::warn!(
                            "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                            id,
                            ip,
                            rk.pk,
                            peer.info.ip,
                            peer.pk,
                        );
                        drop(peer);
                        return Err(UUID_MISMATCH);
                    }
                } else {
                    log::warn!(
                        "Peer {} uuid mismatch: {:?} vs {:?}",
                        id,
                        rk.uuid,
                        peer.uuid
                    );
                    drop(peer);
                    return Err(UUID_MISMATCH);
                }
                let ip_changed = peer.info.ip != ip;
                (
                    peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                    ip_changed,
                )
            }
        };
        if changed || !ws {
            let mut req_pk = peer.read().await.reg_pk;
            if req_pk.1.elapsed().as_secs() > 6 {
                req_pk.0 = 0;
            } else if req_pk.0 > 2 {
                return Err(TOO_FREQUENT);
            }
            req_pk.0 += 1;
            req_pk.1 = Instant::now();
            peer.write().await.reg_pk = req_pk;
        }
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                lock.insert(
                    id.clone(),
                    (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                );
            }
        }
        if changed {
            self.pm.update_pk(id, peer, addr, rk.uuid, rk.pk, ip).await;
        } else {
            // No key/UUID/IP change: refresh only volatile in-memory presence.
            // This avoids a DB UPDATE for every WebSocket RegisterPk.
            let mut peer = peer.write().await;
            peer.socket_addr = addr;
            peer.last_reg_time = Instant::now();
            peer.info.ip = ip;
        }
        Ok(register_pk_response::Result::OK)
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_pk_response(RegisterPkResponse {
        //     result: register_pk_response::Result::OK.into(),
        //     ..Default::default()
        // });
        // Ok(msg_out)
    }

    #[inline]
    async fn update_addr(&mut self, id: String, socket_addr: SocketAddr) -> bool {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        request_pk
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_peer_response(RegisterPeerResponse {
        //     request_pk,
        //     ..Default::default()
        // });
        // socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent<'a>(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server.clone(),
            is_udp: socket.is_some(),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr,
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        let mut ph = ph;
        match validate_connection_auth(
            &ph.licence_key,
            &ph.token,
            key,
            MUST_LOGIN.load(Ordering::SeqCst),
        ) {
            Ok(()) => {}
            Err(ConnectionAuthError::LicenseMismatch) => {
                log::warn!(
                    "Authentication failed from {} for peer {} - invalid key",
                    addr,
                    ph.id
                );
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            Err(ConnectionAuthError::LoginRequired) => {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: String::from("Connection failed, please login!"),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            Err(ConnectionAuthError::InvalidToken) => {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: String::from("Token error, please log out and log back in!"),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            Err(ConnectionAuthError::ServerMisconfigured) => {
                log::error!("Connection authorization is enabled without a JWT secret");
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: String::from("Connection authentication is unavailable"),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
        }
        let id = ph.id.clone();
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (registration_age_ms, peer_addr) = {
                let r = peer.read().await;
                (r.last_reg_time.elapsed().as_millis() as i64, r.socket_addr)
            };
            log::info!(
                "PunchHoleRequest for id={} forwarding to peer_addr={} (registration_age={}ms)",
                id,
                crate::common::normalize_socket_addr(peer_addr),
                registration_age_ms
            );
            let target_ws = self.has_live_ws_route(&id).await;
            if registration_age_ms >= REG_TIMEOUT && !target_ws {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            // A WebSocket endpoint cannot accept the raw TCP/UDP direct address
            // represented by this rendezvous correlation token. Force the relay
            // path whenever either endpoint uses WebSocket.
            if ws || target_ws {
                ph.nat_type = NatType::SYMMETRIC.into();
                ph.force_relay = true;
            }

            // record punch hole request (from addr -> peer id/peer_addr)
            record_punch_req(
                try_into_v4(addr).ip().to_string(),
                try_into_v4(peer_addr).ip().to_string(),
                id.clone(),
            )
            .await;

            let mut msg_out = RendezvousMessage::new();
            let is_lan = self.is_lan(addr);
            let peer_is_lan = self.is_lan(peer_addr);
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip()).await;
            // If A reported local_addrs and is_lan became true via those, we
            // cannot trust peer_is_lan (which only checks B's connection IP).
            // B might be in the same VPN but behind a different public IP.
            // Only force relay when both is_lan values are based on connection IPs.
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) || (peer_is_lan ^ is_lan) {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            let same_intranet: bool = !ws && !target_ws
                && (peer_is_lan && is_lan || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    relay_server,
                    udp_port: ph.udp_port,
                    force_relay: ph.force_relay,
                    upnp_port: ph.upnp_port,
                    ..Default::default()
                });
            }
            //
            Ok((msg_out, Some(peer_addr)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    async fn ws_route_owner(&self, peer_id: &str) -> Option<u64> {
        self.ws_map
            .lock()
            .await
            .get(peer_id)
            .map(|route| route.connection_id)
    }

    async fn register_ws_route(
        &self,
        peer_id: String,
        connection_id: u64,
        sink: &Option<Sink>,
    ) -> bool {
        let Some(Sink::Wss(ws_sink)) = sink.as_ref() else {
            return false;
        };
        let mut routes = self.ws_map.lock().await;
        if routes
            .get(&peer_id)
            .is_some_and(|route| route.connection_id > connection_id)
        {
            return false;
        }
        routes.insert(
            peer_id,
            WsRoute {
                connection_id,
                sink: ws_sink.clone(),
            },
        );
        true
    }

    async fn remove_ws_route_if_owner(&self, peer_id: &str, connection_id: u64) {
        let mut routes = self.ws_map.lock().await;
        if routes
            .get(peer_id)
            .is_some_and(|route| route.connection_id == connection_id)
        {
            routes.remove(peer_id);
        }
    }

    async fn has_live_ws_route(&self, peer_id: &str) -> bool {
        let mut routes = self.ws_map.lock().await;
        let stale = routes
            .get(peer_id)
            .is_some_and(|route| Arc::strong_count(&route.sink) <= 1);
        if stale {
            routes.remove(peer_id);
            return false;
        }
        routes.contains_key(peer_id)
    }

    async fn send_to_ws_peer(&self, peer_id: &str, msg: &RendezvousMessage) -> bool {
        let route = self.ws_map.lock().await.get(peer_id).cloned();
        let Some(route) = route else {
            return false;
        };
        let mut sink = Sink::Wss(route.sink.clone());
        if sink.send(msg).await {
            return true;
        }
        self.remove_ws_route_if_owner(peer_id, route.connection_id)
            .await;
        false
    }

    async fn store_pending_sink(
        &self,
        addr: SocketAddr,
        sink: &mut Option<Sink>,
        ws: bool,
        connection_id: u64,
    ) {
        let pending_sink = if ws {
            sink.as_ref().and_then(Sink::clone_ws)
        } else {
            sink.take()
        };
        if let Some(pending_sink) = pending_sink {
            self.tcp_punch.lock().await.insert(
                try_into_v4(addr),
                PendingSink {
                    connection_id,
                    created_at: Instant::now(),
                    sink: pending_sink,
                },
            );
        }
    }

    async fn remove_pending_if_owner(&self, addr: SocketAddr, connection_id: u64) {
        let key = try_into_v4(addr);
        let mut pending = self.tcp_punch.lock().await;
        if pending
            .get(&key)
            .is_some_and(|entry| entry.connection_id == connection_id)
        {
            pending.remove(&key);
        }
    }

    async fn housekeeping(&self) {
        self.tcp_punch
            .lock()
            .await
            .retain(|_, entry| entry.created_at.elapsed().as_secs() <= PENDING_SINK_TTL_SEC);
        self.ws_map
            .lock()
            .await
            .retain(|_, route| Arc::strong_count(&route.sink) > 1);
        IP_BLOCKER.lock().await.retain(|_, (a, b)| {
            a.1.elapsed().as_secs() <= IP_BLOCK_DUR || b.1.elapsed().as_secs() <= DAY_SECONDS
        });
        IP_CHANGES
            .lock()
            .await
            .retain(|_, value| value.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && value.1.len() > 1);

        let protected_ws_ids: HashSet<String> = self.ws_map.lock().await.keys().cloned().collect();
        let peer_cache_idle_sec = get_arg("PEER_CACHE_IDLE_SEC")
            .parse::<u64>()
            .unwrap_or(21_600)
            .clamp(300, 7 * DAY_SECONDS);
        let removed = self
            .pm
            .prune_idle(Duration::from_secs(peer_cache_idle_sec), &protected_ws_ids)
            .await;
        if removed > 0 {
            log::debug!("Pruned {} idle peers from in-memory cache", removed);
        }

        let mut punch_reqs = PUNCH_REQS.lock().await;
        punch_reqs.retain(|entry| entry.tm.elapsed().as_secs() <= DAY_SECONDS);
        if punch_reqs.len() > *PUNCH_REQ_MAX {
            let drain = punch_reqs.len() - *PUNCH_REQ_MAX;
            punch_reqs.drain(0..drain);
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let states = self.peers_online_state(peers).await;

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let pending = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        tokio::spawn(async move {
            let mut sink = pending.map(|entry| entry.sink);
            Self::send_to_sink(&mut sink, msg).await;
        });
    }

    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(sink) = sink.as_mut() {
            sink.send(&msg).await;
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let pending = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        let mut sink = pending.map(|entry| entry.sink);
        Self::send_to_sink(&mut sink, msg).await;
        Ok(())
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let target_id = ph.id.clone();
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(target_addr) = to_addr {
            if !self.send_to_ws_peer(&target_id, &msg).await {
                try_queue_data(&self.tx, Data::Msg(msg.into(), target_addr));
            }
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    #[inline]
    async fn handle_udp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        let target_id = ph.id.clone();
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, false).await?;
        match to_addr {
            Some(target_addr) => {
                if !self.send_to_ws_peer(&target_id, &msg).await {
                    try_queue_data(&self.tx, Data::Msg(msg.into(), target_addr));
                }
            }
            None => {
                try_queue_data(&self.tx, Data::Msg(msg.into(), addr));
            }
        }
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let infos = normalize_relay_entries(relay_servers);
        let rs: Vec<String> = infos.iter().map(|info| info.address.clone()).collect();
        self.relay_servers0 = Arc::new(rs.clone());
        self.relay_servers = self.relay_servers0.clone();
        self.relay_infos = infos;
    }

    async fn apply_relay_health(
        &mut self,
        baseline: &Arc<RelayServers>,
        servers: RelayServers,
        loads: HashMap<String, i32>,
    ) {
        if Arc::ptr_eq(baseline, &self.relay_servers0) {
            // Empty results must clear stale healthy relays and their old load values too.
            self.relay_servers = Arc::new(servers);
            *self.relay_loads.lock().await = loads;
        }
    }

    /// 从当前中继列表里剔除指定地址（管理员手动下线）。
    ///
    /// 与 `parse_relay_servers` 的区别：这里**只减不增**，且两处状态一起剔除
    /// （`relay_servers0` 是健康检查基准，只改 `relay_servers` 会在下次
    /// check_relay_servers 后把它加回来）。全部被剔除时保留原列表并告警：
    /// 中继全清空会让客户端彻底没有中继可用，比"下线没生效"更糟。
    fn remove_relay_servers(&mut self, addrs: &[String]) {
        let keep = |list: &RelayServers| -> RelayServers {
            list.iter()
                .filter(|s| !addrs.iter().any(|a| a == *s))
                .cloned()
                .collect()
        };
        let new0 = keep(&self.relay_servers0);
        if new0.is_empty() {
            log::warn!(
                "调度下线的中继 {:?} 覆盖了全部中继，保留原列表避免无中继可用",
                addrs
            );
            return;
        }
        let new_servers = keep(&self.relay_servers);
        // relay_infos 同步剔除，否则被下线地址的 capacity 会残留
        self.relay_infos
            .retain(|info| !addrs.iter().any(|a| a == &info.address));
        self.relay_servers0 = Arc::new(new0.clone());
        // relay_servers 可能被 check_relay_servers 换成只剩存活项的列表，
        // 剔除后为空说明原本就全部不存活，回落到新的基准列表。
        self.relay_servers = Arc::new(if new_servers.is_empty() {
            new0
        } else {
            new_servers
        });
        log::info!("已按调度剔除下线中继: {:?}", addrs);
    }

    async fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        let loads = self.relay_loads.lock().await.clone();
        if self.cluster_relay_order {
            if let Some(address) = preferred_scheduled_relay(&self.relay_servers, &self.relay_infos, &loads) {
                return address.to_owned();
            }
        }
        let known: Vec<(&str, i32, i32)> = self
            .relay_servers
            .iter()
            .filter_map(|address| {
                let info = self
                    .relay_infos
                    .iter()
                    .find(|info| info.address == *address)?;
                loads
                    .get(&relay_connect_address(address))
                    .copied()
                    .map(|load| (address.as_str(), load, info.capacity))
            })
            .collect();
        let mut candidates: Vec<&str> = if known.is_empty() {
            self.relay_servers.iter().map(String::as_str).collect()
        } else {
            let under: Vec<_> = known
                .iter()
                .copied()
                .filter(|(_, load, capacity)| i64::from(*load) * 10 < i64::from(*capacity) * 8)
                .collect();
            let pool = if under.is_empty() { &known } else { &under };
            let best = pool
                .iter()
                .map(|(_, load, capacity)| (i64::from(*load), i64::from(*capacity)))
                .min_by(|(load_a, cap_a), (load_b, cap_b)| (load_a * cap_b).cmp(&(load_b * cap_a)));
            pool.iter()
                .filter(|(_, load, capacity)| {
                    best.is_some_and(|(best_load, best_capacity)| {
                        i64::from(*load) * best_capacity == best_load * i64::from(*capacity)
                    })
                })
                .map(|(address, _, _)| *address)
                .collect()
        };
        if candidates.is_empty() {
            return String::new();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % candidates.len();
        candidates.swap_remove(i).to_string()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur) [Y|N]",
                    "test-geo(tg) <ip1> <ip2>",
                    "must-login(ml) [Y|N]",
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    try_queue_data(&self.tx, Data::RelayServers0(rs.to_owned()));
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg {
                    lock.clear();
                } else {
                    let start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds
                        .next()
                        .and_then(|x| x.parse::<usize>().ok())
                        .unwrap_or(10);
                    if page_size == 0 {
                        page_size = 10;
                    }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(
                            res,
                            "{} {} -> {}@{}",
                            event_iso, e.from_ip, e.to_id, e.to_ip
                        );
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if set_always_use_relay(rs).is_err() {
                        let _ = writeln!(res, "Usage: always-use-relay [Y|N]");
                    }
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b).await);
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a).await);
                        }
                    }
                }
            }
            Some("must-login" | "ml") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        if jwt::is_configured() {
                            MUST_LOGIN.store(true, Ordering::SeqCst);
                        } else {
                            let _ = writeln!(
                                res,
                                "Cannot enable MUST_LOGIN: RUSTDESK_API_JWT_KEY is empty"
                            );
                        }
                    } else {
                        MUST_LOGIN.store(false, Ordering::SeqCst);
                    }
                } else {
                    let _ = writeln!(res, "MUST_LOGIN: {:?}", MUST_LOGIN.load(Ordering::SeqCst));
                }
            }
            _ => {}
        }
        res
    }

    /// Handles loopback console requests and external NAT or online-status queries.
    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = timeout(1000, stream.write_all(res.as_bytes()))
                            .await
                            .unwrap_or_else(|elapsed| Err(elapsed.into()))
                        {
                            log::warn!("Failed to send the console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream.codec_mut().set_max_packet_length(*MAX_MESSAGE);
        tokio::spawn(async move {
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    /// Processes rendezvous messages on an accepted TCP or WebSocket connection.
    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let connection_id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        let mut ws_peer_id: Option<String> = None;
        let mut sink;
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                addr = crate::common::forwarded_client_addr(addr, headers);
                Ok(response)
            };
            let ws_config = tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(*MAX_MESSAGE))
                .max_frame_size(Some((*MAX_MESSAGE).min(WS_DEFAULT_MAX_FRAME_SIZE)))
                .read_buffer_size(WS_BUFFER_SIZE)
                .write_buffer_size(WS_BUFFER_SIZE);
            let ws_stream = timeout(
                30_000,
                tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
            )
            .await??;
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Wss(Arc::new(Mutex::new(SafeWsSink {
                sink: a,
                encrypt: None,
            }))));
            let ws_idle_timeout_ms = get_arg("WS_IDLE_TIMEOUT_MS")
                .parse::<u64>()
                .unwrap_or(120_000)
                .clamp(30_000, 3_600_000);
            loop {
                match timeout(ws_idle_timeout_ms, b.next()).await {
                    Ok(Some(Ok(tungstenite::Message::Binary(bytes)))) => {
                        if !self
                            .handle_tcp(
                                &bytes,
                                &mut sink,
                                addr,
                                key,
                                ws,
                                connection_id,
                                &mut ws_peer_id,
                            )
                            .await
                        {
                            break;
                        }
                    }
                    Ok(Some(Ok(tungstenite::Message::Ping(payload)))) => {
                        if let Some(Sink::Wss(ws_sink)) = sink.as_ref() {
                            let mut ws_sink = ws_sink.lock().await;
                            if ws_sink
                                .sink
                                .send(tungstenite::Message::Pong(payload))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    Ok(Some(Ok(tungstenite::Message::Close(_)))) | Ok(None) => break,
                    Ok(Some(Err(err))) => {
                        log::debug!("WebSocket read from {} failed: {}", addr, err);
                        break;
                    }
                    Err(_) => {
                        log::debug!("WebSocket connection {} idle timeout", addr);
                        break;
                    }
                    _ => {}
                }
            }
        } else {
            let mut framed = Framed::new(stream, BytesCodec::new());
            framed.codec_mut().set_max_packet_length(*MAX_MESSAGE);
            let (a, mut b) = framed.split();
            sink = Some(Sink::Tss(SafeTcpStreamSink {
                sink: a,
                encrypt: None,
            }));
            // Avoid key exchange if answering on nat helper port
            if !key.is_empty() {
                self.key_exchange_phase1(addr, &mut sink).await;
            }
            while let Ok(Some(Ok(mut bytes))) = timeout(30_000, b.next()).await {
                // log::debug!("receive tcp data from {:?} {:?}", addr, bytes);
                if let Some(Sink::Tss(s)) = sink.as_mut() {
                    if let Some(key) = s.encrypt.as_mut() {
                        if let Err(err) = key.dec(&mut bytes) {
                            log::error!("dec tcp data from {:?} err: {:?}", addr, err);
                            break;
                        }
                    }
                }
                if !self
                    .handle_tcp(
                        &bytes,
                        &mut sink,
                        addr,
                        key,
                        ws,
                        connection_id,
                        &mut ws_peer_id,
                    )
                    .await
                {
                    break;
                }
            }
        }
        self.remove_pending_if_owner(addr, connection_id).await;
        if let Some(peer_id) = ws_peer_id.as_deref() {
            self.remove_ws_route_if_owner(peer_id, connection_id).await;
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> ResultType<(String, Option<sign::SecretKey>)> {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0)?;
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        Ok((key, out_sk))
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        match addr {
            SocketAddr::V4(v4) => {
                let ip = *v4.ip();
                self.inner.mask.iter().any(|network| network.contains(ip))
            }
            SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4() {
                    self.inner.mask.iter().any(|network| network.contains(v4))
                } else {
                    false
                }
            }
        }
    }

    async fn key_exchange_phase1(&mut self, addr: SocketAddr, sink: &mut Option<Sink>) {
        let mut msg_out = RendezvousMessage::new();
        log::debug!("KeyExchange phase 1: send our pk for this tcp connection in a message signed with our server key");
        let sk = &self.inner.sk;
        match sk {
            Some(sk) => {
                let our_pk_b = self.inner.secure_tcp_pk_b.clone();
                let sm = sign::sign(&our_pk_b.0, &sk);

                let bytes_sm = Bytes::from(sm);
                msg_out.set_key_exchange(KeyExchange {
                    keys: vec![bytes_sm],
                    ..Default::default()
                });
                log::trace!(
                    "KeyExchange {:?} -> bytes: {:?}",
                    addr,
                    hex::encode(Bytes::from(msg_out.write_to_bytes().unwrap()))
                );
                Self::send_to_sink(sink, msg_out).await;
            }
            None => {}
        }
    }
}

async fn read_relay_load(stream: &mut TcpStream) -> std::io::Result<Option<i32>> {
    use hbb_common::tokio::io::AsyncReadExt;
    let mut buffer = [0u8; 128];
    let mut length = 0;
    while length < buffer.len() {
        let received = stream.read(&mut buffer[length..]).await?;
        if received == 0 {
            break;
        }
        length += received;
        match serde_json::from_slice::<serde_json::Value>(&buffer[..length]) {
            Ok(value) => return Ok(value["connections"].as_u64().and_then(|value| i32::try_from(value).ok())),
            Err(error) if error.is_eof() => {}
            Err(_) => break,
        }
    }
    Ok(None)
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    // 存活结果按 rs0 的**下标**回填，而不是"探测完就 push"。
    // 早先的写法顺序 = 探测完成先后，等于把 api-server 排好的调度顺序彻底打乱，
    // 于是人工权重/调度权重在最终选路上看不出任何效果。
    let alive: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(vec![None; rs0.len()]));
    let loads = Arc::new(Mutex::new(HashMap::new()));
    for (i, x) in rs0.iter().enumerate() {
        let host = relay_connect_address(x);
        let alive = alive.clone();
        let loads = loads.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            // Check relay liveness via FramedStream (existing behavior)
            let is_alive = FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT).await.is_ok();
            if is_alive {
                if let Some(slot) = alive.lock().await.get_mut(i) {
                    *slot = Some(x);
                }
                // Query load via raw TCP (send 0x00, read JSON response)
                // Use raw TcpStream because FramedStream adds length-delimited framing
                use hbb_common::tokio::io::AsyncWriteExt;
                if let Ok(Ok(mut raw)) =
                    hbb_common::timeout(2_000, hbb_common::tokio::net::TcpStream::connect(&host))
                        .await
                {
                    let _ = hbb_common::timeout(2_000, raw.write_all(&[0x00])).await;
                    if let Ok(Ok(Some(connections))) = hbb_common::timeout(2000, read_relay_load(&mut raw)).await {
                        loads.lock().await.insert(host, connections);
                    }
                }
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    // 按调度顺序收集存活项（下标顺序 = rs0 顺序）
    let rs: RelayServers = {
        let slots = alive.lock().await;
        slots.iter().flatten().cloned().collect()
    };
    let loads = std::mem::take(&mut *loads.lock().await);
    try_queue_data(&tx, Data::RelayServers(rs0, rs, loads));
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

async fn create_udp_listener(
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
) -> ResultType<FramedSocket> {
    if let Some(bind_addr) = bind_addr {
        let addr = SocketAddr::new(bind_addr, port as _);
        return FramedSocket::new_reuse(&addr, true, rmem).await;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

#[inline]
async fn create_tcp_listener(bind_addr: Option<IpAddr>, port: i32) -> ResultType<TcpListener> {
    let s = listen_tcp(bind_addr, port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

fn derive_key_from_exchange(
    ex: &KeyExchange,
    our_sk_b: [u8; 32],
) -> Result<secretbox::Key, KeyExchangeError> {
    if ex.keys.len() != 2 {
        return Err(KeyExchangeError::InvalidKeyCount);
    }
    if ex.keys[0].len() != 32 {
        log::warn!(
            "Invalid KeyExchange public key length: {}",
            ex.keys[0].len()
        );
        return Err(KeyExchangeError::InvalidPublicKeyLength);
    }
    if ex.keys[1].len() != 48 {
        log::warn!(
            "Invalid KeyExchange ciphertext length: {}",
            ex.keys[1].len()
        );
        return Err(KeyExchangeError::InvalidCiphertextLength);
    }
    let their_pk = ex.keys[0]
        .as_ref()
        .try_into()
        .map_err(|_| KeyExchangeError::InvalidPublicKeyLength)?;
    let encrypted_key = ex.keys[1]
        .as_ref()
        .try_into()
        .map_err(|_| KeyExchangeError::InvalidCiphertextLength)?;
    let symmetric_key = get_symmetric_key_from_msg(our_sk_b, their_pk, encrypted_key)?;
    secretbox::Key::from_slice(&symmetric_key).ok_or(KeyExchangeError::InvalidSymmetricKeyLength)
}

fn get_symmetric_key_from_msg(
    our_sk_b: [u8; 32],
    their_pk_b: [u8; 32],
    sealed_value: &[u8; 48],
) -> Result<[u8; 32], KeyExchangeError> {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sk = box_::SecretKey(our_sk_b);
    let key = box_::open(sealed_value, &nonce, &their_pk_b, &sk)
        .map_err(|_| KeyExchangeError::DecryptionFailed)?;
    if key.len() != secretbox::KEYBYTES {
        return Err(KeyExchangeError::InvalidSymmetricKeyLength);
    }
    key.as_slice()
        .try_into()
        .map_err(|_| KeyExchangeError::InvalidSymmetricKeyLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    static PUNCH_TEST_LOCK: Mutex<()> = Mutex::const_new(());
    static RELAY_TOGGLE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    async fn test_server() -> (tempfile::TempDir, RendezvousServer, Receiver) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("peers.sqlite3");
        let db = crate::database::Database::new(path.to_str().unwrap()).await.unwrap();
        let (tx, rx) = mpsc::channel(64);
        let (public, secret) = box_::gen_keypair();
        let server = RendezvousServer {
            tcp_punch: Default::default(),
            pm: PeerMap::with_database(db),
            tx,
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            relay_infos: Default::default(),
            cluster_relay_order: false,
            relay_loads: Default::default(),
            rendezvous_servers: Default::default(),
            inner: Arc::new(Inner {
                serial: 0, version: String::new(), software_url: String::new(),
                mask: Vec::new(), local_ip: String::new(), sk: None,
                secure_tcp_pk_b: public, secure_tcp_sk_b: secret,
            }),
            ws_map: Default::default(),
            relay_check_running: Arc::new(AtomicBool::new(false)),
        };
        (directory, server, rx)
    }

    async fn websocket_sink() -> (Sink, tokio_tungstenite::WebSocketStream<TcpStream>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = async {
            let (stream, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (sink, _read) = ws.split();
            Sink::Wss(Arc::new(Mutex::new(SafeWsSink { sink, encrypt: None })))
        };
        let connect = async {
            let stream = TcpStream::connect(addr).await.unwrap();
            tokio_tungstenite::client_async(format!("ws://{addr}"), stream).await.unwrap().0
        };
        tokio::join!(accept, connect)
    }

    #[tokio::test]
    async fn relay_load_queries_accept_fragmented_json_and_preserve_configured_order() {
        use hbb_common::tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut addresses = Vec::new();
        let mut responders = Vec::new();
        for (connections, delay) in [(7, 0.1), (2, 0.0)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addresses.push(listener.local_addr().unwrap().to_string());
            responders.push(tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let mut query = [0];
                    if client.read(&mut query).await.unwrap() == 1 {
                        assert_eq!(query[0], 0);
                        hbb_common::sleep(delay).await;
                        client.write_all(b"{\"connections\": ").await.unwrap();
                        hbb_common::sleep(0.01).await;
                        client.write_all(format!("{connections}}}").as_bytes()).await.unwrap();
                    }
                }
            }));
        }
        let original = Arc::new(addresses.clone());
        let (tx, mut rx) = mpsc::channel(1);
        check_relay_servers(original.clone(), tx).await;
        let Data::RelayServers(baseline, alive, loads) = rx.recv().await.unwrap() else { panic!("expected one atomic health/load update"); };
        assert!(Arc::ptr_eq(&baseline, &original));
        assert_eq!(alive, addresses);
        assert_eq!(loads[&addresses[0]], 7);
        assert_eq!(loads[&addresses[1]], 2);
        for responder in responders {
            responder.await.unwrap();
        }
    }

    #[tokio::test]
    async fn malformed_and_oversized_relay_load_responses_are_ignored() {
        use hbb_common::tokio::io::AsyncWriteExt;
        for response in [b"{\"connections\": -1}".to_vec(), b"{\"connections\": 2147483648}".to_vec(),
            b"not json".to_vec(), b"{\"other\": 1}".to_vec(), b"{\"connections\": \"7\"}".to_vec(), vec![b' '; 256], b"{\"connections\":".to_vec()] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let writer = tokio::spawn(async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                peer.write_all(&response).await.unwrap();
            });
            let mut reader = TcpStream::connect(address).await.unwrap();
            assert_eq!(read_relay_load(&mut reader).await.unwrap(), None);
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn server_keys_sign_peer_identity_and_lan_masks_cover_mapped_addresses() {
        let (_directory, mut server, _rx) = test_server().await;
        let (public, secret) = sign::gen_keypair();
        let supplied = base64::encode(&secret.0);
        let (key, loaded) = RendezvousServer::get_server_sk(&supplied).unwrap();
        assert_eq!(key, base64::encode(public));
        assert_eq!(loaded.unwrap().0, secret.0);
        assert!(RendezvousServer::get_server_sk(&key).unwrap().1.is_none());
        let mut inner = (*server.inner).clone();
        inner.sk = Some(secret);
        inner.mask = vec!["192.0.2.0/24".parse().unwrap()];
        server.inner = Arc::new(inner);
        let peer = server.pm.get_or("signed-peer").await;
        peer.write().await.pk = vec![7; 32].into();
        assert!(server.get_pk("", "signed-peer".into()).await.is_empty());
        assert!(server.get_pk("1.2.3", "missing-peer".into()).await.is_empty());
        let signed = server.get_pk("1.2.3", "signed-peer".into()).await;
        let message = sign::verify(&signed, &public).unwrap();
        let identity = hbb_common::message_proto::IdPk::parse_from_bytes(&message).unwrap();
        assert_eq!(identity.id, "signed-peer");
        assert_eq!(&identity.pk[..], &[7; 32]);
        for (address, expected) in [("192.0.2.10:24000", true), ("[::ffff:192.0.2.10]:24000", true),
            ("198.51.100.10:24000", false), ("[2001:db8::1]:24000", false)] {
            assert_eq!(server.is_lan(address.parse().unwrap()), expected);
        }
    }

    #[tokio::test]
    async fn failed_health_checks_clear_relays_and_loads_without_losing_configuration() {
        let (_directory, mut server, mut rx) = test_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        drop(listener);
        server.parse_relay_servers(&address);
        server.relay_loads.lock().await.insert(address.clone(), 42);
        check_relay_servers(server.relay_servers0.clone(), server.tx.clone()).await;
        match rx.recv().await.unwrap() {
            Data::RelayServers(baseline, relays, loads) => server.apply_relay_health(&baseline, relays, loads).await,
            other => panic!("unexpected update: {other:?}"),
        }
        assert!(server.relay_servers.is_empty());
        assert!(server.relay_loads.lock().await.is_empty());
        assert_eq!(&*server.relay_servers0, &[address]);
        assert_eq!(server.relay_infos.len(), 1);
    }

    #[tokio::test]
    async fn stale_health_checks_cannot_restore_removed_relays_or_loads() {
        let (_directory, mut server, _rx) = test_server().await;
        server.parse_relay_servers("relay-a:21117:25,relay-b:21117:75");
        let old = server.relay_servers0.clone();
        server.remove_relay_servers(&["relay-a:21117".to_owned()]);
        let current_loads = HashMap::from([("relay-b:21117".to_owned(), 5)]);
        *server.relay_loads.lock().await = current_loads.clone();
        server.apply_relay_health(&old, (*old).clone(), HashMap::new()).await;
        assert_eq!(&*server.relay_servers, &["relay-b:21117"]);
        assert_eq!(*server.relay_loads.lock().await, current_loads);
        assert_eq!(server.relay_infos, vec![RelayInfo { address: "relay-b:21117".to_owned(), capacity: 75 }]);
        server.parse_relay_servers("relay-c:21117:100");
        server.apply_relay_health(&old, (*old).clone(), HashMap::new()).await;
        assert_eq!(&*server.relay_servers, &["relay-c:21117"]);
    }

    #[tokio::test]
    async fn local_selection_and_relay_toggle_preserve_capacity_configuration() {
        let _guard = RELAY_TOGGLE_TEST_LOCK.lock().unwrap();
        let (_directory, mut server, mut rx) = test_server().await;
        server.parse_relay_servers("relay:21117:25,relay:21118:100");
        *server.relay_loads.lock().await = HashMap::from([
            ("relay:21117".to_owned(), 20), ("relay:21118".to_owned(), 10),
        ]);
        assert_eq!(server.get_relay_server(Ipv4Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()).await, "relay:21118");
        let configured = server.relay_servers0.clone();
        server.check_cmd("aur Y").await;
        server.check_cmd("aur invalid").await;
        server.check_cmd("aur N").await;
        assert!(Arc::ptr_eq(&configured, &server.relay_servers0));
        assert_eq!(server.relay_infos[0].capacity, 25);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn udp_punch_requests_keep_authentication_and_forwarding() {
        let _guard = PUNCH_TEST_LOCK.lock().await;
        let (_directory, mut server, mut rx) = test_server().await;
        let peer = server.pm.get_or("peer-udp").await;
        let peer_addr: SocketAddr = "192.0.2.10:24000".parse().unwrap();
        { let mut peer = peer.write().await; peer.socket_addr = peer_addr; peer.last_reg_time = Instant::now(); }
        let source: SocketAddr = "198.51.100.10:24001".parse().unwrap();
        let mut socket = create_udp_listener(Some(Ipv4Addr::LOCALHOST.into()), 0, 0).await.unwrap();
        for (supplied, allowed) in [("wrong-key", false), ("test-key", true)] {
            let mut msg = RendezvousMessage::new();
            msg.set_punch_hole_request(PunchHoleRequest {
                id: "peer-udp".to_owned(), licence_key: supplied.to_owned(), ..Default::default()
            });
            server.handle_udp(&BytesMut::from(msg.write_to_bytes().unwrap().as_slice()), source, &mut socket, "test-key").await.unwrap();
            let Data::Msg(reply, destination) = rx.recv().await.unwrap() else { panic!("expected UDP reply"); };
            if allowed {
                assert_eq!(destination, peer_addr);
                assert!(matches!(reply.union, Some(rendezvous_message::Union::PunchHole(_))));
            } else {
                assert_eq!(destination, source);
                let Some(rendezvous_message::Union::PunchHoleResponse(response)) = reply.union else { panic!("expected auth failure"); };
                assert_eq!(response.failure.enum_value().unwrap(), punch_hole_response::Failure::LICENSE_MISMATCH);
            }
        }
    }

    #[tokio::test]
    async fn a_websocket_target_on_the_same_ip_always_uses_the_relay_path() {
        let _guard = PUNCH_TEST_LOCK.lock().await;
        let (_directory, mut server, _rx) = test_server().await;
        let peer = server.pm.get_or("websocket-target").await;
        let address: SocketAddr = "192.0.2.10:24000".parse().unwrap();
        peer.write().await.socket_addr = address;
        let (sink, _client) = websocket_sink().await;
        let sink = Some(sink);
        assert!(server.register_ws_route("websocket-target".into(), 1, &sink).await);
        let request = PunchHoleRequest { id: "websocket-target".into(), licence_key: "test-key".into(), ..Default::default() };
        let (response, destination) = server.handle_punch_hole_request("192.0.2.10:24001".parse().unwrap(), request, "test-key", false).await.unwrap();
        assert_eq!(destination, Some(address));
        let Some(rendezvous_message::Union::PunchHole(punch)) = response.union else { panic!("a WebSocket target must not receive FetchLocalAddr"); };
        assert!(punch.force_relay);
        assert_eq!(punch.nat_type.enum_value().unwrap(), NatType::SYMMETRIC);
    }

    #[tokio::test]
    async fn websocket_presence_survives_heartbeats_and_repeated_queries() {
        let (_directory, mut server, _rx) = test_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut connection_server = server.clone();
        let connection = tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            connection_server.handle_listener_inner(stream, addr, "", true).await.unwrap();
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut client, _) = tokio_tungstenite::client_async(format!("ws://{address}"), stream).await.unwrap();
        let id = "presence-heartbeat-peer";
        let mut msg = RendezvousMessage::new();
        msg.set_register_peer(RegisterPeer { id: id.into(), ..Default::default() });
        client.send(tungstenite::Message::Binary(msg.write_to_bytes().unwrap().into())).await.unwrap();
        let reply = timeout(1000, client.next()).await.unwrap().unwrap().unwrap().into_data();
        let reply = RendezvousMessage::parse_from_bytes(&reply).unwrap();
        let Some(rendezvous_message::Union::RegisterPeerResponse(reply)) = reply.union else { panic!("expected initial registration response"); };
        assert!(reply.request_pk);

        msg.set_register_pk(RegisterPk {
            id: id.into(), uuid: vec![1; 16].into(), pk: vec![2; 32].into(), ..Default::default()
        });
        client.send(tungstenite::Message::Binary(msg.write_to_bytes().unwrap().into())).await.unwrap();
        let reply = timeout(1000, client.next()).await.unwrap().unwrap().unwrap().into_data();
        let reply = RendezvousMessage::parse_from_bytes(&reply).unwrap();
        let Some(rendezvous_message::Union::RegisterPkResponse(reply)) = reply.union else { panic!("expected registration response"); };
        assert_eq!(reply.result.enum_value().unwrap(), register_pk_response::Result::OK);

        msg.set_register_peer(RegisterPeer { id: id.into(), ..Default::default() });
        client.send(tungstenite::Message::Binary(msg.write_to_bytes().unwrap().into())).await.unwrap();
        let reply = timeout(1000, client.next()).await.unwrap().unwrap().unwrap().into_data();
        let reply = RendezvousMessage::parse_from_bytes(&reply).unwrap();
        let Some(rendezvous_message::Union::RegisterPeerResponse(reply)) = reply.union else { panic!("expected heartbeat response"); };
        assert!(!reply.request_pk);

        // A live WebSocket must preserve presence even after the UDP registration timeout.
        let peer = server.pm.get_in_memory(id).await.unwrap();
        peer.write().await.last_reg_time = Instant::now() - Duration::from_millis(REG_TIMEOUT as u64 + 1);
        msg.set_online_request(OnlineRequest { peers: vec![id.into(), "missing-peer".into()], ..Default::default() });
        for _ in 0..2 {
            client.send(tungstenite::Message::Binary(msg.write_to_bytes().unwrap().into())).await.unwrap();
            let reply = timeout(1000, client.next()).await.unwrap().unwrap().unwrap().into_data();
            let reply = RendezvousMessage::parse_from_bytes(&reply).unwrap();
            let Some(rendezvous_message::Union::OnlineResponse(reply)) = reply.union else { panic!("expected presence response"); };
            assert_eq!(&reply.states[..], &[0x80]);
        }
        client.close(None).await.unwrap();
        timeout(1000, connection).await.unwrap().unwrap();
        assert!(!server.has_live_ws_route(id).await);
        assert_eq!(&server.peers_online_state(vec![id.into()]).await[..], &[0]);
    }

    #[tokio::test]
    async fn websocket_replacement_survives_old_cleanup_and_reports_presence() {
        let (_directory, mut server, _rx) = test_server().await;
        let (old_sink, _old_client) = websocket_sink().await;
        let (new_sink, mut new_client) = websocket_sink().await;
        let old_sink = Some(old_sink);
        let new_sink = Some(new_sink);
        assert!(server.register_ws_route("peer-ws".into(), 1, &old_sink).await);
        assert!(server.register_ws_route("peer-ws".into(), 2, &new_sink).await);
        assert!(!server.register_ws_route("peer-ws".into(), 1, &old_sink).await);
        server.remove_ws_route_if_owner("peer-ws", 1).await;
        assert_eq!(&server.peers_online_state(vec!["peer-ws".into()]).await[..], &[0x80]);
        let mut msg = RendezvousMessage::new();
        msg.set_register_peer_response(RegisterPeerResponse::default());
        assert!(server.send_to_ws_peer("peer-ws", &msg).await);
        let received = timeout(1000, new_client.next()).await.unwrap().unwrap().unwrap().into_data();
        assert_eq!(RendezvousMessage::parse_from_bytes(&received).unwrap(), msg);
        drop(new_sink);
        assert!(!server.has_live_ws_route("peer-ws").await);
        assert_eq!(&server.peers_online_state(vec!["peer-ws".into()]).await[..], &[0]);
    }

    #[tokio::test]
    async fn pending_sinks_keep_the_new_owner_and_expire_stale_entries() {
        let (_directory, server, _rx) = test_server().await;
        let (sink, _client) = websocket_sink().await;
        let mut sink = Some(sink);
        let mapped: SocketAddr = "[::ffff:192.0.2.10]:24000".parse().unwrap();
        let plain = try_into_v4(mapped);
        server.store_pending_sink(mapped, &mut sink, true, 1).await;
        server.store_pending_sink(plain, &mut sink, true, 2).await;
        server.remove_pending_if_owner(mapped, 1).await;
        assert_eq!(server.tcp_punch.lock().await.get(&plain).unwrap().connection_id, 2);
        server.tcp_punch.lock().await.get_mut(&plain).unwrap().created_at = Instant::now() - Duration::from_secs(PENDING_SINK_TTL_SEC + 1);
        server.housekeeping().await;
        assert!(server.tcp_punch.lock().await.is_empty());
    }

    #[tokio::test]
    async fn long_offline_peers_stay_offline_and_do_not_inflate_metrics() {
        let (_directory, mut server, _rx) = test_server().await;
        for days in [25, 30, 50] {
            let peer = server.pm.get_or(&format!("offline-{days}")).await;
            peer.write().await.last_reg_time = Instant::now() - Duration::from_secs(days * 86400);
        }
        let current = server.pm.get_or("online-peer").await;
        current.write().await.last_reg_time = Instant::now();
        assert_eq!(&server.peers_online_state(vec!["offline-25".into(), "offline-30".into(), "offline-50".into(), "online-peer".into()]).await[..], &[0x10]);
        assert_eq!(server.pm.online_count(REG_TIMEOUT).await, 1);
    }

    #[tokio::test]
    async fn pruning_preserves_persisted_keys_and_active_or_protected_peers() {
        let (_directory, server, _rx) = test_server().await;
        let guid = server.pm.db.insert_peer("persisted-peer", b"test-uuid", &[7; 32], "{}").await.unwrap();
        let persisted = server.pm.get("persisted-peer").await.unwrap();
        persisted.write().await.last_reg_time = Instant::now() - Duration::from_secs(600);
        drop(persisted);
        let active = server.pm.get_or("active-peer").await;
        active.write().await.last_reg_time = Instant::now() - Duration::from_secs(600);
        let protected = server.pm.get_or("protected-peer").await;
        protected.write().await.last_reg_time = Instant::now() - Duration::from_secs(600);
        drop(protected);
        let protected_ids = HashSet::from(["protected-peer".to_owned()]);
        assert_eq!(server.pm.prune_idle(Duration::from_secs(300), &protected_ids).await, 1);
        assert!(!server.pm.is_in_memory("persisted-peer").await);
        assert!(server.pm.is_in_memory("active-peer").await);
        assert!(server.pm.is_in_memory("protected-peer").await);
        let reloaded = server.pm.get("persisted-peer").await.unwrap();
        let reloaded = reloaded.read().await;
        assert_eq!(reloaded.guid, guid);
        assert_eq!(&reloaded.uuid[..], b"test-uuid");
        assert_eq!(&reloaded.pk[..], &[7; 32]);
    }

    #[tokio::test]
    async fn peer_id_bounds_cover_udp_tcp_and_websocket_registration() {
        let (_directory, mut server, mut rx) = test_server().await;
        let addr: SocketAddr = "127.0.0.1:24000".parse().unwrap();
        let mut socket = create_udp_listener(Some(Ipv4Addr::LOCALHOST.into()), 0, 0).await.unwrap();
        let too_long = "a".repeat(MAX_PEER_ID_LEN + 1);
        let invalid_peer = server.pm.get_or(&too_long).await;
        invalid_peer.write().await.pk = vec![1; 32].into();
        let original_addr = invalid_peer.read().await.socket_addr;
        let mut msg = RendezvousMessage::new();
        msg.set_register_peer(RegisterPeer { id: too_long.clone(), ..Default::default() });
        let bytes = msg.write_to_bytes().unwrap();
        server.handle_udp(&BytesMut::from(bytes.as_slice()), addr, &mut socket, "").await.unwrap();
        assert_eq!(invalid_peer.read().await.socket_addr, original_addr);
        for ws in [false, true] {
            server.handle_tcp(&bytes, &mut None, addr, "", ws, 1, &mut None).await;
            assert_eq!(invalid_peer.read().await.socket_addr, original_addr);
        }
        let result = server.handle_register_pk(RegisterPk { id: too_long, ..Default::default() }, addr, false).await;
        assert_eq!(result, Err(register_pk_response::Result::INVALID_ID_FORMAT));
        let valid = "a".repeat(MAX_PEER_ID_LEN);
        let valid_peer = server.pm.get_or(&valid).await;
        valid_peer.write().await.pk = vec![1; 32].into();
        msg.set_register_peer(RegisterPeer { id: valid.clone(), ..Default::default() });
        server.handle_tcp(&msg.write_to_bytes().unwrap(), &mut None, addr, "", false, 1, &mut None).await;
        assert_eq!(valid_peer.read().await.socket_addr, addr);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn relay_forwarding_keeps_license_checks_and_strips_untrusted_controls() {
        let (_directory, mut server, mut rx) = test_server().await;
        let peer = server.pm.get_or("peer-relay").await;
        let destination: SocketAddr = "192.0.2.10:24000".parse().unwrap();
        peer.write().await.socket_addr = destination;
        let source: SocketAddr = "198.51.100.10:24001".parse().unwrap();
        for (supplied, allowed) in [("wrong-key", false), ("test-key", true)] {
            let mut request = RequestRelay {
                id: "peer-relay".to_owned(), uuid: "valid-relay-id".to_owned(),
                licence_key: supplied.to_owned(), token: "test-token".to_owned(), ..Default::default()
            };
            request.control_permissions.mut_or_insert_default().permissions = 2;
            request.controlled_context.mut_or_insert_default().conn_audit_ref = "test-audit".to_owned();
            let mut msg = RendezvousMessage::new();
            msg.set_request_relay(request);
            assert_eq!(server.handle_tcp(&msg.write_to_bytes().unwrap(), &mut None, source, "test-key", false, 1, &mut None).await, allowed);
            if allowed {
                let Data::Msg(reply, addr) = rx.recv().await.unwrap() else { panic!("expected relay request"); };
                assert_eq!(addr, destination);
                let Some(rendezvous_message::Union::RequestRelay(forwarded)) = reply.union else { panic!("expected relay request"); };
                assert!(forwarded.token.is_empty());
                assert!(forwarded.control_permissions.is_none());
                assert!(forwarded.controlled_context.is_none());
                assert_eq!(forwarded.uuid, "valid-relay-id");
                assert_eq!(AddrMangle::decode(&forwarded.socket_addr), source);
            } else {
                assert!(rx.try_recv().is_err());
            }
        }
    }

    #[test]
    fn scheduled_relays_follow_priority_with_exact_addresses_and_capacity() {
        let infos = normalize_relay_entries("relay.example:21117:100,relay.example:21118:100,[2001:db8::1]:21117:50");
        let servers = infos.iter().map(|info| info.address.clone()).collect();
        let mut loads = HashMap::from([
            ("relay.example:21117".to_owned(), 70),
            ("relay.example:21118".to_owned(), 0),
            ("[2001:db8::1]:21117".to_owned(), 5),
        ]);
        assert_eq!(preferred_scheduled_relay(&servers, &infos, &loads), Some("relay.example:21117"));
        loads.insert("relay.example:21117".to_owned(), 80);
        assert_eq!(preferred_scheduled_relay(&servers, &infos, &loads), Some("relay.example:21118"));
        loads.insert("relay.example:21118".to_owned(), 100);
        assert_eq!(preferred_scheduled_relay(&servers, &infos, &loads), Some("[2001:db8::1]:21117"));
        loads.insert("[2001:db8::1]:21117".to_owned(), 40);
        assert_eq!(preferred_scheduled_relay(&servers, &infos, &loads), None);
    }

    #[tokio::test]
    async fn cluster_updates_respect_the_bounded_internal_queue() {
        let (tx, mut rx) = mpsc::channel(1);
        set_relay_update_tx(tx);
        assert!(!apply_relay_list(Vec::new()));
        assert!(apply_relay_list(vec!["relay.example:21117".to_owned()]));
        assert!(!remove_relay_list(vec!["relay.example:21117".to_owned()]));
        assert!(matches!(rx.recv().await, Some(Data::ScheduledRelayServers(value)) if value == "relay.example:21117"));
        assert!(remove_relay_list(vec!["relay.example:21117".to_owned()]));
        assert!(matches!(rx.recv().await, Some(Data::RelayRemove(value)) if value == vec!["relay.example:21117"]));
    }

    fn validate_auth(
        supplied_licence_key: &str,
        supplied_token: &str,
        configured_licence_key: &str,
        must_login: bool,
        jwt_configured: bool,
        valid_token: bool,
    ) -> Result<(), ConnectionAuthError> {
        validate_connection_auth_with(
            supplied_licence_key,
            supplied_token,
            configured_licence_key,
            must_login,
            jwt_configured,
            |_| valid_token,
        )
    }

    #[test]
    fn connection_auth_rules_are_consistent() {
        assert_eq!(validate_auth("", "", "", false, false, false), Ok(()));
        assert_eq!(
            validate_auth("", "", "", true, true, false),
            Err(ConnectionAuthError::LoginRequired)
        );
        assert_eq!(
            validate_auth("", "bad", "", true, true, false),
            Err(ConnectionAuthError::InvalidToken)
        );
        assert_eq!(validate_auth("", "valid", "", true, true, true), Ok(()));
        assert_eq!(
            validate_auth("wrong", "", "configured", false, false, false),
            Err(ConnectionAuthError::LicenseMismatch)
        );
        assert_eq!(
            validate_auth("anything", "", "", false, false, false),
            Ok(())
        );
        assert_eq!(
            validate_auth("", "token", "", true, false, true),
            Err(ConnectionAuthError::ServerMisconfigured)
        );
    }

    #[test]
    fn malformed_key_exchange_is_rejected_without_panicking() {
        let server_sk = [0u8; 32];
        for key_count in [0, 1, 3] {
            let ex = KeyExchange {
                keys: vec![Default::default(); key_count],
                ..Default::default()
            };
            assert_eq!(
                derive_key_from_exchange(&ex, server_sk),
                Err(KeyExchangeError::InvalidKeyCount)
            );
        }

        for public_key_len in [31, 33] {
            let ex = KeyExchange {
                keys: vec![vec![0; public_key_len].into(), vec![0; 48].into()],
                ..Default::default()
            };
            assert_eq!(
                derive_key_from_exchange(&ex, server_sk),
                Err(KeyExchangeError::InvalidPublicKeyLength)
            );
        }

        for ciphertext_len in [47, 49] {
            let ex = KeyExchange {
                keys: vec![vec![0; 32].into(), vec![0; ciphertext_len].into()],
                ..Default::default()
            };
            assert_eq!(
                derive_key_from_exchange(&ex, server_sk),
                Err(KeyExchangeError::InvalidCiphertextLength)
            );
        }

        let ex = KeyExchange {
            keys: vec![vec![0; 32].into(), vec![0; 48].into()],
            ..Default::default()
        };
        assert_eq!(
            derive_key_from_exchange(&ex, server_sk),
            Err(KeyExchangeError::DecryptionFailed)
        );
    }

    #[test]
    fn valid_key_exchange_derives_symmetric_key() {
        assert!(hbb_common::sodiumoxide::init().is_ok());
        let (server_pk, server_sk) = box_::gen_keypair();
        let (client_pk, client_sk) = box_::gen_keypair();
        let expected = secretbox::gen_key();
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let encrypted = box_::seal(expected.as_ref(), &nonce, &server_pk, &client_sk);
        let ex = KeyExchange {
            keys: vec![client_pk.as_ref().to_vec().into(), encrypted.into()],
            ..Default::default()
        };

        let derived = derive_key_from_exchange(&ex, server_sk.0);
        assert_eq!(
            derived.as_ref().map(|key| key.as_ref()),
            Ok(expected.as_ref())
        );
    }

    #[test]
    fn always_use_relay_toggle_accepts_only_y_or_n() {
        let _guard = RELAY_TOGGLE_TEST_LOCK.lock().unwrap();
        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
        assert_eq!(set_always_use_relay("y"), Ok(()));
        assert!(ALWAYS_USE_RELAY.load(Ordering::SeqCst));
        assert_eq!(set_always_use_relay("N"), Ok(()));
        assert!(!ALWAYS_USE_RELAY.load(Ordering::SeqCst));

        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        assert_eq!(set_always_use_relay("invalid"), Err(()));
        assert!(ALWAYS_USE_RELAY.load(Ordering::SeqCst));
    }

    #[test]
    fn relay_entries_are_normalized_without_capacity_suffixes() {
        let cases = [
            ("relay.example.com", "relay.example.com", 100),
            ("relay.example.com:21117", "relay.example.com:21117", 100),
            ("relay.example.com:21117:25", "relay.example.com:21117", 25),
            ("192.0.2.10", "192.0.2.10", 100),
            ("192.0.2.10:21117", "192.0.2.10:21117", 100),
            ("192.0.2.10:21117:50", "192.0.2.10:21117", 50),
            ("[2001:db8::1]:21117", "[2001:db8::1]:21117", 100),
            ("[2001:db8::1]:21117:75", "[2001:db8::1]:21117", 75),
        ];
        for (input, address, capacity) in cases {
            assert_eq!(
                parse_relay_entry(input),
                Some(RelayInfo {
                    address: address.to_owned(),
                    capacity,
                })
            );
        }
        for invalid in ["", "host:21117:bad", "host:21117:0", "host:21117:-1"] {
            assert_eq!(parse_relay_entry(invalid), None);
        }
        assert_eq!(
            normalize_relay_entries("relay.example.com:21117:10,relay.example.com:21117:20"),
            vec![RelayInfo {
                address: "relay.example.com:21117".to_owned(),
                capacity: 10,
            }]
        );
    }

    #[test]
    fn max_message_kb_falls_back_to_default_and_is_capped() {
        assert_eq!(max_message_kb(""), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("0"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("abc"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("256"), 256);
        assert_eq!(max_message_kb(&usize::MAX.to_string()), MAX_MESSAGE_KB_CAP);
    }

    #[test]
    fn default_message_bound_holds_an_online_query_for_5000_ids() {
        let mut msg = RendezvousMessage::new();
        msg.set_online_request(OnlineRequest {
            id: "1234567890".to_owned(),
            peers: (0..5000).map(|i| format!("{i:010}")).collect(),
            ..Default::default()
        });
        let len = msg.write_to_bytes().unwrap().len();
        assert!(len <= DEFAULT_MAX_MESSAGE_KB << 10, "{len}");
    }

    #[test]
    fn forwarded_relay_request_omits_token_permissions_and_audit_context() {
        const KEYBOARD_ENABLED: u64 = 2;
        let addr = (Ipv4Addr::LOCALHOST, 12345).into();
        let mut request = RequestRelay::new();
        request.uuid = "relay-session".into();
        request.token = "test-token".into();
        let policy = request.control_permissions.mut_or_insert_default();
        policy.permissions = KEYBOARD_ENABLED;
        let context = request.controlled_context.mut_or_insert_default();
        context.conn_audit_ref = "audit-ref".into();

        let forwarded = relay_request_for_peer(request, addr);
        assert!(forwarded.token.is_empty());
        assert!(forwarded.control_permissions.is_none());
        assert!(forwarded.controlled_context.is_none());
        assert_eq!(forwarded.uuid, "relay-session");
        assert_eq!(AddrMangle::decode(&forwarded.socket_addr), addr);
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(128);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(129);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
    }

    #[hbb_common::tokio::test]
    async fn udp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let socket = create_udp_listener(Some(bind_addr), 0, 0).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
    }

    #[hbb_common::tokio::test]
    async fn punch_reqs_bounded() {
        let _guard = PUNCH_TEST_LOCK.lock().await;
        let max = *PUNCH_REQ_MAX;
        // 31 ids keep every request just outside the 30-entry dedupe window;
        // one request at least, so MAX_PUNCH_REQUESTS=0 is exercised too
        for i in 0..(max * 2).max(1) {
            record_punch_req(
                "1.2.3.4".to_owned(),
                "5.6.7.8".to_owned(),
                format!("peer{}", i % 31),
            )
            .await;
        }
        let lock = PUNCH_REQS.lock().await;
        assert_eq!(lock.len(), max);
        if max > 0 {
            // the oldest half is evicted and the newest kept
            assert_eq!(lock.front().unwrap().to_id, format!("peer{}", max % 31));
            assert_eq!(lock.back().unwrap().to_id, format!("peer{}", (max * 2 - 1) % 31));
        }
    }
}
