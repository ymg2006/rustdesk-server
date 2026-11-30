use async_speed_limit::Limiter;
use async_trait::async_trait;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    futures_util::{sink::SinkExt, stream::StreamExt},
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    sleep,
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{Mutex, RwLock},
        time::{interval, Duration},
    },
    ResultType,
};
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, HashSet},
    io::prelude::*,
    io::Error,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

type Usage = (usize, usize, usize, usize);

struct ActiveConnectionGuard;

impl ActiveConnectionGuard {
    fn new() -> Self {
        ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct PendingPeer {
    generation: u64,
    stream: Box<dyn StreamTrait>,
    // The first side's connection stays counted while its stream is parked in
    // PEERS and later while the second side owns it during relay().
    guard: ActiveConnectionGuard,
}

lazy_static::lazy_static! {
    static ref PEERS: Mutex<HashMap<String, PendingPeer>> = Default::default();
    static ref USAGE: RwLock<HashMap<String, Usage>> = Default::default();
    static ref BLACKLIST: RwLock<HashSet<String>> = Default::default();
    static ref BLOCKLIST: RwLock<HashSet<String>> = Default::default();
}

static NEXT_PENDING_RELAY_ID: AtomicU64 = AtomicU64::new(1);
static DOWNGRADE_THRESHOLD_100: AtomicUsize = AtomicUsize::new(66); // 0.66
static DOWNGRADE_START_CHECK: AtomicUsize = AtomicUsize::new(1_800_000); // in ms
static LIMIT_SPEED: AtomicUsize = AtomicUsize::new(32 * 1024 * 1024); // in bit/s
static TOTAL_BANDWIDTH: AtomicUsize = AtomicUsize::new(1024 * 1024 * 1024); // in bit/s
static SINGLE_BANDWIDTH: AtomicUsize = AtomicUsize::new(128 * 1024 * 1024); // in bit/s
// Only the relay request that opens a pair is a framed message of ours; pairing lifts this
// for a leg that stays framed.
const MAX_RELAY_REQUEST_LEN: usize = 128 << 10;
// Fixed at the handshake, so it is sized for the session a websocket leg carries once paired.
const WS_BUFFER_SIZE: usize = 64 << 10;
// tungstenite's defaults, so lifting the bound restores the transport rather than widening it.
const WS_DEFAULT_MAX_MESSAGE_SIZE: usize = 64 << 20;
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
/// 全局总带宽限速器。
///
/// 以前 Limiter 只在 io_loop 里 `new` 一次、apply_limits 只改原子量，
/// 导致 api-server 下发的 total_bandwidth **假生效**（日志显示已应用，实际流量不受限）。
/// 现在 io_loop 把实例存进来，apply_limits 直接 `set_speed_limit`。
static LIMITER: once_cell::sync::OnceCell<Limiter> = once_cell::sync::OnceCell::new();

/// bit/s → async_speed_limit 的速度参数；**0 表示不限制**（该 crate 用 INFINITY 表达）。
fn speed_limit(bit_per_sec: usize) -> f64 {
    if bit_per_sec == 0 {
        f64::INFINITY
    } else {
        bit_per_sec as f64
    }
}

/// 日志用：bit/s → "32Mb/s" / "不限制"。
fn fmt_speed(bit_per_sec: usize) -> String {
    if bit_per_sec == 0 {
        "不限制".to_owned()
    } else {
        format!("{}Mb/s", bit_per_sec / 1024 / 1024)
    }
}

/// 供集群 agent 热更新限速与降级参数（api-server 下发，无需重启）。
///
/// 语义与 api-server 约定严格一致：`None` = 保持不变，`Some(0)` = 不限制（解除限速）。
/// 参数单位：bandwidth 为 bit/s；downgrade_threshold_100 为百分比整数（66 = 0.66）；
/// downgrade_start_check_ms 为毫秒。
///
/// 生效范围：
///   - 总带宽 → 立即生效（直接改 [`LIMITER`] 的速度限制）；
///   - 单连接 / 黑名单 / 降级限速 → **只对新建立的连接生效**（连接建立时读取原子量）。
pub fn apply_limits(
    limit_speed: Option<usize>,
    single_bandwidth: Option<usize>,
    total_bandwidth: Option<usize>,
    downgrade_threshold_100: Option<usize>,
    downgrade_start_check_ms: Option<usize>,
) {
    if let Some(v) = limit_speed {
        LIMIT_SPEED.store(v, Ordering::Relaxed);
    }
    if let Some(v) = single_bandwidth {
        SINGLE_BANDWIDTH.store(v, Ordering::Relaxed);
    }
    if let Some(v) = total_bandwidth {
        TOTAL_BANDWIDTH.store(v, Ordering::Relaxed);
        match LIMITER.get() {
            Some(limiter) => limiter.set_speed_limit(speed_limit(v)),
            // 启动早期（io_loop 还没跑）收到配置：记下原子量，io_loop 初始化时按它建 Limiter
            None => log::warn!(
                "[node-agent] 总带宽限速器尚未初始化（relay io_loop 未启动），配置已记录，启动时生效"
            ),
        }
    }
    if let Some(v) = downgrade_threshold_100 {
        DOWNGRADE_THRESHOLD_100.store(v, Ordering::Relaxed);
    }
    if let Some(v) = downgrade_start_check_ms {
        DOWNGRADE_START_CHECK.store(v, Ordering::Relaxed);
    }
    // 打印"实际生效值"（0 显示为不限制），而不是回读原子量后除以 1024/1024 得到迷惑的 0Mb/s
    log::info!(
        "[node-agent] 已应用限速配置（实际生效值）: limit_speed={} single_bandwidth={} total_bandwidth={} downgrade_threshold={}% downgrade_start_check={}ms",
        fmt_speed(LIMIT_SPEED.load(Ordering::Relaxed)),
        fmt_speed(SINGLE_BANDWIDTH.load(Ordering::Relaxed)),
        fmt_speed(TOTAL_BANDWIDTH.load(Ordering::Relaxed)),
        DOWNGRADE_THRESHOLD_100.load(Ordering::Relaxed),
        DOWNGRADE_START_CHECK.load(Ordering::Relaxed),
    );
}
const BLACKLIST_FILE: &str = "blacklist.txt";
const BLOCKLIST_FILE: &str = "blocklist.txt";

#[tokio::main(flavor = "multi_thread")]
pub async fn start_with_bind(bind_addr: Option<IpAddr>, port: &str, key: &str) -> ResultType<()> {
    let key = get_server_sk(key)?;
    if let Ok(mut file) = std::fs::File::open(BLACKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLACKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
    }
    log::info!(
        "#blacklist({}): {}",
        BLACKLIST_FILE,
        BLACKLIST.read().await.len()
    );
    if let Ok(mut file) = std::fs::File::open(BLOCKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLOCKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
    }
    log::info!(
        "#blocklist({}): {}",
        BLOCKLIST_FILE,
        BLOCKLIST.read().await.len()
    );
    let port: u16 = port.parse()?;
    log::info!("Listening on tcp :{}", port);
    let port2 = port + 2;
    log::info!("Listening on websocket :{}", port2);
    check_params();
    let main_task = async move {
        loop {
            log::info!("Start");
            io_loop(
                crate::common::listen_tcp(bind_addr, port).await?,
                crate::common::listen_tcp(bind_addr, port2).await?,
                crate::common::listen_console(bind_addr, port).await?,
                &key,
            )
            .await;
            // Avoid a tight listener recreate loop on persistent EMFILE/ENFILE.
            sleep(0.25).await;
        }
    };
    let listen_signal = crate::common::listen_signal();
    tokio::select!(
        res = main_task => res,
        res = listen_signal => res,
    )
}

fn check_params() {
    let tmp = crate::common::get_arg("DOWNGRADE_THRESHOLD")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        DOWNGRADE_THRESHOLD_100.store((tmp * 100.) as _, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_THRESHOLD: {}",
        DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
    );
    let tmp = crate::common::get_arg("DOWNGRADE_START_CHECK")
        .parse::<usize>()
        .unwrap_or(0);
    if tmp > 0 {
        DOWNGRADE_START_CHECK.store(tmp.saturating_mul(1000), Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_START_CHECK: {}s",
        DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000
    );
    let tmp = crate::common::get_arg("LIMIT_SPEED")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        LIMIT_SPEED.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "LIMIT_SPEED: {}Mb/s",
        LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("TOTAL_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        TOTAL_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }

    log::info!(
        "TOTAL_BANDWIDTH: {}Mb/s",
        TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("SINGLE_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        SINGLE_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "SINGLE_BANDWIDTH: {}Mb/s",
        SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    )
}

async fn check_cmd(cmd: &str, limiter: Limiter) -> String {
    use std::fmt::Write;

    let mut res = "".to_owned();
    let mut fds = cmd.trim().split(' ');
    match fds.next() {
        Some("h") => {
            res = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                "blacklist-add(ba) <ip>",
                "blacklist-remove(br) <ip>",
                "blacklist(b) <ip>",
                "blocklist-add(Ba) <ip>",
                "blocklist-remove(Br) <ip>",
                "blocklist(B) <ip>",
                "downgrade-threshold(dt) [value]",
                "downgrade-start-check(t) [value(second)]",
                "limit-speed(ls) [value(Mb/s)]",
                "total-bandwidth(tb) [value(Mb/s)]",
                "single-bandwidth(sb) [value(Mb/s)]",
                "usage(u)"
            )
        }
        Some("blacklist-add" | "ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLACKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blacklist-remove" | "br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLACKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLACKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blacklist" | "b") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLACKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLACKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("blocklist-add" | "Ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLOCKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blocklist-remove" | "Br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLOCKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLOCKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blocklist" | "B") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLOCKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLOCKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("downgrade-threshold" | "dt") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    // 0 表示关闭自动降级（与 api-server 的 0 = 不限制语义一致）
                    if v >= 0. {
                        DOWNGRADE_THRESHOLD_100.store((v.min(100.) * 100.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}\n",
                    DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
                );
            }
        }
        Some("downgrade-start-check" | "t") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<usize>() {
                    // 0 = 关闭自动降级的时间门槛
                    DOWNGRADE_START_CHECK.store(v.saturating_mul(1000), Ordering::SeqCst);
                }
            } else {
                res = format!("{}s\n", DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000);
            }
        }
        Some("limit-speed" | "ls") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v >= 0. {
                        LIMIT_SPEED.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!("{}Mb/s\n", LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.);
            }
        }
        Some("total-bandwidth" | "tb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v >= 0. {
                        let bit = (v * 1024. * 1024.) as usize;
                        TOTAL_BANDWIDTH.store(bit, Ordering::SeqCst);
                        // 立即改到真实生效的 Limiter 上（0 = 不限制）
                        limiter.set_speed_limit(speed_limit(bit));
                    }
                }
            } else {
                res = format!("{}Mb/s\n", TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.);
            }
        }
        Some("single-bandwidth" | "sb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v >= 0. {
                        SINGLE_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!("{}Mb/s\n", SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.);
            }
        }
        Some("usage" | "u") => {
            let mut tmp: Vec<(String, Usage)> = USAGE
                .read()
                .await
                .iter()
                .map(|x| (x.0.clone(), *x.1))
                .collect();
            tmp.sort_by(|a, b| ((b.1).1).partial_cmp(&(a.1).1).unwrap());
            for (ip, (elapsed, total, highest, speed)) in tmp {
                if elapsed == 0 {
                    continue;
                }
                let _ = writeln!(
                    res,
                    "{}: {}s {:.2}MB {}kb/s {}kb/s {}kb/s",
                    ip,
                    elapsed / 1000,
                    total as f64 / 1024. / 1024. / 8.,
                    highest,
                    total / elapsed,
                    speed
                );
            }
        }
        _ => {}
    }
    res
}

/// hbbr 当前活跃连接数（含等待配对/状态查询的短连接）。
///
/// 由 io_loop 在 accept 时 +1、连接结束（含异常路径）时 -1。
/// 消费者是 node_agent 心跳：通过 [`active_conns`] 注册 getter，**不再往
/// node_agent::ACTIVE_CONNS 里镜像**（镜像只在 accept 时递增、连接关闭时漏减，
/// 导致 sessions 只增不减）。
static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);

/// 供 `node_agent::set_conns_getter` 注册的取值函数（必须是无捕获的 fn）。
pub fn active_conns() -> usize {
    ACTIVE_CONNS.load(Ordering::Relaxed)
}

/// 中继累计转发的字节数，供 node_agent 心跳计算带宽。
///
/// 不用主机级 `/proc/net/dev`：① Windows 没有 /proc；② 中继要的是"本进程中转了多少"，
/// 主机网卡总量会被同机其它进程干扰。单位：字节。
static RELAY_BYTES_IN: AtomicU64 = AtomicU64::new(0); // client → peer
static RELAY_BYTES_OUT: AtomicU64 = AtomicU64::new(0); // peer → client

/// 供 `node_agent::set_bw_getter` 注册的取值函数（必须是无捕获的 fn）。
///
/// 返回累计 `(入向字节, 出向字节)`：入向 = 客户端发往对端，出向 = 对端发回客户端。
/// 心跳侧用两次采样的差值算 bit/s，所以这里保持单调递增的累计值即可。
pub fn relay_bytes() -> (u64, u64) {
    (
        RELAY_BYTES_IN.load(Ordering::Relaxed),
        RELAY_BYTES_OUT.load(Ordering::Relaxed),
    )
}

async fn io_loop(
    listener: TcpListener,
    listener2: TcpListener,
    listener_console: Option<TcpListener>,
    key: &str,
) {
    // 总带宽限速器只创建一次并登记到 LIMITER；io_loop 因监听异常重启时复用同一实例，
    // 这样 api-server 热更新的 set_speed_limit 不会因为重建 Limiter 而丢失。
    let limiter = match LIMITER.get() {
        Some(l) => l.clone(),
        None => {
            let l = <Limiter>::new(speed_limit(TOTAL_BANDWIDTH.load(Ordering::Relaxed)));
            let _ = LIMITER.set(l.clone());
            l
        }
    };
    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(
                            stream,
                            addr,
                            &limiter,
                            key,
                            false,
                            ActiveConnectionGuard::new(),
                        )
                        .await;
                    }
                    Err(err) => {
                       log::error!("listener.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = listener2.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(
                            stream,
                            addr,
                            &limiter,
                            key,
                            true,
                            ActiveConnectionGuard::new(),
                        )
                        .await;
                    }
                    Err(err) => {
                       log::error!("listener2.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener_console.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(
                            stream,
                            addr,
                            &limiter,
                            key,
                            false,
                            ActiveConnectionGuard::new(),
                        )
                        .await;
                    }
                    Err(err) => {
                       log::error!("console listener.accept failed: {}", err);
                       break;
                    }
                }
            }
        }
    }
}

/// Accepts a relay connection and routes loopback console requests separately.
async fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    limiter: &Limiter,
    key: &str,
    ws: bool,
    guard: ActiveConnectionGuard,
) {
    let ip = hbb_common::try_into_v4(addr).ip();
    // Peek first byte to detect hbbs status query (sends 0x00).
    // This reuses the main relay port instead of requiring a separate port.
    if !ws {
        let mut buf = [0u8; 1];
        if let Ok(Ok(_)) = hbb_common::timeout(100, stream.peek(&mut buf)).await {
            if buf[0] == 0x00 {
                let count = ACTIVE_CONNS.load(Ordering::Relaxed).saturating_sub(1);
                let resp = format!("{{\"connections\":{}}}", count);
                tokio::spawn(async move {
                    let _ = stream.try_write(resp.as_bytes());
                });
                return;
            }
        }
    }
    if !ws && ip.is_loopback() {
        let limiter = limiter.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let mut stream = stream;
            let mut buffer = [0; 1024];
            if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                    let res = check_cmd(data, limiter).await;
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
    let ip = ip.to_string();
    let reported = addr.ip().to_string();
    let listed = |list: &HashSet<String>| list.contains(&ip) || list.contains(&reported);
    if listed(&*BLOCKLIST.read().await) {
        log::info!("{} blocked", ip);
        return;
    }
    let key = key.to_owned();
    let limiter = limiter.clone();
    tokio::spawn(async move {
        allow_err!(make_pair(stream, addr, &key, limiter, ws, guard).await);
    });
}

/// Prepares a TCP or WebSocket relay stream and begins pairing.
async fn make_pair(
    stream: TcpStream,
    mut addr: SocketAddr,
    key: &str,
    limiter: Limiter,
    ws: bool,
    guard: ActiveConnectionGuard,
) -> ResultType<()> {
    if ws {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let callback = |req: &Request, response: Response| {
            let headers = req.headers();
            addr = crate::common::forwarded_client_addr(addr, headers);
            Ok(response)
        };
        // The message bound is set in make_pair_, once the handshake is done.
        let ws_config = tungstenite::protocol::WebSocketConfig::default()
            .read_buffer_size(WS_BUFFER_SIZE)
            .write_buffer_size(WS_BUFFER_SIZE);
        let ws_stream = timeout(
            30_000,
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
        )
        .await??;
        make_pair_(ws_stream, addr, key, limiter, guard).await;
    } else {
        addr = crate::common::normalize_socket_addr(addr);
        make_pair_(
            FramedStream::from(stream, addr),
            addr,
            key,
            limiter,
            guard,
        )
        .await;
    }
    Ok(())
}

async fn make_pair_(
    stream: impl StreamTrait,
    addr: SocketAddr,
    key: &str,
    limiter: Limiter,
    guard: ActiveConnectionGuard,
) {
    let mut stream = stream;
    stream.set_max_packet_length(MAX_RELAY_REQUEST_LEN);
    if let Ok(Some(Ok(bytes))) = timeout(30_000, stream.recv()).await {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
            if let Some(rendezvous_message::Union::RequestRelay(rf)) = msg_in.union {
                if !key.is_empty() && rf.licence_key != key {
                    log::warn!("Relay authentication failed from {} - invalid key", addr);
                    return;
                }
                if !rf.uuid.is_empty() {
                    let max_pending = crate::common::get_arg("MAX_PENDING_RELAYS")
                        .parse::<usize>()
                        .unwrap_or(4096)
                        .clamp(64, 65_536);
                    let mut peers = PEERS.lock().await;
                    if let Some(pending) = peers.remove(&rf.uuid) {
                        drop(peers);
                        let mut peer = pending.stream;
                        let _peer_guard = pending.guard;
                        log::info!("Relayrequest {} from {} got paired", rf.uuid, addr);
                        let id = format!("{}:{}", addr.ip(), addr.port());
                        USAGE.write().await.insert(id.clone(), Default::default());
                        if !stream.is_ws() && !peer.is_ws() {
                            peer.set_raw();
                            stream.set_raw();
                            log::info!("Both are raw");
                        } else {
                            // A leg that stays framed now carries session data.
                            peer.set_max_packet_length(usize::MAX);
                            stream.set_max_packet_length(usize::MAX);
                        }
                        if let Err(err) =
                            relay(addr, &mut stream, &mut peer, limiter, id.clone()).await
                        {
                            log::info!("Relay of {} closed: {}", addr, err);
                        } else {
                            log::info!("Relay of {} closed", addr);
                        }
                        USAGE.write().await.remove(&id);
                        // `guard` (this side) and `_peer_guard` (first side) both
                        // stay alive until the relay session ends here.
                    } else {
                        if peers.len() >= max_pending {
                            log::warn!(
                                "Rejecting relay wait {} from {}: pending limit {} reached",
                                rf.uuid,
                                addr,
                                max_pending
                            );
                            return;
                        }
                        let generation = NEXT_PENDING_RELAY_ID.fetch_add(1, Ordering::Relaxed);
                        log::info!("New relay request {} from {}", rf.uuid, addr);
                        peers.insert(
                            rf.uuid.clone(),
                            PendingPeer {
                                generation,
                                stream: Box::new(stream),
                                guard,
                            },
                        );
                        drop(peers);
                        sleep(30.).await;
                        let mut peers = PEERS.lock().await;
                        expire_waiter(&mut peers, &rf.uuid, generation);
                    }
                }
            }
        }
    }
}

/// Removes a waiting connection only if it still owns the requested pair ID.
fn expire_waiter(peers: &mut HashMap<String, PendingPeer>, id: &str, generation: u64) {
    if peers.get(id).is_some_and(|pending| pending.generation == generation) {
        peers.remove(id);
    }
}

/// Forwards traffic in both directions while enforcing relay limits and timeouts.
async fn relay(
    addr: SocketAddr,
    stream: &mut impl StreamTrait,
    peer: &mut Box<dyn StreamTrait>,
    total_limiter: Limiter,
    id: String,
) -> ResultType<()> {
    let ip = addr.ip().to_string();
    // The dual-stack listener reports an IPv4 client as ::ffff:a.b.c.d; lists may hold either form.
    let unmapped = hbb_common::try_into_v4(addr).ip().to_string();
    let mapped = match hbb_common::try_into_v4(addr).ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().to_string(),
        IpAddr::V6(ip) => ip.to_string(),
    };
    let listed = |list: &HashSet<String>| {
        list.contains(&ip) || list.contains(&unmapped) || list.contains(&mapped)
    };
    let mut tm = std::time::Instant::now();
    let mut elapsed = 0;
    let mut total = 0;
    let mut total_s = 0;
    let mut highest_s = 0;
    let mut downgrade: bool = false;
    let mut blacked: bool = false;
    // 单连接 / 黑名单 / 降级限速都在连接建立时读取原子量：
    // api-server 的热更新**只对新连接生效**，已建立的中继连接不会中途改速。
    let sb = SINGLE_BANDWIDTH.load(Ordering::Relaxed);
    let limiter = <Limiter>::new(speed_limit(sb));
    let blacklist_limiter = <Limiter>::new(speed_limit(LIMIT_SPEED.load(Ordering::Relaxed)));
    // Preserve the configured penalty rate for existing deployments.
    let downgrade_limiter = blacklist_limiter.clone();
    // 阈值单位 bit/ms：单连接不限速（sb=0）时没有比较基准，直接关闭自动降级，
    // 避免把"不限制"当成 0 阈值导致所有连接一上来就被降级。
    let downgrade_threshold = if sb == 0 {
        0
    } else {
        (sb as f64 * DOWNGRADE_THRESHOLD_100.load(Ordering::Relaxed) as f64 / 100. / 1000.) as usize
    };
    let mut timer = interval(Duration::from_secs(3));
    let mut last_recv_time = std::time::Instant::now();
    loop {
        tokio::select! {
            res = peer.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let len = bytes.len();
                    let nb = len * 8;
                    // 方向：peer → client（对端发回客户端），记入向/出向累计字节
                    RELAY_BYTES_OUT.fetch_add(len as u64, Ordering::Relaxed);
                    if blacked {
                        blacklist_limiter.consume(nb).await;
                    } else if downgrade {
                        downgrade_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        timeout(30_000, stream.send_raw(bytes.into())).await??;
                    }
                } else {
                    break;
                }
            },
            res = stream.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let len = bytes.len();
                    let nb = len * 8;
                    // 方向：client → peer（客户端发往对端）
                    RELAY_BYTES_IN.fetch_add(len as u64, Ordering::Relaxed);
                    if blacked {
                        blacklist_limiter.consume(nb).await;
                    } else if downgrade {
                        downgrade_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        timeout(30_000, peer.send_raw(bytes.into())).await??;
                    }
                } else {
                    break;
                }
            },
            _ = timer.tick() => {
                if last_recv_time.elapsed().as_secs() > 30 {
                    bail!("Timeout");
                }
            }
        }

        let n = tm.elapsed().as_millis() as usize;
        if n >= 1_000 {
            if listed(&*BLOCKLIST.read().await) {
                log::info!("{} blocked", ip);
                break;
            }
            blacked = listed(&*BLACKLIST.read().await);
            tm = std::time::Instant::now();
            let speed = total_s / n;
            if speed > highest_s {
                highest_s = speed;
            }
            elapsed += n;
            USAGE.write().await.insert(
                id.clone(),
                (elapsed as _, total as _, highest_s as _, speed as _),
            );
            total_s = 0;
            // 降级判定：阈值 0（关闭）或检查窗口 0（关闭）时不做降级；
            // saturating_mul 防止阈值/耗时很大时 usize 溢出回绕成假触发。
            let check_ms = DOWNGRADE_START_CHECK.load(Ordering::Relaxed);
            if check_ms > 0
                && downgrade_threshold > 0
                && !downgrade
                && elapsed > check_ms
                && total > elapsed.saturating_mul(downgrade_threshold)
            {
                downgrade = true;
                log::info!(
                    "Downgrade {}, exceed downgrade threshold {}bit/ms in {}ms (penalty {}Mb/s)",
                    id,
                    downgrade_threshold,
                    elapsed,
                    LIMIT_SPEED.load(Ordering::Relaxed) / 1024 / 1024
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hot_limits_preserve_unspecified_values_and_console_number_format() {
        let original = LIMIT_SPEED.load(Ordering::SeqCst);
        let single = SINGLE_BANDWIDTH.load(Ordering::SeqCst);
        let total = TOTAL_BANDWIDTH.load(Ordering::SeqCst);
        apply_limits(Some(1536 * 1024), None, None, None, None);
        assert_eq!(SINGLE_BANDWIDTH.load(Ordering::SeqCst), single);
        assert_eq!(TOTAL_BANDWIDTH.load(Ordering::SeqCst), total);
        assert_eq!(check_cmd("ls", Limiter::new(f64::INFINITY)).await, "1.5Mb/s\n");
        apply_limits(Some(0), None, None, None, None);
        assert!(speed_limit(LIMIT_SPEED.load(Ordering::SeqCst)).is_infinite());
        apply_limits(Some(original), None, None, None, None);
    }

    struct TestStream {
        data: Option<BytesMut>,
        blocked: bool,
    }

    #[async_trait]
    impl StreamTrait for TestStream {
        /// Provides the test stream receive behavior.
        async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
            match self.data.take() {
                Some(data) => Some(Ok(data)),
                None => std::future::pending().await,
            }
        }
        /// Simulates a relay write for the test stream.
        async fn send_raw(&mut self, _: Bytes) -> ResultType<()> {
            if self.blocked { std::future::pending().await } else { Ok(()) }
        }
        /// Uses non-WebSocket framing for the test stream.
        fn is_ws(&self) -> bool { false }
        /// Leaves the test stream unchanged when raw mode is requested.
        fn set_raw(&mut self) {}
        fn set_max_packet_length(&mut self, _: usize) {}
    }

    /// Checks that a blocked relay write ends with a timeout in the selected direction.
    async fn check_blocked_send(from_peer: bool) {
        let mut stream = TestStream {
            data: if from_peer { None } else { Some(BytesMut::from(&b"x"[..])) },
            blocked: from_peer,
        };
        let mut peer: Box<dyn StreamTrait> = Box::new(TestStream {
            data: if from_peer { Some(BytesMut::from(&b"x"[..])) } else { None },
            blocked: !from_peer,
        });
        let result = timeout(35_000, relay(
            "127.0.0.1:1".parse().unwrap(), &mut stream, &mut peer,
            Limiter::new(1_000_000.), "blocked-send-test".to_owned(),
        )).await.expect("a blocked relay write must finish within its deadline");
        let error = result.expect_err("the blocked write must fail");
        assert!(error.downcast_ref::<tokio::time::error::Elapsed>().is_some());
    }

    /// Checks that stalled writes time out in either relay direction.
    #[tokio::test]
    async fn blocked_writes_in_both_directions_time_out() {
        tokio::join!(check_blocked_send(false), check_blocked_send(true));
    }

    #[tokio::test]
    async fn only_a_blocklisted_ipv4_client_on_the_dual_stack_listener_is_cut_off() {
        // The plain form is what `ba` is usually given; the mapped one is what `usage` shows.
        // A client not listed must outlive the first list check, which runs at 3 s.
        for (entry, client, cut_off) in [
            ("192.0.2.55", "[::ffff:192.0.2.55]:1", true),
            ("::ffff:192.0.2.55", "[::ffff:192.0.2.55]:1", true),
            ("::ffff:192.0.2.55", "192.0.2.55:1", true),
            ("192.0.2.55", "[::ffff:192.0.2.56]:1", false),
        ] {
            BLOCKLIST.write().await.insert(entry.to_owned());
            let mut stream = TestStream {
                data: None,
                blocked: false,
            };
            let mut peer: Box<dyn StreamTrait> = Box::new(TestStream {
                data: None,
                blocked: false,
            });
            let result = timeout(
                if cut_off { 10_000 } else { 4_000 },
                relay(
                    client.parse().unwrap(),
                    &mut stream,
                    &mut peer,
                    Limiter::new(1_000_000.),
                    "blocklist-test".to_owned(),
                ),
            )
            .await;
            BLOCKLIST.write().await.remove(entry);
            assert!(
                matches!((cut_off, &result), (true, Ok(Ok(()))) | (false, Err(_))),
                "client {client}, blocklist entry {entry}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_client_blocklisted_in_either_form_is_refused_at_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (entry, refused) in [
            ("192.0.2.57", true),
            ("::ffff:192.0.2.57", true),
            ("192.0.2.58", false),
        ] {
            BLOCKLIST.write().await.insert(entry.to_owned());
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let addr = "[::ffff:192.0.2.57]:1".parse().unwrap();
            handle_connection(stream, addr, &Limiter::new(1_000_000.), "", false, ActiveConnectionGuard::new()).await;
            BLOCKLIST.write().await.remove(entry);
            let read = timeout(1_000, client.read(&mut [0; 1])).await;
            assert!(
                matches!((refused, &read), (true, Ok(Ok(0))) | (false, Err(_))),
                "blocklist entry {entry}: {read:?}"
            );
        }
    }
}

/// Returns the configured relay key or resolves a signing key to its public value.
fn get_server_sk(key: &str) -> ResultType<String> {
    let mut key = key.to_owned();
    if let Ok(sk) = base64::decode(&key) {
        if sk.len() == sign::SECRETKEYBYTES {
            log::info!("The key is a crypto private key");
            key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
        }
    }

    if key == "-" || key == "_" {
        let (pk, _) = crate::common::gen_sk(300)?;
        key = pk;
    }

    if !key.is_empty() {
        log::info!("Key: {}", key);
    }

    Ok(key)
}

#[async_trait]
trait StreamTrait: Send + Sync + 'static {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>>;
    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()>;
    fn is_ws(&self) -> bool;
    fn set_raw(&mut self);
    fn set_max_packet_length(&mut self, n: usize);
}

#[async_trait]
impl StreamTrait for FramedStream {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        self.next().await
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        self.send_bytes(bytes).await
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.set_raw();
    }

    fn set_max_packet_length(&mut self, n: usize) {
        self.codec_mut().set_max_packet_length(n);
    }
}

#[async_trait]
impl StreamTrait for tokio_tungstenite::WebSocketStream<TcpStream> {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        if let Some(msg) = self.next().await {
            match msg {
                Ok(msg) => {
                    match msg {
                        tungstenite::Message::Binary(bytes) => {
                            Some(Ok(bytes[..].into())) // to-do: poor performance
                        }
                        _ => Some(Ok(BytesMut::new())),
                    }
                }
                Err(err) => Some(Err(Error::new(std::io::ErrorKind::Other, err.to_string()))),
            }
        } else {
            None
        }
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        Ok(self.send(tungstenite::Message::Binary(bytes)).await?)
    }

    fn is_ws(&self) -> bool {
        true
    }

    fn set_raw(&mut self) {}

    fn set_max_packet_length(&mut self, n: usize) {
        self.set_config(|c| {
            c.max_message_size = Some(n.min(WS_DEFAULT_MAX_MESSAGE_SIZE));
            c.max_frame_size = Some(n.min(WS_DEFAULT_MAX_FRAME_SIZE));
        });
    }
}

#[cfg(test)]
mod message_size_tests {
    use super::*;
    use hbb_common::{bytes_codec::BytesCodec, tokio_util::codec::Encoder};

    async fn serve_one(ws: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            allow_err!(make_pair(stream, addr, "", <Limiter>::new(f64::INFINITY), ws, ActiveConnectionGuard::new()).await);
        });
        addr
    }

    fn relay_request(uuid: &str) -> Vec<u8> {
        let mut msg = RendezvousMessage::new();
        msg.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            ..Default::default()
        });
        msg.write_to_bytes().unwrap()
    }

    #[hbb_common::tokio::test]
    async fn relay_request_over_the_bound_is_refused_on_its_header() {
        let addr = serve_one(false).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let payload_len = MAX_RELAY_REQUEST_LEN + 1;
        let mut frame = BytesMut::new();
        BytesCodec::new()
            .encode(Bytes::from(vec![0u8; payload_len]), &mut frame)
            .unwrap();
        client.write_all(&frame[..frame.len() - payload_len]).await.unwrap();
        let mut byte = [0u8; 1];
        let read = timeout(5_000, client.read(&mut byte))
            .await
            .expect("hbbr waited for the payload of an oversized relay request");
        assert_eq!(read.unwrap(), 0);
    }

    async fn ws_client(addr: SocketAddr) -> tokio_tungstenite::WebSocketStream<TcpStream> {
        let stream = TcpStream::connect(addr).await.unwrap();
        tokio_tungstenite::client_async(format!("ws://{addr}"), stream)
            .await
            .unwrap()
            .0
    }

    #[hbb_common::tokio::test]
    async fn ws_relay_request_over_the_bound_is_refused_on_its_header() {
        let addr = serve_one(true).await;
        let mut ws = ws_client(addr).await;
        let client = ws.get_mut();
        let mut header = vec![0x82, 0xff];
        header.extend_from_slice(&(MAX_RELAY_REQUEST_LEN as u64 + 1).to_be_bytes());
        header.extend_from_slice(&[1, 2, 3, 4]);
        client.write_all(&header).await.unwrap();
        let mut buf = [0u8; 256];
        let closed = timeout(5_000, async {
            while client.read(&mut buf).await.unwrap_or(0) > 0 {}
        })
        .await;
        assert!(closed.is_ok(), "hbbr waited for the payload of an oversized relay request");
    }

    #[hbb_common::tokio::test]
    async fn paired_legs_carry_frames_past_the_relay_request_bound() {
        let uuid = "paired-legs";
        let ws_addr = serve_one(true).await;
        let tcp_addr = serve_one(false).await;
        let mut ws = ws_client(ws_addr).await;
        ws.send(tungstenite::Message::Binary(relay_request(uuid).into()))
            .await
            .unwrap();
        // Park the websocket leg first, so the tcp leg is the one that pairs.
        timeout(5_000, async {
            while !PEERS.lock().await.contains_key(uuid) {
                sleep(0.01).await;
            }
        })
        .await
        .expect("websocket leg never parked");
        let mut tcp = FramedStream::from(TcpStream::connect(tcp_addr).await.unwrap(), tcp_addr);
        tcp.send_bytes(relay_request(uuid).into()).await.unwrap();
        let big = vec![7u8; MAX_RELAY_REQUEST_LEN * 2];
        tcp.send_bytes(big.clone().into()).await.unwrap();
        let got = timeout(5_000, ws.next())
            .await
            .expect("relay did not forward the tcp frame")
            .expect("relay closed the websocket leg")
            .unwrap();
        assert_eq!(got.into_data(), big);
        ws.send(tungstenite::Message::Binary(big.clone().into()))
            .await
            .unwrap();
        let got = tcp
            .next_timeout(5_000)
            .await
            .expect("relay did not forward the websocket message")
            .unwrap();
        assert_eq!(&got[..], &big[..]);
    }
}

#[cfg(test)]
mod waiter_tests {
    use super::*;

    struct TestStream;

    #[async_trait]
    impl StreamTrait for TestStream {
        /// Provides the test stream receive behavior.
        async fn recv(&mut self) -> Option<Result<BytesMut, Error>> { None }
        /// Simulates a relay write for the test stream.
        async fn send_raw(&mut self, _: Bytes) -> ResultType<()> { Ok(()) }
        /// Uses non-WebSocket framing for the test stream.
        fn is_ws(&self) -> bool { false }
        /// Leaves the test stream unchanged when raw mode is requested.
        fn set_raw(&mut self) {}
        fn set_max_packet_length(&mut self, _: usize) {}
    }

    /// Checks that an old timeout cannot remove a replacement waiter.
    #[test]
    fn old_waiter_cannot_expire_a_reused_pair_id() {
        let old = 1;
        let current = 2;
        let mut peers: HashMap<String, PendingPeer> = HashMap::new();
        peers.insert("pair".to_owned(), PendingPeer { generation: current, stream: Box::new(TestStream), guard: ActiveConnectionGuard::new() });
        expire_waiter(&mut peers, "pair", old);
        assert!(peers.contains_key("pair"));
        expire_waiter(&mut peers, "pair", current);
        assert!(!peers.contains_key("pair"));
    }
}
