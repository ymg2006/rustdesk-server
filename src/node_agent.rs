//! 集群节点 agent：向 api-server 注册、上报心跳指标、拉取按调度分数排序的中继列表。
//!
//! 设计目标（配合 api-server 的 `/api/node/*` 接口）：
//!   - **零侵入**：不改变 hbbs/hbbr 的对外协议，只作为旁路线程运行；
//!   - **可关闭**：未配置 `RD_API_SERVER` 时完全不影响原有行为；
//!   - **公网 + 双密钥**：请求携带 `X-Rustdesk-Key`（与 api-server 一致）与
//!     `X-Node-Secret`（节点专用密钥，见 `RD_NODE_SECRET`），后者才是真正的鉴权——
//!     rustdesk key 会下发到每个客户端，等于公开信息，不能单独用来证明"我是节点"；
//!   - **热更新**：hbbs 拉到新的中继列表后通过内部通道替换，无需重启。
//!
//! 说明：hbbs 走 lib crate、hbbr 是独立 binary，两者都 include 本模块。
//! 因此这里**不直接引用** `rendezvous_server` / `relay_server`，而是通过
//! 「函数指针回调」解耦：
//!   - hbbs 启动时 `set_relay_apply(rendezvous_server::apply_relay_list)`
//!   - hbbr 启动时 `set_limits_apply(relay_server::apply_limits)`
//!   - 指标**不再用共享原子量镜像**（历史上 ACTIVE_CONNS 只增不减）：
//!     各进程用 `set_conns_getter` / `set_peers_getter` 注册自己的取值函数，
//!     心跳时实时调用，谁维护谁负责。
//!
//! 环境变量（下划线与短横线两种写法都认，见 `env_get`）：
//!   RD_API_SERVER    api-server 地址，例如 https://183.24.70.210:21120
//!   RD_NODE_KEY      rustdesk key（与 hbbs/hbbr 的 -k 相同）
//!   RD_NODE_SECRET   节点专用密钥，与 api-server 的 node.secret 一致；
//!                    为空则不带 X-Node-Secret 请求头
//!   RD_NODE_ADDR     本节点对外地址 host:port（必须是公网 IPv4）
//!   RD_NODE_LAN_ADDR 本节点内网地址（可选；支持 `,` / `;` 分隔多个。**留空则自动探测**：
//!                    第一个是到 api-server 方向的出口网卡地址，再枚举本机其余网卡的
//!                    IPv4（业务网 / VPN / Docker 网桥），全部补上本节点端口上报，
//!                    由 api-server 逐个探测挑选。显式填写优先，格式 host:port）
//!   RD_NODE_REGION   地域标识（可选，省级 code，例如 GX）
//!   RD_NODE_NAME     节点显示名（可选）
//!   RD_RELAY_PULL    是否拉取中继列表；hbbs 默认 true、hbbr 默认 false
//!
//! 节点密钥的来源与轮换（`X-Node-Secret`）：
//!   - 启动时优先级：`.node_secret` 缓存文件（工作目录 / 二进制所在目录）> `RD_NODE_SECRET`；
//!     两者都没有则不带该请求头（服务端未启用密钥时仍可工作）。
//!   - 运行中每 60 秒调一次 `GET /api/node/secret`（需带当前或宽限期内的上一把密钥）：
//!     服务端返回的密钥与本机不同 → 原子写缓存（先写 `.node_secret.tmp` 再 rename）
//!     → 更新内存中的当前密钥 → info 日志「节点密钥已更新（服务端下发）」。
//!   - 服务端未配置 node.secret 时该接口仍返回 200，但 `secret` 为空串：
//!     **忽略空串、保持本地密钥不变**（否则会把已落盘的密钥清空）。
//!   - 该接口返回 401 表示本机密钥已超出服务端宽限期（current 与 rotated_at+7 天内的
//!     prev 都不匹配）：warn 提示检查 api-server 配置，继续用旧密钥重试，不退出线程。
//!   - 服务端同一时刻只保留一把 prev，因此后台连续轮换的间隔应大于本机 60 秒轮询周期。
//!   - 密钥明文**不写日志**；缓存文件在 unix 上以 0600 权限落盘。

use hbb_common::log;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// 中继列表热更新回调（仅 hbbs 注册）
type RelayApply = fn(Vec<String>) -> bool;
/// 从当前中继列表剔除指定地址的回调（仅 hbbs 注册）
type RelayRemove = fn(Vec<String>) -> bool;
/// 限速热更新回调（仅 hbbr 注册）。
///
/// 参数为 `Option<usize>`：`None` = 保持不变，`Some(0)` = 不限制（解除限速）。
type LimitsApply = fn(Option<usize>, Option<usize>, Option<usize>, Option<usize>, Option<usize>);
/// 指标取值回调（只能注册无捕获的 fn）。
type CountGetter = fn() -> usize;
/// 带宽累计字节取值回调（仅 hbbr 注册）：返回累计 (入向字节, 出向字节)。
///
/// hbbr 部署在 Windows 时没有 `/proc/net/dev`，改用中继转发循环里累计的字节数；
/// 语义也比"主机网卡总量"更准（只统计中继自己的流量）。
type BwGetter = fn() -> (u64, u64);

static RELAY_APPLY: once_cell::sync::OnceCell<RelayApply> = once_cell::sync::OnceCell::new();
static RELAY_REMOVE: once_cell::sync::OnceCell<RelayRemove> = once_cell::sync::OnceCell::new();
static LIMITS_APPLY: once_cell::sync::OnceCell<LimitsApply> = once_cell::sync::OnceCell::new();
/// hbbr 活跃连接数 getter（由 relay_server 注册）
static CONNS_GETTER: once_cell::sync::OnceCell<CountGetter> = once_cell::sync::OnceCell::new();
/// hbbs 在线 peer 数 getter（由 rendezvous_server 注册）
static PEERS_GETTER: once_cell::sync::OnceCell<CountGetter> = once_cell::sync::OnceCell::new();
/// hbbr 带宽累计字节 getter（由 relay_server 注册）
static BW_GETTER: once_cell::sync::OnceCell<BwGetter> = once_cell::sync::OnceCell::new();

/// 平台（api-server）下发的中继列表。
///
/// 优先级：平台下发 > 调度列表 > 本地 -r 启动参数。
/// Some(..) 表示平台已接管中继列表，此时调度拉取到的列表不再应用，
/// 避免两者每 30/60 秒互相覆盖（此前是"谁后跑谁生效"，结果不确定）。
/// 平台配置里去掉 relay_servers 后自动交回调度控制。
static PLATFORM_RELAYS: once_cell::sync::Lazy<std::sync::Mutex<Option<Vec<String>>>> =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(None));

static STARTED: std::sync::Once = std::sync::Once::new();

/// 心跳间隔
const HEARTBEAT_SECS: u64 = 15;
/// 拉取中继列表间隔
const RELAY_PULL_SECS: u64 = 60;
/// 拉取 api-server 下发配置的间隔
const CONFIG_PULL_SECS: u64 = 30;
/// 首轮拉取延迟：node_agent::start() 早于 RendezvousServer::start()（hbbs）
/// 与 relay io_loop（hbbr），立即拉取必然失败，等它们就绪再拉。
const FIRST_PULL_DELAY_SECS: u64 = 10;
/// 地址探测失败后的重试间隔
const ADDR_DETECT_RETRY_SECS: u64 = 300;
/// 节点密钥轮询间隔（复用现有定时循环，不新增高频请求）
const SECRET_PULL_SECS: u64 = 60;
/// 节点密钥缓存文件名：落在工作目录（systemd 的 WorkingDirectory）或二进制所在目录，
/// 与其它运行时旁路文件一致的落盘方式。
const NODE_SECRET_FILE: &str = ".node_secret";
/// 上报/探测的内网地址上限：多网卡机器可能列出十几个（Docker 网桥、虚拟网卡），
/// 截到 8 个避免 register payload 膨胀、api-server 探测耗时线性增长。
const LAN_ADDR_MAX: usize = 4;

/// 注册中继列表热更新回调（hbbs 启动时调用）。
///
/// hbbr 不注册该回调，因此在 hbbr 二进制里是 dead_code，显式允许。
#[allow(dead_code)]
pub fn set_relay_apply(f: RelayApply) {
    let _ = RELAY_APPLY.set(f);
}

/// 注册"剔除下线中继"回调（hbbs 启动时调用）。
///
/// 与 `set_relay_apply` 分开是必要的：下发列表是**整体替换**，而剔除是
/// **只减不增**。调度结果为空时前者按设计保留旧列表，于是"管理员下线"
/// 永远不生效；后者专门用来把下线地址从保留的列表里删掉。
#[allow(dead_code)]
pub fn set_relay_remove(f: RelayRemove) {
    let _ = RELAY_REMOVE.set(f);
}

/// 注册限速热更新回调（hbbr 启动时调用）。
pub fn set_limits_apply(f: LimitsApply) {
    let _ = LIMITS_APPLY.set(f);
}

/// 注册活跃连接数取值回调（hbbr 启动时传入 `relay_server::active_conns`）。
///
/// 替代原先「relay_server 往 node_agent::ACTIVE_CONNS 里镜像」的写法：
/// 镜像只在 accept 时 +1、连接关闭时漏减，导致 sessions 只增不减。
pub fn set_conns_getter(f: CountGetter) {
    let _ = CONNS_GETTER.set(f);
}

/// 注册在线 peer 数取值回调（hbbs 启动时传入 `rendezvous_server::online_peers`）。
///
/// 原实现的 `ONLINE_PEERS` 从未被写入，hbbs 心跳的 peers 恒为 0。
/// hbbr 不注册该回调，因此在 hbbr 二进制里是 dead_code，显式允许。
#[allow(dead_code)]
pub fn set_peers_getter(f: CountGetter) {
    let _ = PEERS_GETTER.set(f);
}

/// 注册带宽累计字节取值回调（hbbr 启动时传入 `relay_server::relay_bytes`）。
///
/// 注册后心跳的 `bw_in` / `bw_out` 用"两次心跳之间的中继转发字节差"算 bit/s；
/// 未注册（hbbs）时退回 Linux `/proc/net/dev`。hbb 不注册因此显式允许 dead_code。
#[allow(dead_code)]
pub fn set_bw_getter(f: BwGetter) {
    let _ = BW_GETTER.set(f);
}

/// 读取一个 RD_* 环境变量，兼容下划线与短横线两种写法。
///
/// 为什么两种都要认：hbbs 的 `common::init_args()` 会用 `arg_name()` 把 .env 的键
/// 规范成「大写 + 短横线」（`RD_API_SERVER` → `RD-API-SERVER`），而 hbbr 直接加载
/// .env、systemd/docker 的 `Environment=` 又用下划线形式。历史 bug：hbbs 上这些
/// 变量因此全部读不到，agent 静默不启动。
fn env_get(key: &str) -> Option<String> {
    let dashes = key.replace('_', "-");
    let mut names = vec![
        key.to_string(),
        key.to_uppercase(),
        dashes.clone(),
        dashes.to_uppercase(),
    ];
    names.dedup();
    for name in names {
        if let Ok(v) = std::env::var(&name) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn env_or(k: &str, d: &str) -> String {
    env_get(k).unwrap_or_else(|| d.to_string())
}

fn env_flag(k: &str, d: bool) -> bool {
    match env_get(k) {
        Some(v) => matches!(v.to_lowercase().as_str(), "1" | "true" | "y" | "yes"),
        None => d,
    }
}

/// 节点密钥缓存文件的候选路径，优先级：当前工作目录 → 二进制所在目录。
///
/// systemd 部署的 WorkingDirectory 是 `/var/lib/rustdesk-server/`，二进制却在
/// 别的目录（如 `/home/.../amd64/`）：两处都认（读时按顺序找），写时写到读到
/// 的那一份；都没有文件时默认写工作目录，失败再退回二进制目录。
fn node_secret_paths() -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        paths.push(cwd.join(NODE_SECRET_FILE));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(NODE_SECRET_FILE);
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    paths
}

/// 判断一个字符串是否“像可用的密钥”：非空、不含空白、长度合理。
///
/// 用于挡掉：缓存文件被截断/被编辑器写成多行、服务端下发空串把密钥清空。
/// 不校验字符集——密钥格式由 api-server 决定，agent 不做多余假设。
fn is_plausible_secret(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_whitespace())
}

/// 读取本地缓存的节点密钥，返回（缓存文件路径, 密钥）。
fn read_secret_file() -> Option<(std::path::PathBuf, String)> {
    for path in node_secret_paths() {
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let secret = raw.trim().to_string();
                if is_plausible_secret(&secret) {
                    return Some((path, secret));
                }
                log::warn!(
                    "[node-agent] 节点密钥缓存 {:?} 内容非法（空/含空白/过长），已忽略",
                    path
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => log::warn!("[node-agent] 读取节点密钥缓存 {:?} 失败: {}", path, e),
        }
    }
    None
}

/// 启动时的节点密钥来源：`.node_secret` 缓存文件 > `RD_NODE_SECRET` 环境变量 > 空。
///
/// 缓存文件优先于环境变量：管理员在后台轮换密钥后，节点把新密钥落盘，
/// 之后重启进程也不会退回 systemd 里的旧环境变量值。
///
/// 返回值第二项是后续写缓存要用的路径：读到文件则为该文件，否则为候选里的
/// 第一项（工作目录）。
fn load_node_secret() -> (String, std::path::PathBuf) {
    let candidates = node_secret_paths();
    if let Some((path, secret)) = read_secret_file() {
        log::info!("[node-agent] 节点密钥来自缓存文件 {:?}", path);
        return (secret, path);
    }
    let path = candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| std::path::PathBuf::from(NODE_SECRET_FILE));
    let secret = env_or("RD_NODE_SECRET", "");
    if !secret.is_empty() {
        log::info!("[node-agent] 节点密钥来自环境变量 RD_NODE_SECRET");
    }
    (secret, path)
}

/// 原子写节点密钥缓存：先写 `.node_secret.tmp`，再 rename 覆盖正式文件。
///
/// Publish a complete file atomically, retaining the old cache if replacement fails.
/// NamedTempFile restricts access at creation on Unix and supports replacement on Windows.
fn save_secret_atomic(path: &std::path::Path, secret: &str) -> bool {
    use std::io::Write;
    let result = (|| -> std::io::Result<()> {
        let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        writeln!(file, "{}", secret)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    })();
    if let Err(error) = result {
        log::warn!("[node-agent] 节点密钥缓存落盘失败 {:?}: {}", path, error);
        return false;
    }
    true
}

/// 写密钥缓存：优先写已确定的路径，失败则尝试其它候选路径（工作目录 ↔ 二进制目录），
/// 成功时把 `cache_path` 切到该路径，后续持续写到同一位置。
fn persist_secret(cache_path: &mut std::path::PathBuf, secret: &str) -> bool {
    if save_secret_atomic(cache_path, secret) {
        return true;
    }
    for path in node_secret_paths() {
        if path == *cache_path {
            continue;
        }
        if save_secret_atomic(&path, secret) {
            log::info!("[node-agent] 节点密钥缓存改写到 {:?}", path);
            *cache_path = path;
            return true;
        }
    }
    false
}

/// 启动节点 agent（每个进程最多一次）。`kind` 为 "hbbs" 或 "hbbr"。
///
/// **不阻塞调用方**：公网地址探测（最多 5s）在 run() 的后台线程里做，
/// 历史上它在启动主线程上跑，最坏拖慢服务启动 5 秒。
pub fn start(kind: &'static str) {
    let port = if kind == "hbbr" { 21117 } else { 21116 };
    start_with_port(kind, port);
}

/// Uses the effective listening port when auto-detecting the node's advertised addresses.
pub fn start_with_port(kind: &'static str, default_port: u16) {
    STARTED.call_once(|| {
        let api = env_or("RD_API_SERVER", "").trim_end_matches('/').to_owned();
        if api.is_empty() {
            log::info!("[node-agent] 未配置 RD_API_SERVER，节点上报功能未启用");
            return;
        }
        let key = env_or("RD_NODE_KEY", "");
        // 密钥来源：缓存文件 > 环境变量（详见 load_node_secret 的说明）
        let (secret, secret_path) = load_node_secret();
        let addr = env_or("RD_NODE_ADDR", "");
        let lan_addr = env_or("RD_NODE_LAN_ADDR", "");
        let region = env_or("RD_NODE_REGION", "");
        let name = env_or("RD_NODE_NAME", "");
        let pull_relays = env_flag("RD_RELAY_PULL", kind == "hbbs");
        log::info!(
            "[node-agent] 启动: kind={} addr={} api={} region={} pull_relays={} node_secret={}",
            kind,
            if addr.is_empty() {
                "(未配置，后台探测)"
            } else {
                addr.as_str()
            },
            api,
            region,
            pull_relays,
            if secret.is_empty() { "未启用" } else { "已配置" },
        );
        std::thread::spawn(move || {
            run(
                kind,
                &api,
                &key,
                secret,
                secret_path,
                &addr,
                &lan_addr,
                &region,
                &name,
                pull_relays,
                default_port,
            )
        });
    });
}

/// 解析一个候选对外地址字符串：`IPv4:port`，或裸 `IPv4`（补默认端口）。
///
/// 只接受 IPv4：api-server / 客户端的中继地址都按 `host:port` 处理，
/// IPv6 需要方括号且下游未验证，直接拒绝比注册一个连不上的地址好。
fn parse_node_addr(raw: &str, default_port: u16) -> Option<(String, Ipv4Addr)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let with_port = if raw.contains(':') {
        raw.to_string()
    } else {
        format!("{}:{}", raw, default_port)
    };
    match with_port.parse::<SocketAddr>() {
        Ok(SocketAddr::V4(v4)) => {
            if v4.port() == 0 {
                return None;
            }
            Some((with_port, *v4.ip()))
        }
        Ok(SocketAddr::V6(_)) => {
            log::warn!("[node-agent] 只支持 IPv4 对外地址，已忽略 {:?}", raw);
            None
        }
        Err(_) => {
            log::warn!(
                "[node-agent] {:?} 不是合法的 IPv4 host:port（示例 203.0.113.10:21117）",
                raw
            );
            None
        }
    }
}

/// 拒绝把回环 / 私网 / 链路本地 / 保留地址当作「对外地址」注册。
///
/// 不直接用 `Ipv4Addr::is_private()`：这里手写网段判断，顺带覆盖 CGNAT
/// （100.64/10，运营商大内网常见）与保留测试网段，且不依赖较新的 std API。
fn is_forbidden_public_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] >= 240
        || o[0] == 0
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

/// 用 UDP `connect` 让内核按路由表选出「到 api-server 方向」的出口网卡地址。
///
/// 不发包、不握手：`connect` 只做一次路由查询，`local_addr()` 拿到的就是这个方向
/// 上的本地地址 —— 也正是 api-server 最可能探测通、同内网客户端可以直接连的那个。
///
/// 探测失败、拿到回环（同机部署时 api-server 走 127.0.0.1）或 IPv6 时返回 `None`，
/// 由调用方跳过该候选、退回其它网卡。
fn detect_egress_ip(api: &str) -> Option<Ipv4Addr> {
    let rest = api
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = rest.split('/').next()?.split(':').next()?.trim();
    if host.is_empty() {
        return None;
    }
    // 端口只用于让内核算路：UDP 不握手，连不上也无所谓
    let port = rest
        .split('/')
        .next()
        .and_then(|hp| hp.rsplit(':').next())
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(443);
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect((host, port)).ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if is_usable_lan_ip(v4) => Some(v4),
        _ => None,
    }
}

/// 内网候选地址过滤：**只保留私网段**。
///
/// 为什么要收紧到私网段：这些地址会被 api-server 逐个探测（串行、每个有超时），
/// 也会被客户端拿去尝试直连。把公网网卡地址、容器/虚拟机网桥（172.17、192.168.x）之外的
/// 杂项塞进去，只会让"本机不在那个网段"的客户端每次建连都白等一轮探测超时。
///
/// 保留范围：10/8、172.16/12、192.168/16，以及运营商大内网 100.64/10（Tailscale
/// 等组网也用这个段，同组网的客户端与节点之间确实可直连）。
fn is_usable_lan_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return false;
    }
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// 把一个 IPv4 追加进内网候选列表（过滤 + 补端口 + 去重 + 上限）。
fn push_lan_addr(addrs: &mut Vec<String>, ip: Ipv4Addr, default_port: u16) {
    if addrs.len() >= LAN_ADDR_MAX || !is_usable_lan_ip(ip) {
        return;
    }
    let addr = format!("{}:{}", ip, default_port);
    if !addrs.contains(&addr) {
        addrs.push(addr);
    }
}

/// 自动探测本机全部候选内网地址（`ip:端口`），交给 api-server 逐个探测挑选。
///
/// 顺序：
///   1. **第一个固定为「到 api-server 方向的出口网卡地址」**（UDP 路由探测，见
///      [`detect_egress_ip`]）—— 这是历史上唯一上报的那个，服务端优先试它；
///   2. 再用 `local_ip_address::list_afinet_netifas()` 枚举本机其它网卡上的 IPv4
///      （业务网 / VPN / Docker 网桥），去重后按枚举顺序追加。
///
/// 过滤规则见 [`is_usable_lan_ip`]；全部补 `:<default_port>`；最多 [`LAN_ADDR_MAX`] 个。
/// 探测失败返回空 Vec，调用方按"没有内网地址"处理（不影响注册，api-server 会退回探测公网地址）。
fn detect_lan_addrs(api: &str, default_port: u16) -> Vec<String> {
    let mut addrs: Vec<String> = Vec::new();
    if let Some(ip) = detect_egress_ip(api) {
        push_lan_addr(&mut addrs, ip, default_port);
    }
    match local_ip_address::list_afinet_netifas() {
        Ok(list) => {
            for (_, ip) in list {
                if let std::net::IpAddr::V4(v4) = ip {
                    push_lan_addr(&mut addrs, v4, default_port);
                }
            }
        }
        Err(e) => log::warn!("[node-agent] 枚举本机网卡失败: {}", e),
    }
    addrs
}

/// 解析显式配置的 `RD_NODE_LAN_ADDR`：支持 `,` / `;` 分隔多个地址。
///
/// 每个地址都走 [`parse_node_addr`] 规范化（裸 IP 补默认端口、IPv6 拒绝、非法项 warn 跳过），
/// 回环 / 0.0.0.0 忽略；去重后最多 [`LAN_ADDR_MAX`] 个。
fn parse_lan_addrs(raw: &str, default_port: u16) -> Vec<String> {
    let mut addrs: Vec<String> = Vec::new();
    for item in raw.split(|c| c == ',' || c == ';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        match parse_node_addr(item, default_port) {
            Some((addr, ip)) if !is_usable_lan_ip(ip) => {
                log::warn!("[node-agent] RD_NODE_LAN_ADDR={} 是回环/不可用地址，已忽略", addr);
            }
            Some((addr, _)) => {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
                if addrs.len() >= LAN_ADDR_MAX {
                    break;
                }
            }
            None => log::warn!(
                "[node-agent] RD_NODE_LAN_ADDR={:?} 不是合法的 IPv4 host:port（已忽略）",
                item
            ),
        }
    }
    addrs
}

/// 选择可注册的对外地址（在 agent 线程里调用，失败只 warn、不阻塞服务）。
///
/// 优先级：
///   1. 显式 `RD_NODE_ADDR`：必须是公网 IPv4（回环/私网一律拒绝，私网请填 RD_NODE_LAN_ADDR）；
///   2. 自动探测公网 IP（`RD_PUBLIC_IP_URL`，默认 ifconfig.me/ip），只接受可解析的 IPv4；
///   3. 探测失败退回**第一个内网候选**（显式配置的第一项，或自动探测的出口网卡地址）；
///   4. 都没有 → `None`：调用方**暂不注册**并打 warn。
///
/// 历史缺陷：探测失败会兜底 `127.0.0.1:21117`，api-server 里因此出现一台
/// addr=127.0.0.1 的"幽灵中继"，客户端拿到后永远连不上。
fn resolve_node_addr(explicit: &str, lan_addr: &str, default_port: u16) -> Option<String> {
    if !explicit.trim().is_empty() {
        match parse_node_addr(explicit, default_port) {
            Some((addr, ip)) => {
                if is_forbidden_public_ip(ip) {
                    log::warn!(
                        "[node-agent] RD_NODE_ADDR={} 是回环/私网等不可用地址，不作为对外地址注册；\
                         如需上报内网地址请改配 RD_NODE_LAN_ADDR（必须带端口）",
                        addr
                    );
                } else {
                    log::info!("[node-agent] 使用显式配置的对外地址 addr={}", addr);
                    return Some(addr);
                }
            }
            None => log::warn!("[node-agent] RD_NODE_ADDR={:?} 不可用，尝试自动探测", explicit.trim()),
        }
    }
    if let Some(addr) = detect_public_addr(default_port) {
        log::info!("[node-agent] 公网地址探测成功 addr={}", addr);
        return Some(addr);
    }
    log::warn!("[node-agent] 公网地址探测失败（RD_PUBLIC_IP_URL 不可达或返回非 IPv4）");
    if !lan_addr.trim().is_empty() {
        match parse_node_addr(lan_addr, default_port) {
            Some((addr, ip)) if ip.is_loopback() || ip.is_unspecified() => {
                log::warn!("[node-agent] 内网地址 {} 是回环地址，已忽略", addr);
            }
            Some((addr, _)) => {
                log::warn!(
                    "[node-agent] 对外地址退回第一个内网地址 {}（公网探测失败，外部客户端可能连不上）",
                    addr
                );
                return Some(addr);
            }
            None => log::warn!(
                "[node-agent] 内网地址 {:?} 不是合法的 IPv4 host:port（必须带端口，如 10.126.126.5:21117）",
                lan_addr.trim()
            ),
        }
    }
    None
}

/// 探测本机公网 IP（只返回 IPv4）。
///
/// 说明：agent 与 api-server 同机时走 127.0.0.1，api-server 只能看到回环地址，
/// 因此无法由 api-server 反推公网 IP，这里改用外部回显服务探测。
/// 最多阻塞 5s，只在 agent 后台线程里调用。
fn detect_public_addr(port: u16) -> Option<String> {
    let url = env_or("RD_PUBLIC_IP_URL", "https://ifconfig.me/ip");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
    let ip = client
        .get(&url)
        .send()
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .ok()?
        .trim()
        .to_string();
    if ip.is_empty() || ip.len() > 45 {
        return None;
    }
    let v4: Ipv4Addr = match ip.parse() {
        Ok(v4) => v4,
        Err(_) => {
            log::warn!("[node-agent] 公网探测返回非 IPv4 地址 {:?}，已忽略", ip);
            return None;
        }
    };
    if is_forbidden_public_ip(v4) {
        log::warn!("[node-agent] 公网探测返回不可用地址 {}，已忽略", v4);
        return None;
    }
    Some(format!("{}:{}", v4, port))
}

fn build_client() -> Option<reqwest::blocking::Client> {
    let insecure = env_flag("RD_API_INSECURE_TLS", false);
    let mut builder = client_builder(insecure);
    if let Some(path) = env_get("RD_API_CA_CERT") {
        let pem = std::fs::read(path).ok()?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem).ok()?);
    }
    builder.build().ok()
}

fn client_builder(insecure: bool) -> reqwest::blocking::ClientBuilder {
    reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(insecure)
        // Custom authentication headers must never be forwarded to a redirect target.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
}

fn successful_json(resp: reqwest::blocking::Response) -> Option<serde_json::Value> {
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().ok()?;
    if body.get("code").is_some_and(|code| code.as_i64() != Some(0)) {
        return None;
    }
    Some(body)
}

/// 给节点接口请求统一加鉴权头：rustdesk key + 节点专用密钥。
///
/// `X-Node-Secret` 是 api-server 的 `node.secret`；为空则不带该 header
/// （未配置时 api-server 只告警放行，兼容升级）。
fn with_auth(
    mut req: reqwest::blocking::RequestBuilder,
    key: &str,
    secret: &str,
) -> reqwest::blocking::RequestBuilder {
    if !key.is_empty() {
        req = req.header("X-Rustdesk-Key", key);
    }
    if !secret.is_empty() {
        req = req.header("X-Node-Secret", secret);
    }
    req
}

fn post_json(
    client: &reqwest::blocking::Client,
    url: &str,
    key: &str,
    secret: &str,
    body: &serde_json::Value,
) -> bool {
    let req = with_auth(client.post(url).json(body), key, secret);
    match req.send() {
        Ok(resp) => {
            let status = resp.status();
            if !status.is_success() {
                log::warn!("[node-agent] POST {} 返回 {}", url, status);
                return false;
            }
            status == reqwest::StatusCode::NO_CONTENT || successful_json(resp).is_some()
        }
        Err(e) => {
            log::warn!("[node-agent] POST {} 失败: {}", url, e);
            false
        }
    }
}

/// 读取配置里的整数项；缺省 / `null` 返回 None（= 保持不变），`0` = 不限制。
///
/// 兼容 32 这类整数与 32.0 这类浮点；负数 / NaN / 无穷视为非法，返回 None（忽略）。
fn cfg_u64(cfg: &serde_json::Value, key: &str) -> Option<u64> {
    let v = cfg.get(key)?;
    if v.is_null() {
        return None;
    }
    v.as_u64().or_else(|| {
        v.as_f64().and_then(|f| {
            if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f < u64::MAX as f64 {
                Some(f as u64)
            } else {
                log::warn!("[node-agent] 配置项 {}={} 非法（应为非负数），已忽略", key, f);
                None
            }
        })
    })
}

/// 读取配置里的浮点项；缺省 / `null` 返回 None（= 保持不变）。
fn cfg_f64(cfg: &serde_json::Value, key: &str) -> Option<f64> {
    let v = cfg.get(key)?;
    if v.is_null() {
        return None;
    }
    v.as_f64()
}

/// 校验并换算 `downgrade_threshold` 的量纲。
///
/// 约定 api-server 传 **0~1 的比例**（0.66 = 66%）。误传百分数（如 66）时
/// 直接 ×100 会变成 6600%，自动降级永不触发；所以这里做量纲校验：
///   - 0~1：按比例换算成百分比整数；
///   - 1~100：按百分数解释（兼容旧/误配置），并告警；
///   - >100 或 <0：非法，告警并忽略（保持原值）。
///
/// 0 表示关闭自动降级（阈值 0 会让降级条件恒真，故单独语义化）。
fn normalize_threshold(x: f64) -> Option<usize> {
    if !x.is_finite() || x < 0.0 {
        log::warn!("[node-agent] downgrade_threshold={} 非法，已忽略", x);
        return None;
    }
    if x > 100.0 {
        log::warn!(
            "[node-agent] downgrade_threshold={} 超出 0~1 约定（疑似量纲错误），已忽略；传 0 表示关闭自动降级",
            x
        );
        return None;
    }
    if x > 1.0 {
        log::warn!(
            "[node-agent] downgrade_threshold={} 超出 0~1 约定，按百分数 {}% 解释",
            x,
            x.round() as usize
        );
        return Some(x.round() as usize);
    }
    Some((x * 100.0).round() as usize)
}

#[allow(clippy::too_many_arguments)]
fn run(
    kind: &'static str,
    api: &str,
    key: &str,
    mut secret: String,
    mut secret_path: std::path::PathBuf,
    explicit_addr: &str,
    lan_addr: &str,
    region: &str,
    name: &str,
    pull_relays: bool,
    default_port: u16,
) {
    let Some(client) = build_client() else {
        log::error!("[node-agent] 无法创建 HTTP client，节点上报已停用");
        return;
    };
    let started = Instant::now();
    // 内网地址：显式配置优先（支持 `,`/`;` 多个）；没配就自动探测全部候选。
    // 第一个候选既用于 register 的兼容字段 `lan_addr`，也作为对外地址探测失败时的回落。
    let mut lan_addrs = parse_lan_addrs(lan_addr, default_port);
    if !lan_addrs.is_empty() {
        log::info!(
            "[node-agent] 使用显式配置的内网地址: {}（共 {} 个）",
            lan_addrs.join(", "),
            lan_addrs.len()
        );
    } else {
        lan_addrs = detect_lan_addrs(api, default_port);
        if !lan_addrs.is_empty() {
            log::info!(
                "[node-agent] 自动探测内网地址: {}（共 {} 个）",
                lan_addrs.join(", "),
                lan_addrs.len()
            );
        }
    }
    if lan_addrs.is_empty() {
        log::info!("[node-agent] 无内网地址（未配置且自动探测失败），仅上报对外地址");
    }
    let lan_addr = lan_addrs.first().cloned().unwrap_or_default();
    // 地址探测最多阻塞 5s，但只阻塞本线程，不影响 hbbs/hbbr 启动。
    let mut addr = resolve_node_addr(explicit_addr, &lan_addr, default_port);
    let mut last_detect = Instant::now();
    if addr.is_none() {
        log::warn!(
            "[node-agent] 暂无可用的对外地址，暂不注册；{}s 后重试探测（可用 RD_NODE_ADDR / RD_NODE_LAN_ADDR 显式指定）",
            ADDR_DETECT_RETRY_SECS
        );
    }
    let mut node_id = addr.as_ref().map(|a| format!("{}@{}", kind, a));
    let mut registered = false;
    let mut last_cfg: Option<Instant> = None;
    let mut last_pull: Option<Instant> = None;
    let mut last_secret: Option<Instant> = None;

    loop {
        // 地址未知（探测失败）时按固定间隔重试；探测在后台线程，失败不影响服务
        if addr.is_none() && last_detect.elapsed() >= Duration::from_secs(ADDR_DETECT_RETRY_SECS) {
            last_detect = Instant::now();
            addr = resolve_node_addr(explicit_addr, &lan_addr, default_port);
            if let Some(a) = addr.as_ref() {
                log::info!("[node-agent] 地址探测成功，开始注册 addr={}", a);
                node_id = Some(format!("{}@{}", kind, a));
            } else {
                log::warn!(
                    "[node-agent] 仍无可用对外地址，继续跳过注册（{}s 后重试）",
                    ADDR_DETECT_RETRY_SECS
                );
            }
        }

        let (addr, node_id) = match (addr.as_deref(), node_id.as_deref()) {
            (Some(a), Some(id)) => (a, id),
            _ => {
                // 不注册 / 不心跳：api-server 的心跳接口要求节点已注册
                // （service/node.go: "节点未注册"），用空地址注册更会污染节点表。
                std::thread::sleep(Duration::from_secs(HEARTBEAT_SECS));
                continue;
            }
        };

        if !registered {
            let body = serde_json::json!({
                "node_id": node_id,
                "kind": kind,
                "name": name,
                "addr": addr,
                // 兼容旧服务端：只认单个内网地址
                "lan_addr": lan_addr.as_str(),
                // 新增：全部候选内网地址，由 api-server 逐个探测挑选（空数组也要如实上报）
                "lan_addrs": &lan_addrs,
                "region": region,
                "version": crate::version::VERSION,
            });
            registered = post_json(
                &client,
                &format!("{}/api/node/register", api),
                key,
                &secret,
                &body,
            );
            if registered {
                log::info!("[node-agent] 节点已注册: {}", node_id);
            }
        }

        if registered {
            // 指标：hbbs 上报在线 peer 数，hbbr 上报活跃连接数。
            // 由各进程注册的 getter 实时取值（不再用只增不减的镜像原子量）。
            let peers = PEERS_GETTER.get().map_or(0, |f| f());
            let sessions = CONNS_GETTER.get().map_or(0, |f| f());
            // CPU / 内存 / 带宽：跨平台采样（Linux 走 /proc，Windows 走 Win32 API，
            // 带宽优先用中继自身吞吐计数）。首次调用只建立基线，之后按两次心跳的
            // 差值算占用率与速率。
            let m = sample_metrics();
            let hb = serde_json::json!({
                "node_id": node_id,
                "peers": peers,
                "sessions": sessions,
                "bw_in": m.bw_in,
                "bw_out": m.bw_out,
                "cpu_pct": m.cpu_pct,
                "mem_pct": m.mem_pct,
                "uptime_sec": started.elapsed().as_secs(),
                "version": crate::version::VERSION,
            });
            if !post_json(
                &client,
                &format!("{}/api/node/heartbeat", api),
                key,
                &secret,
                &hb,
            ) {
                // 心跳失败多为 api-server 重启或网络抖动：下一轮重新注册
                registered = false;
            }
        }

        let now = Instant::now();
        // 首轮延迟 FIRST_PULL_DELAY_SECS：node_agent::start() 早于
        // RendezvousServer::start() / relay io_loop，立即拉取必然失败。
        let cfg_due = last_cfg
            .map_or(started.elapsed() >= Duration::from_secs(FIRST_PULL_DELAY_SECS), |t| {
                now.duration_since(t) >= Duration::from_secs(CONFIG_PULL_SECS)
            });
        if registered && cfg_due {
            last_cfg = Some(now);
            pull_and_apply_config(&client, api, key, &secret, node_id);
        }

        let pull_due = last_pull.map_or(
            started.elapsed() >= Duration::from_secs(FIRST_PULL_DELAY_SECS),
            |t| now.duration_since(t) >= Duration::from_secs(RELAY_PULL_SECS),
        );
        if pull_relays && pull_due {
            last_pull = Some(now);
            pull_and_apply_relays(&client, api, key, &secret);
        }

        // 节点密钥轮询：每 60s 一次（复用本定时循环，不新增线程/高频请求）。
        // 服务端在后台轮换密钥后，节点在这里自动换成新密钥并落盘，无需改 systemd、无需重启。
        // 与是否已注册无关：注册本身也需要正确密钥，密钥失效时要能尽快恢复。
        let secret_due = last_secret.map_or(
            started.elapsed() >= Duration::from_secs(FIRST_PULL_DELAY_SECS),
            |t| now.duration_since(t) >= Duration::from_secs(SECRET_PULL_SECS),
        );
        if secret_due {
            last_secret = Some(now);
            pull_and_apply_secret(&client, api, key, &mut secret, &mut secret_path);
        }

        std::thread::sleep(Duration::from_secs(HEARTBEAT_SECS));
    }
}

/// `GET /api/node/secret` 的一次拉取结果。
enum SecretFetch {
    /// 服务端密钥与本机一致，无需变更
    Unchanged,
    /// 已更新内存中的密钥（并尽量落盘）
    Updated,
    /// 401：本机密钥已超出服务端宽限期
    Unauthorized,
    /// 其它失败（网络 / 限流 / 响应格式异常）
    Failed,
}

/// 拉取服务端当前节点密钥并按需落盘、更新内存（每 60s 一次，同一个 std::thread 内串行调用）。
///
/// 契约（与 api-server 严格一致）：
///   - 请求头 `X-Node-Secret` = 本机当前密钥（服务端在宽限期内也接受上一把）；
///   - 200：`{"code":0,"data":{"secret":"<当前密钥>","rotated_at":<unix秒>}}`；
///   - 401：本机密钥已不被接受（宽限期已过）→ warn 后继续用旧密钥重试，**不退出线程**。
///
/// 安全：全程不打印密钥明文，只打印「已更新」与缓存文件路径。
fn pull_and_apply_secret(
    client: &reqwest::blocking::Client,
    api: &str,
    key: &str,
    current: &mut String,
    cache_path: &mut std::path::PathBuf,
) -> SecretFetch {
    let url = format!("{}/api/node/secret", api);
    let req = with_auth(client.get(&url), key, current);
    let resp = match req.send() {
        Ok(r) => r,
        Err(e) => {
            log::debug!("[node-agent] 拉取节点密钥失败: {}", e);
            return SecretFetch::Failed;
        }
    };
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        // 服务端已配置 node.secret，且本机密钥既不是 current、也不在 7 天宽限期内的 prev
        log::warn!(
            "[node-agent] 节点密钥已失效，请检查 api-server 配置（宽限期已过，GET /api/node/secret 返回 401）；继续用旧密钥重试"
        );
        return SecretFetch::Unauthorized;
    }
    if !status.is_success() {
        log::warn!("[node-agent] 拉取节点密钥返回 {}", status);
        return SecretFetch::Failed;
    }
    let body = match successful_json(resp) {
        Some(v) => v,
        None => {
            log::warn!("[node-agent] 节点密钥请求失败，保留本地密钥");
            return SecretFetch::Failed;
        }
    };
    let Some(secret) = body["data"]["secret"].as_str().map(str::trim) else {
        log::warn!("[node-agent] 节点密钥响应缺少 data.secret，已忽略");
        return SecretFetch::Failed;
    };
    // 服务端未配置 node.secret 时仍返回 200，但 secret 为空串：
    // 必须**保持本地密钥不变**，否则会把已落盘/环境变量里的密钥清空。
    if secret.is_empty() {
        log::debug!("[node-agent] 服务端未配置节点密钥（下发空串），保持本地密钥不变");
        return SecretFetch::Unchanged;
    }
    if !is_plausible_secret(secret) {
        log::warn!("[node-agent] 服务端下发的节点密钥格式非法（含空白/过长），已忽略");
        return SecretFetch::Failed;
    }
    if secret == current.as_str() {
        return SecretFetch::Unchanged;
    }
    // 落盘失败也更新内存：先保证本次运行可用，落盘问题只影响重启后的初值
    if persist_secret(cache_path, secret) {
        log::info!(
            "[node-agent] 节点密钥已更新（服务端下发），缓存文件 {:?}",
            cache_path
        );
    } else {
        log::warn!("[node-agent] 节点密钥已更新（服务端下发），但缓存落盘失败，仅在内存生效");
    }
    *current = secret.to_string();
    SecretFetch::Updated
}

/// 拉取调度排序后的中继列表并热更新到 hbbs。
fn pull_and_apply_relays(client: &reqwest::blocking::Client, api: &str, key: &str, secret: &str) {
    let url = format!("{}/api/node/relays", api);
    let req = with_auth(client.get(&url), key, secret);
    let resp = match req.send() {
        Ok(r) => r,
        Err(e) => {
            log::warn!("[node-agent] 拉取中继列表失败: {}", e);
            return;
        }
    };
    let v = match successful_json(resp) {
        Some(v) => v,
        None => {
            log::warn!("[node-agent] 中继列表请求失败，保留现有配置");
            return;
        }
    };
    let Some(list) = v["data"]["relays"].as_array() else {
        log::warn!("[node-agent] 中继列表格式异常");
        return;
    };
    // 管理员手动下线的中继地址。它们可能仍出现在我们**保留的旧列表**里
    // （调度返回空时按设计不覆盖），因此单独剔除一次。
    let disabled: Vec<String> = v["data"]["disabled"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !disabled.is_empty() {
        match RELAY_REMOVE.get() {
            Some(f) => {
                if f(disabled.clone()) {
                    log::info!("[node-agent] 已剔除下线中继: {:?}", disabled);
                }
            }
            None => log::debug!("[node-agent] 本进程未注册剔除回调，跳过了下线中继"),
        }
    }
    // 中继列表**只放对外（公网）地址**。
    //
    // 内网地址不能摊平进来：客户端选中的中继地址会通过 RequestRelay 原样转发给对端
    // （hbbs 只改 socket_addr），对端在公网就连不上私有地址了。
    // 内网优化走客户端侧：它从 api-server 拉「公网 → 内网」映射，
    // 本机改连内网地址、通告对端的仍是公网地址（同一台 hbbr 按 uuid 配对）。
    let mut seen = std::collections::HashSet::new();
    let addrs: Vec<String> = list
        .iter()
        .filter_map(|x| x["addr"].as_str())
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .filter(|a| seen.insert(a.to_string()))
        .map(|a| a.to_string())
        .collect();
    if addrs.is_empty() {
        // 全部节点离线/下线时不覆盖现有配置，避免把中继列表清空导致客户端无中继可用
        log::warn!("[node-agent] 调度返回空列表，保留现有中继配置");
        return;
    }
    // 平台下发优先：平台已指定中继列表时，调度结果不再覆盖
    if PLATFORM_RELAYS.lock().map(|g| g.is_some()).unwrap_or(false) {
        log::debug!("[node-agent] 平台配置已接管中继列表，忽略调度结果");
        return;
    }
    match RELAY_APPLY.get() {
        Some(f) => {
            if f(addrs.clone()) {
                log::info!("[node-agent] 已热更新中继列表（调度）: {:?}", addrs);
            } else {
                log::warn!("[node-agent] 中继列表热更新失败");
            }
        }
        None => log::info!("[node-agent] 本进程未注册中继热更新回调，跳过"),
    }
}

/// 拉取 api-server 下发的节点配置并热应用。
///
/// 支持热改的项：
///   - `relay_servers`（hbbs）→ 通过内部通道替换中继列表
///   - `limit_speed_mbps` / `single_bandwidth_mbps` / `total_bandwidth_mbps` /
///     `downgrade_threshold` / `downgrade_start_check_sec`（hbbr）→ 更新运行时参数
///
/// 量纲约定（与 api-server 严格一致）：
///   - 三个 bandwidth 是 **Mbit/s 整数**；
///   - `downgrade_threshold` 是 **0~1 的比例浮点**；
///   - `downgrade_start_check_sec` 是**秒整数**；
///   - 键缺省 / `null` = 保持不变；`0` = 不限制（解除限速）。
///
/// 其余启动参数（key / port / mask / must_login）**无法热改**，由后台仅做展示，
/// 这里遇到会打印提示而不是假装成功。
fn pull_and_apply_config(
    client: &reqwest::blocking::Client,
    api: &str,
    key: &str,
    secret: &str,
    node_id: &str,
) {
    let url = format!("{}/api/node/config?node_id={}", api, node_id);
    let req = with_auth(client.get(&url), key, secret);
    let resp = match req.send() {
        Ok(r) => r,
        Err(e) => {
            log::debug!("[node-agent] 拉取节点配置失败: {}", e);
            return;
        }
    };
    let v = match successful_json(resp) {
        Some(v) => v,
        None => return,
    };
    let Some(cfg_str) = v["data"]["config"].as_str() else {
        return;
    };
    let cfg: serde_json::Value = match serde_json::from_str(if cfg_str.trim().is_empty() { "{}" } else { cfg_str }) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[node-agent] 节点配置 JSON 非法: {}", e);
            return;
        }
    };

    if !cfg.is_object() {
        return;
    }
    // 1) 中继列表（hbbs 热更新）
    // 平台配置里没有 relay_servers（或为空）时，交回调度列表控制
    let has_platform_relays = cfg["relay_servers"]
        .as_array()
        .map(|a| {
            a.iter()
                .any(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
        })
        .unwrap_or(false);
    if !has_platform_relays {
        if let Ok(mut g) = PLATFORM_RELAYS.lock() {
            if g.is_some() {
                *g = None;
                log::info!("[node-agent] 平台配置已移除中继列表，交回调度控制");
            }
        }
    }
    if let Some(list) = cfg["relay_servers"].as_array() {
        let addrs: Vec<String> = list
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();
        if !addrs.is_empty() {
            if let Some(f) = RELAY_APPLY.get() {
                if f(addrs.clone()) {
                    // Claim precedence only after the running server accepted the update.
                    if let Ok(mut g) = PLATFORM_RELAYS.lock() {
                        *g = Some(addrs.clone());
                    }
                    log::info!(
                        "[node-agent] 已按平台下发更新中继列表（平台优先，调度不再覆盖）: {:?}",
                        addrs
                    );
                }
            }
        }
    }

    // 2) hbbr 限速与降级（热更新）
    if let Some(f) = LIMITS_APPLY.get() {
        // Mbit/s 整数 → bit/s；32 位平台上 saturating，避免乘法溢出回绕
        let mbps = |k: &str| -> Option<usize> {
            cfg_u64(&cfg, k).map(|x| {
                usize::try_from(x)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(1024 * 1024)
            })
        };
        let limit = mbps("limit_speed_mbps");
        let single = mbps("single_bandwidth_mbps");
        let total = mbps("total_bandwidth_mbps");
        let threshold = cfg_f64(&cfg, "downgrade_threshold").and_then(normalize_threshold);
        let check_ms = cfg_u64(&cfg, "downgrade_start_check_sec").map(|x| {
            usize::try_from(x)
                .unwrap_or(usize::MAX)
                .saturating_mul(1000)
        });
        if limit.is_some() || single.is_some() || total.is_some() || threshold.is_some()
            || check_ms.is_some()
        {
            f(limit, single, total, threshold, check_ms);
        }
    }

    // 3) 启动参数类：无法热改，明确提示而不是静默忽略
    for k in ["key", "port", "mask", "must_login"] {
        if cfg.get(k).map(|x| !x.is_null()).unwrap_or(false) {
            log::warn!(
                "[node-agent] 配置项 {} 属于启动参数，热更新不生效，需重启进程后由启动参数决定",
                k
            );
        }
    }
}

// ===== 主机指标采集（CPU / 内存 / 带宽）=====
//
// 跨平台分工：
//   - CPU：Linux 读 /proc/stat；Windows 调 Win32 `GetSystemTimes`（kernel 时间含 idle）；
//   - 内存：Linux 读 /proc/meminfo；Windows 调 `GlobalMemoryStatusEx().memory_load`；
//   - 带宽：优先用「中继自身转发字节数」（hbbr 注册 BW_GETTER，Windows/Linux 都可用，
//     且只统计本进程流量）；未注册时退回 Linux /proc/net/dev（hbbs 的旧逻辑）。
//
// 三项都按"两次采样之间的变化"计算，因此首次调用只建立基线、返回全 0；
// 之后每次心跳（15s）都会得到真实值。任何一项采集失败都只让该项为 0，不影响心跳。

/// 一次采样得到的节点负载指标。
pub struct NodeMetrics {
    /// 入向带宽，单位 bit/s（api-server 按 1 Gbit/s 归一化）
    pub bw_in: u64,
    /// 出向带宽，单位 bit/s
    pub bw_out: u64,
    /// CPU 使用率百分比 0~100
    pub cpu_pct: u64,
    /// 内存使用率百分比 0~100
    pub mem_pct: u64,
}

impl Default for NodeMetrics {
    fn default() -> Self {
        Self {
            bw_in: 0,
            bw_out: 0,
            cpu_pct: 0,
            mem_pct: 0,
        }
    }
}

/// CPU 累计时间采样：(总时间, 空闲时间)。单位随平台（Linux jiffies / Windows 100ns），只用于求差。
type CpuTimes = (u64, u64);
/// 带宽累计字节采样：(入向字节, 出向字节)。
type BwBytes = (u64, u64);

/// 上一次采样的基准值。
struct MetricsBase {
    cpu: Option<(Instant, CpuTimes)>,
    bw: Option<(Instant, BwBytes)>,
}

static METRICS_PREV: once_cell::sync::Lazy<std::sync::Mutex<Option<MetricsBase>>> =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(None));

/// 采样节点负载指标。失败时返回全 0，不影响心跳。
pub fn sample_metrics() -> NodeMetrics {
    let now = std::time::Instant::now();
    let mut out = NodeMetrics::default();
    // 平台相关的原始采样：CPU 累计时间、带宽累计字节（采集失败为 None）
    let cpu = platform_cpu_times();
    let bw = bw_source_bytes();
    // 内存是瞬时值，不需要基线
    out.mem_pct = platform_mem_used_pct().unwrap_or(0);

    let mut guard = match METRICS_PREV.lock() {
        Ok(g) => g,
        Err(_) => return out,
    };
    update_metrics(&mut guard, now, cpu, bw, &mut out);
    out
}

fn update_metrics(previous: &mut Option<MetricsBase>, now: Instant, cpu: Option<CpuTimes>, bw: Option<BwBytes>, out: &mut NodeMetrics) {
    if let Some(prev) = previous.as_ref() {
        if let (Some((total, idle)), Some((at, (prev_total, prev_idle)))) = (cpu, prev.cpu) {
            if now.duration_since(at).as_secs_f64() > 0.5 {
                let d_total = total.saturating_sub(prev_total);
                let d_idle = idle.saturating_sub(prev_idle);
                if d_total > 0 {
                    out.cpu_pct = (((d_total - d_idle.min(d_total)) as f64) * 100.0
                        / d_total as f64)
                        .round()
                        .clamp(0.0, 100.0) as u64;
                }
            }
        }
        if let (Some((cur_in, cur_out)), Some((at, (prev_in, prev_out)))) = (bw, prev.bw) {
            let dt = now.duration_since(at).as_secs_f64();
            if dt > 0.5 {
                out.bw_in = ((cur_in.saturating_sub(prev_in) as f64) * 8.0 / dt) as u64;
                out.bw_out = ((cur_out.saturating_sub(prev_out) as f64) * 8.0 / dt) as u64;
            }
        }
    }
    // 本轮采集失败的项沿用上一轮基准（下次成功时跨更长时间求差，仍是平均值），
    // 避免一次读取失败把基线清零、下一轮又白采样一次。
    let prev = previous.as_ref();
    let next_cpu = cpu.map(|value| (now, value)).or_else(|| prev.and_then(|p| p.cpu));
    let next_bw = bw.map(|value| (now, value)).or_else(|| prev.and_then(|p| p.bw));
    *previous = Some(MetricsBase {
        cpu: next_cpu,
        bw: next_bw,
    });
}

/// 读 /proc/stat 第一行，返回 (总时间, 空闲时间)，单位 jiffies。
#[cfg(target_os = "linux")]
fn read_cpu_times() -> Option<(u64, u64)> {
    let content = std::fs::read_to_string("/proc/stat").ok()?;
    let line = content.lines().next()?;
    let mut it = line.split_whitespace();
    if it.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = it.filter_map(|x| x.parse::<u64>().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    // guest and guest_nice are already included in user and nice.
    let total: u64 = vals.iter().take(8).sum();
    // 第 4 项是 idle，第 5 项是 iowait；两者都算"空闲"
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    Some((total, idle))
}

/// 读 /proc/net/dev，返回所有非 lo 网卡的 (rx 字节, tx 字节) 累计值。
#[cfg(target_os = "linux")]
fn read_net_bytes() -> Option<(u64, u64)> {
    let content = std::fs::read_to_string("/proc/net/dev").ok()?;
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in content.lines().skip(2) {
        let (name, rest) = match line.split_once(':') {
            Some(v) => v,
            None => continue,
        };
        let name = name.trim();
        if name == "lo" {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        // 收包字节在第 1 列，发包字节在第 9 列
        if let (Ok(rx), Ok(tx)) = (fields[0].parse::<u64>(), fields[8].parse::<u64>()) {
            rx_total += rx;
            tx_total += tx;
        }
    }
    Some((rx_total, tx_total))
}

/// 读 /proc/meminfo 计算内存使用率百分比。
#[cfg(target_os = "linux")]
fn read_mem_used_pct() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total = 0u64;
    let mut avail = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest.split_whitespace().next()?.parse().ok()?;
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest.split_whitespace().next()?.parse().ok()?;
        }
    }
    if total == 0 {
        return None;
    }
    let used = total.saturating_sub(avail);
    Some(((used as f64) * 100.0 / total as f64).round().clamp(0.0, 100.0) as u64)
}

// ----- 平台分派：CPU / 内存 / 带宽 -----

/// CPU 累计时间采样（平台实现）。
#[cfg(target_os = "linux")]
fn platform_cpu_times() -> Option<CpuTimes> {
    read_cpu_times()
}

#[cfg(target_os = "windows")]
fn platform_cpu_times() -> Option<CpuTimes> {
    win_metrics::cpu_times()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_cpu_times() -> Option<CpuTimes> {
    None
}

/// 内存使用率百分比（平台实现）。
#[cfg(target_os = "linux")]
fn platform_mem_used_pct() -> Option<u64> {
    read_mem_used_pct()
}

#[cfg(target_os = "windows")]
fn platform_mem_used_pct() -> Option<u64> {
    win_metrics::mem_used_pct()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_mem_used_pct() -> Option<u64> {
    None
}

/// 带宽累计字节来源：优先「中继自身吞吐」（hbbr 注册了 BW_GETTER），
/// 否则退回 Linux /proc/net/dev（hbbs 的旧逻辑）；其它平台为 None。
fn bw_source_bytes() -> Option<BwBytes> {
    if let Some(f) = BW_GETTER.get() {
        return Some(f());
    }
    platform_net_bytes()
}

#[cfg(target_os = "linux")]
fn platform_net_bytes() -> Option<BwBytes> {
    read_net_bytes()
}

#[cfg(not(target_os = "linux"))]
fn platform_net_bytes() -> Option<BwBytes> {
    None
}

/// Windows 平台指标：直接调 kernel32，避免为一个百分比引入新依赖。
#[cfg(target_os = "windows")]
mod win_metrics {
    /// `FILETIME`：100ns 间隔，分高低 32 位。
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    /// `MEMORYSTATUSEX`：字段顺序/宽度必须与 Win32 完全一致。
    /// 只有 `length` / `memory_load` 会用到，其余字段保留以匹配结构体布局与大小。
    #[allow(dead_code)]
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimes(
            idle_time: *mut FileTime,
            kernel_time: *mut FileTime,
            user_time: *mut FileTime,
        ) -> i32;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    fn filetime_to_u64(ft: &FileTime) -> u64 {
        ((ft.high as u64) << 32) | ft.low as u64
    }

    /// 取系统累计 CPU 时间 `(总时间, 空闲时间)`，单位 100ns。
    ///
    /// `GetSystemTimes` 的 kernel 时间**已包含** idle，所以
    /// `total = kernel + user`、`busy = total - idle`，不能重复加 idle。
    pub(super) fn cpu_times() -> Option<(u64, u64)> {
        let mut idle = FileTime { low: 0, high: 0 };
        let mut kernel = FileTime { low: 0, high: 0 };
        let mut user = FileTime { low: 0, high: 0 };
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
        if ok == 0 {
            return None;
        }
        let idle = filetime_to_u64(&idle);
        let kernel = filetime_to_u64(&kernel);
        let user = filetime_to_u64(&user);
        Some((kernel.saturating_add(user), idle))
    }

    /// 取系统内存使用率 0~100（Win32 直接给出整数百分比，无需自己算）。
    pub(super) fn mem_used_pct() -> Option<u64> {
        let mut status = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        if ok == 0 {
            return None;
        }
        Some(u64::from(status.memory_load.min(100)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serve_response(status: &str, body: &str) -> (String, std::thread::JoinHandle<String>) {
        serve_response_with_headers(status, body, "")
    }

    fn serve_response_with_headers(status: &str, body: &str, headers: &str) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}", body.len());
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
                assert!(request.len() < 8192);
            }
            let header = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let len = header.lines().find_map(|line| line.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
            let mut body = vec![0; len];
            stream.read_exact(&mut body).unwrap();
            request.extend(body);
            stream.write_all(response.as_bytes()).unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, thread)
    }

    #[test]
    fn public_ip_detection_and_fallbacks_use_only_the_configured_local_probe() {
        struct RestoreProbe(Option<std::ffi::OsString>);
        impl Drop for RestoreProbe {
            fn drop(&mut self) {
                if let Some(value) = self.0.as_ref() {
                    std::env::set_var("RD_PUBLIC_IP_URL", value);
                } else {
                    std::env::remove_var("RD_PUBLIC_IP_URL");
                }
            }
        }
        let _restore = RestoreProbe(std::env::var_os("RD_PUBLIC_IP_URL"));
        for (status, body, expected) in [("200 OK", " 1.1.1.1\n", Some("1.1.1.1:24000")),
            ("200 OK", "", None), ("200 OK", "not an ip", None), ("200 OK", "::1", None),
            ("200 OK", "10.1.2.3", None), ("200 OK", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", None),
            ("500 Internal Server Error", "8.8.8.8", None)] {
            let (url, response) = serve_response(status, body);
            std::env::set_var("RD_PUBLIC_IP_URL", url);
            assert_eq!(detect_public_addr(24000).as_deref(), expected);
            response.join().unwrap();
        }
        assert_eq!(resolve_node_addr("8.8.8.8", "", 24000).as_deref(), Some("8.8.8.8:24000"));
        for (explicit, lan, expected) in [("10.1.2.3", "10.20.30.40", Some("10.20.30.40:24000")),
            ("bad-address", "127.0.0.1", None), ("", "0.0.0.0", None), ("", "bad-address", None), ("", "", None)] {
            let (url, response) = serve_response("200 OK", "invalid-ip");
            std::env::set_var("RD_PUBLIC_IP_URL", url);
            assert_eq!(resolve_node_addr(explicit, lan, 24000).as_deref(), expected);
            response.join().unwrap();
        }
    }

    #[test]
    fn automatic_lan_candidates_are_private_bounded_and_use_the_configured_port() {
        assert!(detect_egress_ip("").is_none());
        assert!(detect_egress_ip("http://127.0.0.1:21120").is_none());
        assert!(detect_egress_ip("https://localhost").is_none());
        let candidates = detect_lan_addrs("http://127.0.0.1:21120", 24000);
        assert!(candidates.len() <= LAN_ADDR_MAX);
        for candidate in candidates {
            let (address, ip) = parse_node_addr(&candidate, 24000).unwrap();
            assert!(is_usable_lan_ip(ip));
            assert!(address.ends_with(":24000"));
        }
        let mut candidates = Vec::new();
        push_lan_addr(&mut candidates, Ipv4Addr::LOCALHOST, 24000);
        assert!(candidates.is_empty());
        for index in 1..=8 {
            push_lan_addr(&mut candidates, Ipv4Addr::new(10, 1, 2, index), 24000);
            push_lan_addr(&mut candidates, Ipv4Addr::new(10, 1, 2, index), 24000);
        }
        assert_eq!(candidates.len(), LAN_ADDR_MAX);
    }

    #[test]
    fn node_addresses_keep_explicit_ports_and_reject_unusable_endpoints() {
        assert_eq!(parse_node_addr(" 8.8.8.8 ", 24000), Some(("8.8.8.8:24000".into(), Ipv4Addr::new(8, 8, 8, 8))));
        assert_eq!(parse_node_addr("8.8.8.8:24001", 24000).unwrap().0, "8.8.8.8:24001");
        for invalid in ["", "hostname:24000", "[::1]:24000", "8.8.8.8:65536", "8.8.8.8:0"] {
            assert!(parse_node_addr(invalid, 24000).is_none(), "{invalid}");
        }
    }

    #[test]
    fn public_address_filters_cover_network_boundaries() {
        for blocked in ["0.1.2.3", "10.0.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255",
            "192.168.1.1", "100.64.0.1", "100.127.255.255", "198.18.0.1", "198.19.255.255", "224.0.0.1", "240.0.0.1", "255.255.255.255"] {
            assert!(is_forbidden_public_ip(blocked.parse().unwrap()), "{blocked}");
        }
        for allowed in ["8.8.8.8", "1.1.1.1", "172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1"] {
            assert!(!is_forbidden_public_ip(allowed.parse().unwrap()), "{allowed}");
        }
    }

    #[test]
    fn secret_cache_replacement_is_private_and_retains_valid_content_after_failed_write() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".node_secret");
        assert!(save_secret_atomic(&path, "initial-test-secret"));
        assert!(save_secret_atomic(&path, "rotated-test-secret"));
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "rotated-test-secret");
        assert!(!save_secret_atomic(&path.join("invalid-child"), "must-not-replace-parent"));
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "rotated-test-secret");
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(is_plausible_secret("valid-test-secret"));
        for invalid in ["".to_owned(), "spaces are forbidden".to_owned(), "newline\n".to_owned(), "x".repeat(257)] {
            assert!(!is_plausible_secret(&invalid));
        }
        assert!(is_plausible_secret(&"x".repeat(256)));
    }

    #[test]
    fn remote_threshold_units_and_invalid_config_values_are_explicit() {
        for (input, expected) in [(0.0, 0), (0.25, 25), (1.0, 100), (66.0, 66), (100.0, 100)] {
            assert_eq!(normalize_threshold(input), Some(expected));
        }
        for invalid in [-1.0, 101.0, f64::INFINITY, f64::NAN] {
            assert_eq!(normalize_threshold(invalid), None);
        }
        let cfg = serde_json::json!({"string": "32", "bool": true, "object": {}, "float": 0.25});
        for key in ["missing", "string", "bool", "object"] {
            assert_eq!(cfg_u64(&cfg, key), None);
            assert_eq!(cfg_f64(&cfg, key), None);
        }
        assert_eq!(cfg_f64(&cfg, "float"), Some(0.25));
    }

    #[test]
    fn registration_and_heartbeat_reject_business_and_http_failures() {
        let client = client_builder(false).no_proxy().build().unwrap();
        for (status, body, accepted) in [
            ("200 OK", r#"{"code":0,"data":{}}"#, true),
            ("200 OK", r#"{"code":1,"message":"node not registered"}"#, false),
            ("200 OK", r#"{"code":"invalid"}"#, false),
            ("401 Unauthorized", r#"{"code":0}"#, false),
            ("500 Internal Server Error", r#"{"code":0}"#, false),
            ("200 OK", "not json", false),
            ("204 No Content", "", true),
        ] {
            let (api, thread) = serve_response(status, body);
            assert_eq!(post_json(&client, &api, "test-key", "test-secret", &serde_json::json!({"node_id":"hbbr@8.8.8.8:21117"})), accepted);
            let request = thread.join().unwrap();
            assert!(request.contains("x-node-secret: test-secret"));
        }
    }

    #[test]
    fn authenticated_requests_do_not_follow_redirects() {
        let destination = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        let headers = format!("Location: http://{}/stolen\r\n", destination.local_addr().unwrap());
        let (api, thread) = serve_response_with_headers("302 Found", "", &headers);
        let client = client_builder(false).no_proxy().build().unwrap();
        let response = with_auth(client.get(api), "test-key", "test-secret").send().unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        thread.join().unwrap();
        assert_eq!(destination.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn platform_precedence_requires_success_and_releases_when_config_is_cleared() {
        use std::sync::{atomic::{AtomicBool, Ordering}, Mutex};
        static ACCEPT: AtomicBool = AtomicBool::new(false);
        static APPLIED: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());
        static LIMITS: Mutex<Vec<(Option<usize>, Option<usize>, Option<usize>, Option<usize>, Option<usize>)>> = Mutex::new(Vec::new());
        fn apply(relays: Vec<String>) -> bool {
            if !ACCEPT.load(Ordering::SeqCst) { return false; }
            APPLIED.lock().unwrap().push(relays);
            true
        }
        fn limits(a: Option<usize>, b: Option<usize>, c: Option<usize>, d: Option<usize>, e: Option<usize>) {
            LIMITS.lock().unwrap().push((a, b, c, d, e));
        }
        set_relay_apply(apply);
        set_limits_apply(limits);
        *PLATFORM_RELAYS.lock().unwrap() = None;
        let client = client_builder(false).no_proxy().build().unwrap();
        let config = serde_json::json!({"relay_servers":[" primary:21117 "], "limit_speed_mbps":0, "total_bandwidth_mbps":32, "downgrade_threshold":0.66});
        let body = serde_json::json!({"code":0,"data":{"config":config.to_string()}}).to_string();
        for accepted in [false, true] {
            ACCEPT.store(accepted, Ordering::SeqCst);
            let (api, thread) = serve_response("200 OK", &body);
            pull_and_apply_config(&client, &api, "key", "secret", "hbbs@8.8.8.8:21116");
            thread.join().unwrap();
            assert_eq!(PLATFORM_RELAYS.lock().unwrap().is_some(), accepted);
        }
        assert_eq!(APPLIED.lock().unwrap().len(), 1);
        assert_eq!(LIMITS.lock().unwrap()[0], (Some(0), None, Some(32 * 1024 * 1024), Some(66), None));
        let relays = r#"{"code":0,"data":{"relays":[{"addr":" scheduled:21117 "},{"addr":"scheduled:21117"}]}}"#;
        let (api, thread) = serve_response("200 OK", relays);
        pull_and_apply_relays(&client, &api, "key", "secret");
        thread.join().unwrap();
        assert_eq!(APPLIED.lock().unwrap().len(), 1);
        for (status, body) in [
            ("500 Internal Server Error", body.as_str()),
            ("200 OK", r#"{"code":1,"data":{"config":"{}"}}"#),
            ("200 OK", r#"{"code":0,"data":{}}"#),
            ("200 OK", r#"{"code":0,"data":{"config":"null"}}"#),
        ] {
            let (api, thread) = serve_response(status, body);
            pull_and_apply_config(&client, &api, "key", "secret", "node");
            thread.join().unwrap();
            assert!(PLATFORM_RELAYS.lock().unwrap().is_some());
        }
        for (status, body) in [
            ("503 Service Unavailable", relays),
            ("200 OK", r#"{"code":1,"data":{"relays":[{"addr":"bad:21117"}]}}"#),
        ] {
            let (api, thread) = serve_response(status, body);
            pull_and_apply_relays(&client, &api, "key", "secret");
            thread.join().unwrap();
            assert_eq!(APPLIED.lock().unwrap().len(), 1);
        }
        let (api, thread) = serve_response("200 OK", r#"{"code":0,"data":{"config":""}}"#);
        pull_and_apply_config(&client, &api, "key", "secret", "node");
        thread.join().unwrap();
        assert!(PLATFORM_RELAYS.lock().unwrap().is_none());
        let (api, thread) = serve_response("200 OK", relays);
        pull_and_apply_relays(&client, &api, "key", "secret");
        thread.join().unwrap();
        assert_eq!(APPLIED.lock().unwrap().last().unwrap(), &vec!["scheduled:21117".to_owned()]);
    }

    #[test]
    fn secret_rotation_authenticates_and_preserves_cache_on_empty_or_failed_responses() {
        let directory = tempfile::tempdir().unwrap();
        let mut path = directory.path().join(".node_secret");
        assert!(save_secret_atomic(&path, "old-test-secret"));
        let mut current = "old-test-secret".to_owned();
        let client = reqwest::blocking::Client::builder().no_proxy()
            .timeout(Duration::from_secs(5)).build().unwrap();
        for (status, body, updated) in [
            ("200 OK", r#"{"code":0,"data":{"secret":"new-test-secret"}}"#, true),
            ("200 OK", r#"{"code":0,"data":{"secret":""}}"#, false),
            ("401 Unauthorized", r#"{"code":401}"#, false),
            ("200 OK", r#"{"code":1,"data":{"secret":"rejected-test-secret"}}"#, false),
        ] {
            let previous = current.clone();
            let (url, thread) = serve_response(status, body);
            let result = pull_and_apply_secret(&client, &url, "test-key", &mut current, &mut path);
            assert_eq!(matches!(result, SecretFetch::Updated), updated);
            let request = thread.join().unwrap().to_ascii_lowercase();
            assert!(request.starts_with("get /api/node/secret "));
            assert!(request.contains("x-rustdesk-key: test-key\r\n"));
            assert!(request.contains(&format!("x-node-secret: {previous}\r\n")));
            assert_eq!(current, "new-test-secret");
            assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), current);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn remote_config_distinguishes_unlimited_from_unspecified() {
        let cfg = serde_json::json!({"zero": 0, "null": null, "negative": -1, "float": 32.0, "fraction":0.5, "overflow":1e100});
        assert_eq!(cfg_u64(&cfg, "zero"), Some(0));
        assert_eq!(cfg_u64(&cfg, "null"), None);
        assert_eq!(cfg_u64(&cfg, "missing"), None);
        assert_eq!(cfg_u64(&cfg, "negative"), None);
        assert_eq!(cfg_u64(&cfg, "float"), Some(32));
        assert_eq!(cfg_u64(&cfg, "fraction"), None);
        assert_eq!(cfg_u64(&cfg, "overflow"), None);
        assert_eq!(normalize_threshold(0.66), Some(66));
        assert_eq!(normalize_threshold(0.0), Some(0));
        assert_eq!(normalize_threshold(f64::NAN), None);
    }

    #[test]
    fn metric_sources_keep_independent_baselines_across_failed_samples() {
        let start = Instant::now();
        let mut previous = None;
        let mut out = NodeMetrics::default();
        update_metrics(&mut previous, start, Some((100, 40)), Some((1000, 2000)), &mut out);
        update_metrics(&mut previous, start + Duration::from_secs(10), None, Some((2000, 4000)), &mut out);
        assert_eq!((out.bw_in, out.bw_out), (800, 1600));
        out = NodeMetrics::default();
        update_metrics(&mut previous, start + Duration::from_secs(20), Some((200, 80)), None, &mut out);
        assert_eq!(out.cpu_pct, 60);
        update_metrics(&mut previous, start + Duration::from_secs(30), Some((300, 120)), Some((4000, 8000)), &mut out);
        assert_eq!((out.bw_in, out.bw_out), (800, 1600));
        update_metrics(&mut previous, start + Duration::from_secs(40), Some((1, 0)), Some((0, 0)), &mut out);
        assert_eq!((out.bw_in, out.bw_out), (0, 0));
        assert!(out.cpu_pct <= 100);
    }

    #[test]
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    fn platform_metrics_return_valid_counters() {
        let (total, idle) = platform_cpu_times().unwrap();
        assert!(total >= idle);
        assert!(platform_mem_used_pct().unwrap() <= 100);
        #[cfg(target_os = "linux")]
        assert!(read_net_bytes().is_some());
    }

    #[test]
    fn lan_candidates_are_private_deduplicated_and_bounded() {
        let addrs = parse_lan_addrs("10.0.0.1,10.0.0.1:21117;127.0.0.1;8.8.8.8;192.168.0.1;172.16.0.1;10.0.0.2;10.0.0.3", 21117);
        assert_eq!(addrs, vec!["10.0.0.1:21117", "192.168.0.1:21117", "172.16.0.1:21117", "10.0.0.2:21117"]);
    }
}
