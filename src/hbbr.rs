use clap::App;
mod common;
mod relay_server;
use flexi_logger::*;
use hbb_common::{bail, config::RELAY_PORT, ResultType};
use relay_server::*;
mod node_agent;
mod version;

fn main() -> ResultType<()> {
    let _logger = Logger::try_with_env_or_str("info")?
        .log_to_stdout()
        .format(opt_format)
        .write_mode(WriteMode::Async)
        .start()?;
    // .env 必须在 node_agent::start 之前加载：agent 读的是 RD_* 环境变量，
    // 历史上两者顺序反了，导致 .env 里的 RD_API_SERVER / RD_NODE_KEY 全部读不到、
    // 集群 agent 静默不启动。
    common::load_env_file();
    let args = format!(
        "-b, --bind=[IP] 'Sets the IP address to bind to (default: all interfaces)'
        -p, --port=[NUMBER(default={RELAY_PORT})] 'Sets the listening port'
        -k, --key=[KEY] 'Only allow the client with the same key'
        ",
    );
    let matches = App::new("hbbr")
        .version(version::VERSION)
        .author("Purslane Ltd. <info@rustdesk.com>")
        .about("RustDesk Relay Server")
        .args_from_usage(&args)
        .get_matches();
    if let Ok(v) = ini::Ini::load_from_file(".env") {
        if let Some(section) = v.section(None::<String>) {
            section.iter().for_each(|(k, v)| common::set_arg(k, v));
        }
    }
    // 集群 agent：注册到 api-server 并定期上报活跃连接数
    // 注册限速热更新回调，使 api-server 下发的限速配置能立即生效
    node_agent::set_limits_apply(relay_server::apply_limits);
    // 活跃连接数由 relay_server 自己维护，agent 心跳时实时取值（不再镜像到原子量）
    node_agent::set_conns_getter(relay_server::active_conns);
    // 带宽用「中继自身转发字节数」：Windows 没有 /proc，且这比主机网卡总量更准
    node_agent::set_bw_getter(relay_server::relay_bytes);
    let mut port = RELAY_PORT;
    if let Some(v) = common::get_arg_opt("PORT") {
        let v: i32 = v.parse().unwrap_or_default();
        if v > 0 {
            if v > 65532 {
                bail!("Invalid port");
            }
            port = v + 1;
        }
    }
    let bind = matches
        .value_of("bind")
        .map(str::to_owned)
        .unwrap_or_else(|| common::get_arg("BIND"));
    let bind_addr = common::parse_bind_address(&bind)?;
    let key = matches
        .value_of("key")
        .map(str::to_owned)
        .unwrap_or_else(|| common::get_arg("KEY"));
    let port = matches.value_of("port").map(str::to_owned).unwrap_or_else(|| port.to_string());
    let parsed_port = port.parse::<u16>()?;
    if parsed_port == 0 || parsed_port > 65533 {
        bail!("Invalid port");
    }
    node_agent::start_with_port("hbbr", parsed_port);
    start_with_bind(
        bind_addr,
        &port,
        &key,
    )?;
    Ok(())
}
