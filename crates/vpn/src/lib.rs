//! VPN 拨号 supervisor：移植自 rust_vpn_demo 的拨号流程。
//!
//! 用途：特定网络环境下必须先拨通 VPN（建立 tun）才能连上管理服务器。
//! 开关：/opt/osec/net_info.ini `[VPN] ENABLED=1`.
//!
//! 架构说明：
//! - agent 本体（常为静态 musl，不支持 dlopen，且不能因缺厂商 .so 而无法启动）
//!   不直连 VPN SDK，而是拉起拨号子进程 `vpn-helper` 并保活；
//! - `vpn-helper`（本 crate `src/bin/vpn_helper.rs`，需 `--features helper` 单独编译）
//!   直连 /opt/greatwall_vpn/lib 下的厂商 .so，KeepAlive5 内部阻塞+自动重连；
//! - 子进程退出即视为隧道中断，supervisor 按退避间隔重新拉起。

use logging::{log_error, log_info, log_warn};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// vpn.conf 默认全路径
pub const DEFAULT_VPN_CONF: &str = "/opt/greatwall_vpn/vpn.conf";
/// SDK client.conf 默认全路径（传给 helper → FM_vpnclientInit）
pub const DEFAULT_CLIENT_CONF: &str = "/opt/greatwall_vpn/client.conf";
/// 拨号子进程默认全路径
pub const DEFAULT_HELPER: &str = "/opt/greatwall_vpn/vpn-helper";
/// vpn.conf 内相对路径的基准目录
pub const VPN_BASE_DIR: &str = "/opt/greatwall_vpn";
/// 子进程异常退出后的重拉间隔
pub const RESTART_BACKOFF: Duration = Duration::from_secs(10);

static VPN_RUNNING: AtomicBool = AtomicBool::new(false);
static VPN_STOP: AtomicBool = AtomicBool::new(false);
static VPN_CHILD: Mutex<Option<Child>> = Mutex::new(None);
/// helper 报告认证失败（退出码 4/5）时置位，由 agent 后台守护消费后重新获取账号
static PROVISION_REQUESTED: AtomicBool = AtomicBool::new(false);

/// 请求 agent 重新调用 /v1/getSn 刷新账号（helper 认证失败时调用）。
pub fn request_provision() {
    PROVISION_REQUESTED.store(true, Ordering::SeqCst);
}

/// 取出并清除重新获取账号的请求（幂等：同一时刻只消费一次）。
pub fn take_provision_request() -> bool {
    PROVISION_REQUESTED.swap(false, Ordering::SeqCst)
}

#[derive(Debug, Deserialize, Clone)]
pub struct VpnConf {
    pub vpn: VpnSection,
    #[serde(rename = "copsign")]
    pub copysign: CoopSignSection,
    pub auth: AuthSection,
    pub log: LogSection,
    pub sdk: SdkSection,
    /// 可选：解析 [vpn]/[copsign] 中域名所用的 DNS（不用于管理服务器地址）
    #[serde(default)]
    pub dns: DnsSection,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SdkSection {
    pub timeout: u8,
    pub ipv6: u8,
    pub cert_save_path: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct VpnSection {
    pub serv_ip: String,
    pub serv_port: u16,
}

#[derive(Debug, Deserialize, Clone)]
pub struct CoopSignSection {
    pub serv_ip: String,
    pub serv_port: u16,
    pub ssl_config: String,
    pub ca_path: String,
    pub local_ws_port: u16,
    pub sign_cert_path: String,
    pub uuid: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct DnsSection {
    /// DNS 服务器地址列表（IP），为空时走系统解析
    #[serde(default)]
    pub servers: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AuthSection {
    pub username: String,
    pub password: String,
    pub authtype: u8,
}

#[derive(Debug, Deserialize, Clone)]
pub struct LogSection {
    pub filename: String,
    pub level: u8,
}

/// 把 vpn.conf 里的相对路径按 /opt/greatwall_vpn 补成全路径；已经是绝对路径则原样返回。
pub fn resolve_vpn_path(p: &str) -> String {
    if p.is_empty() || Path::new(p).is_absolute() {
        return p.to_string();
    }
    PathBuf::from(VPN_BASE_DIR).join(p).to_string_lossy().into_owned()
}

/// 解析 vpn.conf（TOML），并把其中的文件引用统一为全路径。
/// 仅做启动前自检（打日志），不阻断拉起。
pub fn load_conf(conf_path: &str) -> Result<VpnConf, String> {
    let conf_str = fs::read_to_string(conf_path)
        .map_err(|e| format!("读取 vpn.conf 失败({}): {}", conf_path, e))?;
    let mut conf: VpnConf =
        toml::from_str(&conf_str).map_err(|e| format!("解析 vpn.conf 失败: {}", e))?;
    conf.copysign.ssl_config = resolve_vpn_path(&conf.copysign.ssl_config);
    conf.copysign.ca_path = resolve_vpn_path(&conf.copysign.ca_path);
    conf.copysign.sign_cert_path = resolve_vpn_path(&conf.copysign.sign_cert_path);
    conf.sdk.cert_save_path = resolve_vpn_path(&conf.sdk.cert_save_path);
    Ok(conf)
}

pub fn is_running() -> bool {
    VPN_RUNNING.load(Ordering::SeqCst)
}

/// 清除当前 vpn-helper 的防 kill 保护：全局 PID 归零，并从 protected_pids 移除。
/// helper 退出/停止时调用，避免陈旧 PID 长期占用保护表。
fn unregister_helper_protection(pid: u32) {
    if common::backend::helper_pid() == pid {
        common::backend::set_helper_pid(0);
    }
    if let Err(e) = common::backend::with_backend(|b| b.remove_protected_pid(pid)) {
        log_warn!("[vpn] 移除 vpn-helper(pid={}) 防 kill 保护失败: {}", pid, e);
    }
}

fn spawn_helper(helper: &str, conf_path: &str, client_conf: &str) -> Result<Child, String> {
    if !Path::new(helper).exists() {
        return Err(format!("拨号子进程不存在: {}（需部署 vpn-helper）", helper));
    }
    // vpn-helper 为 musl 动态链接，SDK 库在 <VPN_BASE_DIR>/lib；显式带上
    // LD_LIBRARY_PATH，兼容旧 helper 二进制里编译期 rpath 仍指向旧目录的情况。
    let lib_dir = format!("{}/lib", VPN_BASE_DIR);
    let ld_library_path = match std::env::var("LD_LIBRARY_PATH") {
        Ok(existing) if !existing.is_empty() => format!("{}:{}", lib_dir, existing),
        _ => lib_dir,
    };
    let child = Command::new(helper)
        .arg(conf_path)
        .arg(client_conf)
        .env("LD_LIBRARY_PATH", ld_library_path)
        .spawn()
        .map_err(|e| format!("拉起 {} 失败: {}", helper, e))?;

    // 刚拉起的 vpn-helper 会读写 /opt/osec/log 和证书，加入自保白名单 slot 1，
    // 避免被当成外部进程触发自保目录告警/拦截。
    let pid = child.id();
    // PID 先写入 common 全局：helper 可能在后端初始化之前就拉起，
    // 后端初始化后应用自保开关时会从全局读取该 PID 加入 protected_pids。
    common::backend::set_helper_pid(pid);
    if let Err(e) = common::backend::with_backend(|b| b.add_trusted_pid(pid)) {
        log_warn!("[vpn] 注册 vpn-helper(pid={}) 自保白名单失败: {}", pid, e);
    }
    Ok(child)
}

fn supervise_loop(helper: String, conf_path: String, client_conf: String) {
    // 启动前自检：配置打日志，失败也不阻断（helper 自己会再校验并退出码说明）
    match load_conf(&conf_path) {
        Ok(conf) => log_info!(
            "[vpn] 配置: vpn={}:{} cosign={}:{} user={} helper={}",
            conf.vpn.serv_ip,
            conf.vpn.serv_port,
            conf.copysign.serv_ip,
            conf.copysign.serv_port,
            conf.auth.username,
            helper,
        ),
        Err(e) => log_error!("[vpn] 配置自检失败（仍尝试拉起）: {}", e),
    }

    loop {
        if VPN_STOP.load(Ordering::SeqCst) {
            break;
        }
        match spawn_helper(&helper, &conf_path, &client_conf) {
            Ok(child) => {
                let pid = child.id();
                log_info!("[vpn] 拨号子进程已拉起 pid={}", pid);
                *VPN_CHILD.lock().unwrap() = Some(child);
                // 轮询等待：短暂持锁 try_wait，保证 stop() 随时能拿锁 kill
                loop {
                    if VPN_STOP.load(Ordering::SeqCst) {
                        break;
                    }
                    let exited = VPN_CHILD
                        .lock()
                        .unwrap()
                        .as_mut()
                        .map(|c| c.try_wait());
                    match exited {
                        Some(Ok(Some(status))) => {
                            // 子进程已退出，取走句柄回收
                            if let Some(mut c) = VPN_CHILD.lock().unwrap().take() {
                                let _ = c.wait();
                            }
                            log_error!("[vpn] 拨号子进程退出（隧道中断）: status={}", status);
                            // 退出即解除防 kill 保护；若马上重启，新一轮的 add_trusted_pid 会登记新 PID。
                            unregister_helper_protection(pid);
                            // 退出码 4 = 协同签名登录失败，5 = VPN 建立失败：
                            // 账号/SN 无效或过期时请求 agent 重新调 /v1/getSn，
                            // 下一轮重启会读新配置。
                            if matches!(status.code(), Some(4) | Some(5)) {
                                log_error!("[vpn] 拨号认证失败（账号/SN 可能无效），请求重新获取账号");
                                request_provision();
                            }
                            break;
                        }
                        Some(Ok(None)) => {} // 仍在运行
                        Some(Err(e)) => {
                            log_error!("[vpn] try_wait 拨号子进程失败: {}", e);
                            break;
                        }
                        None => break, // 句柄已被 stop() 取走
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            Err(e) => {
                log_error!("[vpn] {}", e);
            }
        }
        if VPN_STOP.load(Ordering::SeqCst) {
            break;
        }
        log_info!("[vpn] {}s 后重新拉起拨号子进程", RESTART_BACKOFF.as_secs());
        // 可中断的等待
        let waited = RESTART_BACKOFF.as_millis() / 100;
        for _ in 0..waited {
            if VPN_STOP.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    VPN_RUNNING.store(false, Ordering::SeqCst);
    log_info!("[vpn] 保活线程退出");
}

/// 判断某进程是否仍活着（僵尸态视为已结束：fd 已释放，tun 已销毁）。
fn process_alive(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", pid)) else {
        return false;
    };
    // stat 格式: pid (comm) state ...，comm 可能含空格/括号，取最后一个 ')' 之后的首字段
    let Some(close) = stat.rfind(')') else {
        return false;
    };
    match stat[close + 1..].split_whitespace().next() {
        Some(state) => state != "Z",
        None => false,
    }
}

/// 判断 argv[0] 是否是目标 helper（按文件名比对，兼容绝对路径/相对路径调用）。
fn is_helper_argv0(argv0: &[u8], helper: &str) -> bool {
    let argv0 = String::from_utf8_lossy(argv0);
    let base = Path::new(argv0.as_ref())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let want = Path::new(helper)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vpn-helper");
    base == want
}

/// 清理残留的 vpn-helper 进程（上一个 agent 实例被强杀后留下的孤儿）。
///
/// tun 是 persist off，只有 helper 进程退出、fd 关闭后 tun 才会消失；
/// 不先清理就会出现两个 helper / 两个 tun 并存。
/// 只杀命令行匹配 vpn-helper 的进程，不碰 agent 自身或其它产品。
fn cleanup_stale_helpers(helper: &str) -> usize {
    let self_pid = std::process::id();

    let mut stale: Vec<u32> = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let argv0 = cmdline
                .split(|&b| b == 0)
                .find(|s| !s.is_empty())
                .unwrap_or(&[]);
            if is_helper_argv0(argv0, helper) {
                stale.push(pid);
            }
        }
    }
    if stale.is_empty() {
        return 0;
    }

    let mut killed = 0;
    for pid in &stale {
        log_info!("[vpn] 清理残留 vpn-helper(pid={})", pid);
        // agent 在 agent_pids[0] 里，task_kill hook 放行 agent 发信号；
        // helper 只进 agent_pids[1]（自保目录放行），不在 protected_pids，可被 kill。
        let rc = unsafe { libc::kill(*pid as libc::pid_t, libc::SIGKILL) };
        if rc == 0 {
            killed += 1;
        } else {
            log_warn!(
                "[vpn] kill 残留 vpn-helper(pid={}) 失败: {}",
                pid,
                std::io::Error::last_os_error()
            );
        }
    }

    // 等这些进程真正退出（tun fd 释放），最多 ~2s。
    for _ in 0..40 {
        if !stale.iter().any(|&p| process_alive(p)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    killed
}

/// 后台拉起拨号子进程并保活（不阻塞调用方），tun 建立后 agent 的服务器连接即可走 VPN。
pub fn start_background(helper: String, conf_path: String, client_conf: String) {
    if VPN_RUNNING.swap(true, Ordering::SeqCst) {
        log_info!("[vpn] 已在运行，跳过重复拉起");
        return;
    }
    // 先清理上一个 agent 实例残留的 helper，避免两个 helper / 两个 tun 并存。
    // 必须在置 VPN_STOP=false、拉起本 agent 的 helper 之前做。
    let cleaned = cleanup_stale_helpers(&helper);
    if cleaned > 0 {
        log_info!("[vpn] 已清理 {} 个残留 vpn-helper", cleaned);
    }
    VPN_STOP.store(false, Ordering::SeqCst);
    std::thread::Builder::new()
        .name("vpn-supervise".to_string())
        .spawn(move || supervise_loop(helper, conf_path, client_conf))
        .ok();
}

/// 停止保活并杀掉拨号子进程。
pub fn stop() {
    VPN_STOP.store(true, Ordering::SeqCst);
    let helper_pid = common::backend::helper_pid();
    if let Some(mut child) = VPN_CHILD.lock().unwrap().take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if helper_pid != 0 {
        unregister_helper_protection(helper_pid);
    }
    VPN_RUNNING.store(false, Ordering::SeqCst);
    log_info!("[vpn] 已停止");
}


// ===== 首次部署从服务器拉取 VPN 账号 =====

/// 服务器下发 VPN 账号/协同签名地址的接口路径
pub const GET_SN_PATH: &str = "/v1/getSn";

/// /v1/getSn 的比对结果（不含密码，避免进日志）
#[derive(Debug, Clone)]
pub struct ProvisionResult {
    pub changed: bool,
    pub username: String,
    pub addr: String,
}

/// 把 "host:port" 拆成主机与端口；host 可以是 IP 也可以是域名。
/// 兼容 "[IPv6]:port" 与不带端口两种情况。
fn split_addr(addr: &str) -> (String, Option<u16>) {
    let s = addr.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host.to_string(), port);
        }
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.is_empty() {
            if let Ok(p) = port.parse::<u16>() {
                return (host.to_string(), Some(p));
            }
        }
    }
    (s.to_string(), None)
}

/// 调用管理服务器 /v1/getSn 获取账号，并与 vpn.conf 比对；有差异才写回。
/// addr 支持 IP 或域名：host 写入 [vpn] 与 [copsign] 的 serv_ip，
/// port 写入 [copsign].serv_port（[vpn].serv_port 是网关端口，保持配置值）。
pub async fn provision(
    conf_path: &str,
    base_url: &str,
    token: &str,
) -> Result<ProvisionResult, String> {
    let base = base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("管理服务器地址为空，无法调用 /v1/getSn".to_string());
    }
    let url = format!("{}{}", base, GET_SN_PATH);
    log_info!(
        "[vpn] 调用 {}（POST，Authorization token 长度 {}）",
        url,
        token.len()
    );
    let client = net_client::core::NetClient::shared(Some(base.to_string()));
    let body = client
        .post_data_async_with_retry(&url, "", Duration::from_secs(10), Some(token), 2)
        .await
        .map_err(|e| format!("调用 {} 失败: {}", url, e))?;

    let v: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
        format!(
            "/v1/getSn 响应解析失败: {} (len={})",
            e,
            body.len()
        )
    })?;
    let code = v.get("code").and_then(|c| c.as_str()).unwrap_or("");
    if code != "000000" {
        return Err(format!(
            "/v1/getSn code={} msg={}",
            code,
            v.get("msg").and_then(|m| m.as_str()).unwrap_or("")
        ));
    }
    let data = v
        .get("data")
        .ok_or_else(|| "/v1/getSn 响应缺少 data".to_string())?;
    let key = data
        .get("key")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let password = data
        .get("password")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let addr = data
        .get("addr")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    // 新版 getSn 把 VPN 网关和协同签名地址分开返回，并附带 DNS 列表。
    let vpn_addr = data
        .get("vpn_addr")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let dns_servers: Vec<String> = data
        .get("dns")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if key.is_empty() || password.is_empty() {
        return Err("/v1/getSn 返回的 key/password 为空".to_string());
    }
    log_info!(
        "[vpn] /v1/getSn 返回: code={} msg={} addr={} vpn_addr={} dns={:?} key={} password={}",
        code,
        v.get("msg").and_then(|m| m.as_str()).unwrap_or(""),
        if addr.is_empty() { "<空>" } else { &addr },
        if vpn_addr.is_empty() { "<空>" } else { &vpn_addr },
        dns_servers,
        key,
        if password.is_empty() { "<空>" } else { "***" }
    );

    let (cosign_host, cosign_port) = split_addr(&addr);
    let (vpn_host, vpn_port) = split_addr(&vpn_addr);
    let vpn_host = if vpn_host.is_empty() {
        None
    } else {
        Some(vpn_host.as_str())
    };
    let changed = apply_provision_full(
        conf_path,
        &key,
        &password,
        if cosign_host.is_empty() { None } else { Some(&cosign_host) },
        cosign_port,
        vpn_host,
        vpn_port,
        &dns_servers,
    )?;

    Ok(ProvisionResult {
        changed,
        username: key,
        addr,
    })
}

/// 首次部署的模板可能把账号留成 'password = '（不是合法 TOML），
/// 解析前把受管字段的空值补成空字符串/0，否则整份配置都无法解析。
fn normalize_empty_managed_values(text: &str) -> String {
    let managed = ["username", "password", "serv_ip", "serv_port"];
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if let Some(i) = line.find('=') {
            let (key_part, value_part) = line.split_at(i);
            let key = key_part.trim();
            if managed.contains(&key) && value_part[1..].trim().is_empty() {
                out.push_str(key_part);
                out.push('=');
                out.push_str(if key == "serv_port" { " 0" } else { " \"\"" });
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// 逐项比对并只改有差异的字段，保留原文件其余内容与格式。
fn apply_provision_full(
    conf_path: &str,
    key: &str,
    password: &str,
    cosign_host: Option<&str>,
    cosign_port: Option<u16>,
    vpn_host: Option<&str>,
    vpn_port: Option<u16>,
    dns_servers: &[String],
) -> Result<bool, String> {
    use toml_edit::{value, Array, DocumentMut};

    let raw =
        fs::read_to_string(conf_path).map_err(|e| format!("读取 {} 失败: {}", conf_path, e))?;
    let text = normalize_empty_managed_values(&raw);
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e| format!("解析 {} 失败: {}", conf_path, e))?;

    let mut changed: Vec<&str> = Vec::new();

    let get_str = |doc: &DocumentMut, sec: &str, key: &str| -> Option<String> {
        doc.get(sec)
            .and_then(|t| t.get(key))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };

    if get_str(&doc, "auth", "username").as_deref() != Some(key) {
        doc["auth"]["username"] = value(key);
        changed.push("auth.username");
    }
    if get_str(&doc, "auth", "password").as_deref() != Some(password) {
        doc["auth"]["password"] = value(password);
        changed.push("auth.password");
    }
    if let Some(h) = cosign_host {
        if get_str(&doc, "copsign", "serv_ip").as_deref() != Some(h) {
            doc["copsign"]["serv_ip"] = value(h);
            changed.push("copsign.serv_ip");
        }
    }
    // 新版 vpn_addr 单独下发 VPN 网关；旧版没有该字段时仍沿用 addr 的 host。
    if let Some(h) = vpn_host.or(cosign_host) {
        if get_str(&doc, "vpn", "serv_ip").as_deref() != Some(h) {
            doc["vpn"]["serv_ip"] = value(h);
            changed.push("vpn.serv_ip");
        }
    }
    if let Some(p) = cosign_port {
        let want = p as i64;
        let cur = doc
            .get("copsign")
            .and_then(|t| t.get("serv_port"))
            .and_then(|v| v.as_integer());
        if cur != Some(want) {
            doc["copsign"]["serv_port"] = value(want);
            changed.push("copsign.serv_port");
        }
    }
    if let Some(p) = vpn_port {
        let want = p as i64;
        let cur = doc
            .get("vpn")
            .and_then(|t| t.get("serv_port"))
            .and_then(|v| v.as_integer());
        if cur != Some(want) {
            doc["vpn"]["serv_port"] = value(want);
            changed.push("vpn.serv_port");
        }
    }
    if !dns_servers.is_empty() {
        let cur: Vec<String> = doc
            .get("dns")
            .and_then(|t| t.get("servers"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if cur != dns_servers {
            let mut arr = Array::new();
            for s in dns_servers {
                arr.push(s.as_str());
            }
            doc["dns"]["servers"] = value(arr);
            changed.push("dns.servers");
        }
    }

    if changed.is_empty() {
        return Ok(false);
    }
    write_atomic(conf_path, &doc.to_string())?;
    log_info!("[vpn] vpn.conf 已更新: {}", changed.join(", "));
    Ok(true)
}

/// 旧调用/测试用的兼容入口：只下发协同签名地址，网关端口保持配置值，不动 DNS。
fn apply_provision(
    conf_path: &str,
    key: &str,
    password: &str,
    host: Option<&str>,
    port: Option<u16>,
) -> Result<bool, String> {
    apply_provision_full(conf_path, key, password, host, port, None, None, &[])
}

fn write_atomic(path: &str, content: &str) -> Result<(), String> {
    let tmp = format!("{}.tmp", path);
    fs::write(&tmp, content).map_err(|e| format!("写入 {} 失败: {}", tmp, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("替换 {} 失败: {}", path, e)
    })
}

/// vpn.conf 里是否已有可用的账号（首次部署可能为空）。
pub fn has_credentials(conf_path: &str) -> bool {
    match load_conf(conf_path) {
        Ok(c) => !c.auth.username.trim().is_empty() && !c.auth.password.is_empty(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_posts_get_sn_with_token() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // 避免本机代理把 127.0.0.1 的请求转走（NetClient 会读取 HTTP_PROXY）
        std::env::remove_var("HTTP_PROXY");
        std::env::remove_var("http_proxy");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();

        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&req).to_string());

            let body = r#"{"code":"000000","data":{"addr":"10.1.2.3:8086","key":"SN123","password":"pw"},"msg":"OK"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes());
        });

        let dir = std::env::temp_dir().join(format!("vpn-getsn-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vpn.conf");
        std::fs::write(
            &path,
            r#"[copsign]
serv_ip = "0.0.0.0"
serv_port = 1

[auth]
username = ""
password = ""
"#,
        )
        .unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let base = format!("http://{}", addr);
        let r = rt
            .block_on(provision(path.to_str().unwrap(), &base, "token-abc"))
            .unwrap();
        assert!(r.changed);
        assert_eq!(r.username, "SN123");
        assert_eq!(r.addr, "10.1.2.3:8086");

        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        println!("---- /v1/getSn 请求 ----\n{}\n------------------------", req);
        assert!(req.starts_with("POST /v1/getSn"));
        assert!(req.to_ascii_lowercase().contains("authorization: token-abc"));

        let text = std::fs::read_to_string(&path).unwrap();
        let v: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(v["auth"]["username"].as_str(), Some("SN123"));
        assert_eq!(v["copsign"]["serv_ip"].as_str(), Some("10.1.2.3"));
        assert_eq!(v["copsign"]["serv_port"].as_integer(), Some(8086));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_provision_accepts_empty_unquoted_values() {
        let dir = std::env::temp_dir().join(format!("vpn-conf-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vpn.conf");
        std::fs::write(
            &path,
            "[copsign]\nserv_ip = \"0.0.0.0\"\nserv_port = 1\n\n[auth]\nusername = \npassword = \n",
        )
        .unwrap();

        let p = path.to_str().unwrap();
        assert!(apply_provision(p, "SN1", "pw1", Some("1.2.3.4"), Some(8086)).unwrap());

        let text = std::fs::read_to_string(&path).unwrap();
        let v: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(v["auth"]["username"].as_str(), Some("SN1"));
        assert_eq!(v["auth"]["password"].as_str(), Some("pw1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_provision_updates_only_different_fields() {
        let dir = std::env::temp_dir().join(format!("vpn-conf-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vpn.conf");
        std::fs::write(
            &path,
            r#"[vpn]
serv_ip = "1.1.1.1"
serv_port = 8444

[copsign]
serv_ip = "2.2.2.2"
serv_port = 8086

[auth]
username = "old"
password = "oldp"

[log]
filename = "/tmp/x"
level = 5

[sdk]
timeout = 10
ipv6 = 0
cert_save_path = "/tmp/"
"#,
        )
        .unwrap();

        let p = path.to_str().unwrap();
        assert!(apply_provision(p, "new", "newp", Some("3.3.3.3"), Some(9090)).unwrap());

        let text = std::fs::read_to_string(&path).unwrap();
        let v: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(v["auth"]["username"].as_str(), Some("new"));
        assert_eq!(v["auth"]["password"].as_str(), Some("newp"));
        assert_eq!(v["copsign"]["serv_ip"].as_str(), Some("3.3.3.3"));
        assert_eq!(v["copsign"]["serv_port"].as_integer(), Some(9090));
        // addr 的 host 同时同步到 [vpn].serv_ip；网关端口保持 8444
        assert_eq!(v["vpn"]["serv_ip"].as_str(), Some("3.3.3.3"));
        assert_eq!(v["vpn"]["serv_port"].as_integer(), Some(8444));

        // 同样内容再跑一次不应再写文件
        assert!(!apply_provision(p, "new", "newp", Some("3.3.3.3"), Some(9090)).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_provision_full_writes_vpn_addr_and_dns() {
        let dir = std::env::temp_dir().join(format!("vpn-conf-full-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vpn.conf");
        std::fs::write(
            &path,
            r#"[vpn]
serv_ip = "old-vpn"
serv_port = 8444

[copsign]
serv_ip = "old-cosign"
serv_port = 8080

[auth]
username = "old"
password = "oldp"
"#,
        )
        .unwrap();

        let dns = vec!["10.32.255.1".to_string(), "10.32.255.2".to_string()];
        let p = path.to_str().unwrap();
        assert!(apply_provision_full(
            p,
            "SN1",
            "pw1",
            Some("casys.xxqj05.cn"),
            Some(8086),
            Some("cagw.xxqj05.cn"),
            Some(8443),
            &dns,
        )
        .unwrap());

        let text = std::fs::read_to_string(&path).unwrap();
        let v: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(v["auth"]["username"].as_str(), Some("SN1"));
        assert_eq!(v["copsign"]["serv_ip"].as_str(), Some("casys.xxqj05.cn"));
        assert_eq!(v["copsign"]["serv_port"].as_integer(), Some(8086));
        assert_eq!(v["vpn"]["serv_ip"].as_str(), Some("cagw.xxqj05.cn"));
        assert_eq!(v["vpn"]["serv_port"].as_integer(), Some(8443));
        let got: Vec<&str> = v["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        assert_eq!(got, vec!["10.32.255.1", "10.32.255.2"]);

        assert!(!apply_provision_full(
            p,
            "SN1",
            "pw1",
            Some("casys.xxqj05.cn"),
            Some(8086),
            Some("cagw.xxqj05.cn"),
            Some(8443),
            &dns,
        )
        .unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_helper_argv0_matches_basename() {
        let helper = "/opt/greatwall_vpn/vpn-helper";
        assert!(is_helper_argv0(b"/opt/greatwall_vpn/vpn-helper", helper));
        assert!(is_helper_argv0(b"vpn-helper", helper));
        assert!(!is_helper_argv0(b"/usr/bin/other-helper", helper));
        assert!(!is_helper_argv0(b"/opt/osec/MagicArmor_0", helper));
        assert!(!is_helper_argv0(b"", helper));
    }

    #[test]
    fn split_addr_accepts_ip_domain_and_ipv6() {
        assert_eq!(
            split_addr("36.110.222.245:8443"),
            ("36.110.222.245".to_string(), Some(8443))
        );
        assert_eq!(
            split_addr("www.casys.xxqj05.cn:8086"),
            ("www.casys.xxqj05.cn".to_string(), Some(8086))
        );
        assert_eq!(
            split_addr("cagw.xxqj05.cn"),
            ("cagw.xxqj05.cn".to_string(), None)
        );
        assert_eq!(split_addr("[::1]:8443"), ("::1".to_string(), Some(8443)));
    }

    #[test]
    fn resolve_relative_to_full_path() {
        assert_eq!(
            resolve_vpn_path("cosignsdk.conf"),
            "/opt/greatwall_vpn/cosignsdk.conf"
        );
        assert_eq!(
            resolve_vpn_path("ca/20241016_ca.cer"),
            "/opt/greatwall_vpn/ca/20241016_ca.cer"
        );
        assert_eq!(resolve_vpn_path("/already/abs.conf"), "/already/abs.conf");
    }

    #[test]
    fn load_system_vpn_conf_paths_are_absolute() {
        let conf = load_conf(DEFAULT_VPN_CONF).expect("应能解析 /opt/greatwall_vpn/vpn.conf");
        for p in [
            &conf.copysign.ssl_config,
            &conf.copysign.ca_path,
            &conf.copysign.sign_cert_path,
            &conf.sdk.cert_save_path,
        ] {
            assert!(Path::new(p).is_absolute(), "应为全路径: {}", p);
        }
    }

    #[test]
    fn missing_helper_reports_error_without_panic() {
        let r = spawn_helper("/nonexistent/vpn-helper-xyz", DEFAULT_VPN_CONF, DEFAULT_CLIENT_CONF);
        assert!(r.is_err());
        // start/stop 状态机不 panic
        VPN_STOP.store(true, Ordering::SeqCst);
        VPN_RUNNING.store(false, Ordering::SeqCst);
        stop();
        assert!(!is_running());
    }
}