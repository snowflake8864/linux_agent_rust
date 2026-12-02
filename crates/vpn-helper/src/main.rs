//! vpn-helper：直连厂商 VPN SDK 的拨号子进程（需 --features helper 编译）。
//!
//! 由 agent（crates/vpn supervisor）拉起并保活；KeepAlive5 内部阻塞+自动重连，
//! 进程退出即代表隧道中断，supervisor 会按退避间隔重新拉起。
//! 用法：vpn-helper [/opt/greatwall_vpn/vpn.conf [/opt/greatwall_vpn/client.conf]]

use std::env;
use std::ffi::{CStr, CString};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::os::raw::{c_char, c_int, c_uchar, c_void};
use std::time::Duration;

use serde::Deserialize;

use logging::{log_error, log_info};

#[derive(Debug, Deserialize)]
struct VpnConf {
    vpn: VpnSection,
    #[serde(rename = "copsign")]
    copysign: CoopSignSection,
    auth: AuthSection,
    log: LogSection,
    sdk: SdkSection,
    /// 可选：解析 [vpn]/[copsign] 中域名所用的 DNS（不用于管理服务器地址）
    #[serde(default)]
    dns: DnsSection,
}

#[derive(Debug, Deserialize)]
struct VpnSection {
    serv_ip: String,
    serv_port: u16,
}

#[derive(Debug, Deserialize)]
struct CoopSignSection {
    serv_ip: String,
    serv_port: u16,
    ssl_config: String,
    ca_path: String,
    local_ws_port: u16,
    sign_cert_path: String,
    uuid: String,
}

#[derive(Debug, Deserialize, Default)]
struct DnsSection {
    #[serde(default)]
    servers: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AuthSection {
    username: String,
    password: String,
    authtype: u8,
}

#[derive(Debug, Deserialize)]
struct LogSection {
    filename: String,
    level: u8,
}

#[derive(Debug, Deserialize)]
struct SdkSection {
    timeout: u8,
    ipv6: u8,
    cert_save_path: String,
}

#[repr(C)]
#[allow(non_snake_case)]
pub struct SdkRunParamCtx {
    pub servIp: [u8; 128],
    pub servPort: c_int,
    pub logfilename: [u8; 256],
    pub logLevel: c_int,
    pub timeout: c_int,
    pub isOpenIPv6: c_int,
    pub certSavePath: [c_char; 128],
    pub authtype: c_int,
    pub gbkeylibname: [u8; 256],
}

impl Default for SdkRunParamCtx {
    fn default() -> Self {
        Self {
            servIp: [0; 128],
            servPort: 0,
            logfilename: [0; 256],
            logLevel: 0,
            timeout: 0,
            isOpenIPv6: 0,
            certSavePath: [0; 128],
            authtype: 0,
            gbkeylibname: [0; 256],
        }
    }
}

extern "C" {
    fn FM_vpnclientInit(config_path: *const c_uchar, ctx: *mut SdkRunParamCtx) -> c_int;
    fn FM_vpnclientUninit() -> c_int;
    fn FM_coopSignLogin(
        server_ip: *const c_uchar,
        server_port: c_int,
        ssl_config_path: *const c_uchar,
        ca_path: *const c_uchar,
        local_ws_port: c_int,
        username: *const c_uchar,
        password: *const c_uchar,
        uuid: *const c_uchar,
        sign_cert_path: *const c_uchar,
    ) -> c_int;
    fn FM_setTunTransferMode(mode: c_int);
    fn FM_StartVPN_KeepAlive5(
        handshake_mode: c_int,
        auth_id: *const c_uchar,
        password: *const c_uchar,
        status_cb: *mut c_void,
        route_cb: *mut c_void,
    ) -> c_int;
    fn FM_StopVPN() -> c_int;
    fn FM_GetErrorMessage(code: c_int, msg: *mut c_char) -> c_int;
}

unsafe extern "C" fn vpn_online_status_callback(online: c_int) {
    if online != 0 {
        log_info!("[vpn-helper] VPN 在线状态回调: online={}（已连接/重连成功）", online);
    } else {
        log_error!("[vpn-helper] VPN 在线状态回调: online={}（已断开）", online);
    }
}

unsafe extern "C" fn route_status_callback(finish: c_int) {
    if finish == 0 {
        log_info!("[vpn-helper] 路由状态回调: status={}（路由开启成功）", finish);
    } else {
        log_error!("[vpn-helper] 路由状态回调: status={}（失败，未开启路由）", finish);
    }
}

fn copy_str_to_u8_array(dst: &mut [u8], value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&bytes[..len]);
    dst[len] = 0;
}

fn copy_str_to_c_char_array(dst: &mut [c_char], value: &str) {
    let c = CString::new(value).unwrap_or_default();
    let bytes = c.as_bytes_with_nul();
    let len = bytes.len().min(dst.len());
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.as_mut_ptr() as *mut u8, len);
    }
    if len < dst.len() {
        dst[len] = 0;
    }
}


/// 是否是 IP 字面量（IPv4/IPv6）；不是则按域名处理。
fn is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// 直接向指定 DNS 服务器发 A 查询（UDP，3s 超时），不修改 /etc/resolv.conf。
fn dns_query_a(server: &str, name: &str) -> Option<Ipv4Addr> {
    let mut q: Vec<u8> = Vec::with_capacity(512);
    let id = (std::process::id() as u16)
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u16)
            .unwrap_or(0));
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD=1
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // AN/NS/AR
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN

    let bind = if server.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    sock.send_to(&q, (server, 53)).ok()?;

    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_a_record(&buf[..n], id)
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *buf.get(off)?;
        if len == 0 {
            return Some(off + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(off + 2); // 压缩指针直接结束当前名字
        }
        off += 1 + len as usize;
    }
}

fn parse_a_record(buf: &[u8], id: u16) -> Option<Ipv4Addr> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return None; // 不是响应 / RCODE 非 0
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12;
    for _ in 0..qd {
        off = skip_dns_name(buf, off)? + 4;
    }
    for _ in 0..an {
        off = skip_dns_name(buf, off)?;
        if off + 10 > buf.len() {
            return None;
        }
        let typ = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let class = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() {
            return None;
        }
        if typ == 1 && class == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
            ));
        }
        off += rdlen;
    }
    None
}

/// vpn.conf 里的域名用 vpn.conf 的 [dns] 解析；没有 [dns] 时回退系统解析。
/// 只用于 [vpn]/[copsign] 的服务器地址，不用于管理服务器。
fn resolve_server_host(host: &str, dns_servers: &[String]) -> Result<String, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("服务器地址为空".to_string());
    }
    if is_ip_literal(host) {
        return Ok(host.to_string());
    }
    for server in dns_servers {
        let server = server.trim();
        if server.is_empty() {
            continue;
        }
        if let Some(ip) = dns_query_a(server, host) {
            log_info!("[vpn-helper] DNS 解析 {} -> {}（via {}）", host, ip, server);
            return Ok(ip.to_string());
        }
        log_error!("[vpn-helper] DNS 解析 {} 失败（via {}）", host, server);
    }

    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let list: Vec<_> = addrs.collect();
            if let Some(a) = list.iter().find(|a| a.is_ipv4()).or_else(|| list.first()) {
                log_info!(
                    "[vpn-helper] 系统 DNS 解析 {} -> {}（未配置 [dns] 或指定 DNS 均失败）",
                    host,
                    a.ip()
                );
                return Ok(a.ip().to_string());
            }
            Err(format!("系统 DNS 解析 {} 无结果", host))
        }
        Err(e) => Err(format!("DNS 解析 {} 失败: {}", host, e)),
    }
}

/// 若 client.conf 的 [SERVER].serverip/serverPort 与解析结果不一致，生成同目录
/// 的 client.conf.runtime 供 SDK 使用（SDK 只接受 IP，避免它拿到域名）。
fn prepare_client_conf(src: &str, server_ip: &str, server_port: u16) -> String {
    let text = match fs::read_to_string(src) {
        Ok(t) => t,
        Err(e) => {
            log_error!("[vpn-helper] 读取 {} 失败: {}，继续使用原文件", src, e);
            return src.to_string();
        }
    };

    let mut out = String::with_capacity(text.len());
    let mut section = String::new();
    let mut seen_ip = false;
    let mut seen_port = false;
    let mut changed = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.contains(']') {
            section = trimmed
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            out.push_str(line);
            out.push('\n');
            continue;
        }

        let mut replaced = false;
        if section.eq_ignore_ascii_case("SERVER") {
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let cur = v.trim();
                if key.eq_ignore_ascii_case("serverip") {
                    seen_ip = true;
                    if cur != server_ip {
                        let indent = &line[..line.len() - line.trim_start().len()];
                        out.push_str(&format!("{}{} = {}\n", indent, k.trim(), server_ip));
                        changed = true;
                        replaced = true;
                    }
                } else if key.eq_ignore_ascii_case("serverPort") {
                    seen_port = true;
                    if cur != server_port.to_string() {
                        let indent = &line[..line.len() - line.trim_start().len()];
                        out.push_str(&format!("{}{} = {}\n", indent, k.trim(), server_port));
                        changed = true;
                        replaced = true;
                    }
                }
            }
        }
        if !replaced {
            out.push_str(line);
            out.push('\n');
        }
    }

    if !changed && seen_ip && seen_port {
        return src.to_string();
    }
    if !seen_ip || !seen_port {
        log_error!(
            "[vpn-helper] {} 缺少 [SERVER] serverip/serverPort，保持原文件",
            src
        );
        return src.to_string();
    }

    let dst = format!("{}.runtime", src);
    if let Err(e) = fs::write(&dst, out) {
        log_error!("[vpn-helper] 写入 {} 失败: {}，继续使用原文件", dst, e);
        return src.to_string();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o644));
    }
    log_info!(
        "[vpn-helper] client.conf 服务器地址更新为 {}:{}（{}）",
        server_ip,
        server_port,
        dst
    );
    dst
}

fn print_error(code: c_int) {
    let mut buf = [0 as c_char; 512];
    let ret = unsafe { FM_GetErrorMessage(code, buf.as_mut_ptr()) };
    if ret == 0 {
        let msg = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        log_error!("[vpn-helper] SDK 错误: {} -> {}", code, msg);
    } else {
        log_error!("[vpn-helper] SDK 错误: {}", code);
    }
}

/// 初始化日志：与主程序共用 logging（日志格式带 file:line）。
/// vpn-helper 是同步进程，需用 tokio runtime block_on 初始化一次；
/// 配置缺失时退回 stderr，不阻断拨号。
fn init_logger() {
    let conf = "/opt/osec/osec_backend.conf";
    if !std::path::Path::new(conf).exists() {
        eprintln!("[vpn-helper] 日志配置 {} 不存在，日志仅输出到 stderr", conf);
        return;
    }
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => {
            if let Err(e) = rt.block_on(logging::CustomLogger::init(conf)) {
                eprintln!("[vpn-helper] 初始化 logging 失败: {}", e);
            }
        }
        Err(e) => eprintln!("[vpn-helper] 创建 tokio runtime 失败: {}", e),
    }
}

fn main() {
    init_logger();

    let args: Vec<String> = env::args().collect();
    let conf_path = args.get(1).map(|s| s.as_str()).unwrap_or("/opt/greatwall_vpn/vpn.conf");
    let client_conf = args.get(2).map(|s| s.as_str()).unwrap_or("/opt/greatwall_vpn/client.conf");

    let conf_str = match fs::read_to_string(conf_path) {
        Ok(s) => s,
        Err(e) => {
            log_error!("[vpn-helper] 读取 {} 失败: {}", conf_path, e);
            std::process::exit(2);
        }
    };
    let conf: VpnConf = match toml::from_str(&conf_str) {
        Ok(c) => c,
        Err(e) => {
            log_error!("[vpn-helper] 解析 {} 失败: {}", conf_path, e);
            std::process::exit(2);
        }
    };

    log_info!(
        "[vpn-helper] vpn={}:{} cosign={}:{} user={}",
        conf.vpn.serv_ip, conf.vpn.serv_port, conf.copysign.serv_ip, conf.copysign.serv_port,
        conf.auth.username,
    );

    // SDK 只接受 IP：vpn.conf 里的域名先用 [dns] 解析（仅限 [vpn]/[copsign]）。
    let vpn_serv_ip = match resolve_server_host(&conf.vpn.serv_ip, &conf.dns.servers) {
        Ok(ip) => ip,
        Err(e) => {
            log_error!("[vpn-helper] 网关地址解析失败: {}", e);
            std::process::exit(6);
        }
    };
    let cosign_serv_ip = match resolve_server_host(&conf.copysign.serv_ip, &conf.dns.servers) {
        Ok(ip) => ip,
        Err(e) => {
            log_error!("[vpn-helper] 协同签名地址解析失败: {}", e);
            std::process::exit(6);
        }
    };

    // client.conf 里的 serverip/serverPort 同步成解析后的 IP，避免 SDK 自己拿到域名。
    let runtime_client_conf = prepare_client_conf(client_conf, &vpn_serv_ip, conf.vpn.serv_port);
    let config_path = CString::new(runtime_client_conf).unwrap_or_default();
    let mut ctx = SdkRunParamCtx::default();
    copy_str_to_u8_array(&mut ctx.servIp, &vpn_serv_ip);
    ctx.servPort = conf.vpn.serv_port as c_int;
    copy_str_to_u8_array(&mut ctx.logfilename, &conf.log.filename);
    ctx.logLevel = conf.log.level as c_int;
    ctx.timeout = conf.sdk.timeout as c_int;
    ctx.isOpenIPv6 = conf.sdk.ipv6 as c_int;
    copy_str_to_c_char_array(&mut ctx.certSavePath, &conf.sdk.cert_save_path);
    ctx.authtype = conf.auth.authtype as c_int;

    let ret = unsafe { FM_vpnclientInit(config_path.as_ptr() as *const c_uchar, &mut ctx) };
    if ret != 0 {
        print_error(ret);
        std::process::exit(3);
    }
    log_info!("[vpn-helper] FM_vpnclientInit OK");

    unsafe { FM_setTunTransferMode(0) };

    let server_ip = CString::new(cosign_serv_ip).unwrap_or_default();
    let ssl_cfg = CString::new(conf.copysign.ssl_config.clone()).unwrap_or_default();
    let ca_path = CString::new(conf.copysign.ca_path.clone()).unwrap_or_default();
    let username = CString::new(conf.auth.username.clone()).unwrap_or_default();
    let password = CString::new(conf.auth.password.clone()).unwrap_or_default();
    let uuid = CString::new(conf.copysign.uuid.clone()).unwrap_or_default();
    let sign_cert_path = CString::new(conf.copysign.sign_cert_path.clone()).unwrap_or_default();

    let login_ret = unsafe {
        FM_coopSignLogin(
            server_ip.as_ptr() as *const c_uchar,
            conf.copysign.serv_port as c_int,
            ssl_cfg.as_ptr() as *const c_uchar,
            ca_path.as_ptr() as *const c_uchar,
            conf.copysign.local_ws_port as c_int,
            username.as_ptr() as *const c_uchar,
            password.as_ptr() as *const c_uchar,
            uuid.as_ptr() as *const c_uchar,
            sign_cert_path.as_ptr() as *const c_uchar,
        )
    };
    log_info!("[vpn-helper] FM_coopSignLogin ret = {:#010x}({})", login_ret, login_ret);
    if login_ret != 0 {
        print_error(login_ret);
        unsafe {
            let _ = FM_vpnclientUninit();
        }
        std::process::exit(4);
    }

    unsafe { FM_setTunTransferMode(1) };

    // KeepAlive5 成功后内部阻塞+自动重连，直到被 kill（SIGTERM/SIGKILL）才退出
    let start_ret = unsafe {
        FM_StartVPN_KeepAlive5(
            0,
            username.as_ptr() as *const c_uchar,
            password.as_ptr() as *const c_uchar,
            vpn_online_status_callback as *mut c_void,
            route_status_callback as *mut c_void,
        )
    };
    log_info!("[vpn-helper] FM_StartVPN_KeepAlive5 返回 {:#010x}({})", start_ret, start_ret);
    unsafe {
        let _ = FM_StopVPN();
        let _ = FM_vpnclientUninit();
    }
    std::process::exit(if start_ret == 0 { 0 } else { 5 });
}