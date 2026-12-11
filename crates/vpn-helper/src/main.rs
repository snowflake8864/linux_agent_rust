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
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;

use logging::{log_error, log_info, log_warn};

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
    // ANCOUNT + NSCOUNT + ARCOUNT 各 2 字节，共 6 字节。
    // 写成 8 字节会在 QNAME 前多塞两个 0，DNS 服务器会按畸形报文回 REFUSED。
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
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

/// DNS 服务器所在的出口（via/dev/src）。公网服务器解析结果需要和它同出口，
/// 否则系统有多块网卡/多条默认路由时，SDK 会从另一块网卡连出去。
#[derive(Debug, Clone)]
struct RouteEgress {
    via: Option<String>,
    dev: String,
    src: Option<String>,
    source: &'static str,
}

fn parse_route_tokens(text: &str) -> (Option<String>, Option<String>, Option<String>) {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let (mut via, mut dev, mut src) = (None, None, None);
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "via" if i + 1 < tokens.len() => {
                via = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "dev" if i + 1 < tokens.len() => {
                dev = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "src" if i + 1 < tokens.len() => {
                src = Some(tokens[i + 1].to_string());
                i += 2;
            }
            _ => i += 1,
        }
    }
    (via, dev, src)
}

fn dns_egress(dns_servers: &[String]) -> Option<RouteEgress> {
    for server in dns_servers {
        let server = server.trim();
        if server.is_empty() {
            continue;
        }
        let out = Command::new("ip")
            .args(["route", "get", server])
            .output()
            .ok()?;
        if !out.status.success() {
            continue;
        }
        let (via, dev, src) = parse_route_tokens(&String::from_utf8_lossy(&out.stdout));
        if let Some(dev) = dev {
            return Some(RouteEgress {
                via,
                dev,
                src,
                source: "DNS",
            });
        }
    }
    None
}

/// 读取 ini 里某个 key（只取 KEY=VALUE 形式，忽略注释）。
fn ini_value(path: &str, key: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let prefix = format!("{}=", key);
    for line in text.lines() {
        if let Some(v) = line.trim().strip_prefix(&prefix) {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// 优先用 net_info.ini 的 SERVER_IP（管理服务器）出口。
/// 服务器可能禁 ping，所以只查路由表，不做任何连通性探测。
fn server_ip_egress() -> Option<RouteEgress> {
    const NET_INFO: &str = "/opt/osec/net_info.ini";
    let server = ini_value(NET_INFO, "SERVER_IP")?;
    if server.is_empty() {
        log_warn!("[vpn-helper] net_info.ini 中 SERVER_IP 为空，无法按管理服务器确定出口");
        return None;
    }

    // SERVER_IP 可能是域名，先用系统解析拿 IP（不用 ping）。
    let ip = if is_ip_literal(&server) {
        server
    } else {
        let addr = match (server.as_str(), 0u16).to_socket_addrs() {
            Ok(addrs) => {
                let list: Vec<_> = addrs.collect();
                list.iter().find(|a| a.is_ipv4()).copied().or_else(|| list.first().copied())
            }
            Err(e) => {
                log_warn!("[vpn-helper] 解析 SERVER_IP={} 失败: {}", server, e);
                return None;
            }
        };
        match addr {
            Some(a) => a.ip().to_string(),
            None => {
                log_warn!("[vpn-helper] SERVER_IP={} 系统解析无结果", server);
                return None;
            }
        }
    };

    let out = Command::new("ip")
        .args(["route", "get", &ip])
        .output()
        .ok()?;
    if !out.status.success() {
        log_warn!("[vpn-helper] ip route get {} 失败", ip);
        return None;
    }
    let (via, dev, src) = parse_route_tokens(&String::from_utf8_lossy(&out.stdout));
    let dev = dev?;

    // 检测 SERVER_IP 是否只有默认路由：ip route show 没有精确条目即视为仅默认路由。
    if let Ok(show) = Command::new("ip").args(["route", "show", &ip]).output() {
        if show.status.success() && String::from_utf8_lossy(&show.stdout).trim().is_empty() {
            log_warn!(
                "[vpn-helper] SERVER_IP={} 没有专属路由，当前仅走默认路由 via {} dev {}；多网卡环境下可能选错出口",
                ip,
                via.as_deref().unwrap_or("(direct)"),
                dev
            );
        }
    }

    log_info!(
        "[vpn-helper] 管理服务器出口: SERVER_IP={} via {} dev {}",
        ip,
        via.as_deref().unwrap_or("(direct)"),
        dev
    );
    Some(RouteEgress {
        via,
        dev,
        src,
        source: "SERVER_IP",
    })
}

/// SERVERIPPORT 里的端口（如 https://10.32.1.50:443），没写就 443。
fn server_port() -> u16 {
    let raw = ini_value("/opt/osec/net_info.ini", "SERVERIPPORT").unwrap_or_default();
    raw.rsplit(':')
        .next()
        .and_then(|p| p.trim_end_matches('/').parse().ok())
        .unwrap_or(443)
}

/// 枚举 UP 且配有全局 IPv4 的网卡。
fn up_ifaces_with_ipv4() -> Vec<(String, String)> {
    let out = match Command::new("ip").args(["-o", "-4", "addr", "show"]).output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let mut result = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let dev = tokens[1];
        if dev == "lo" {
            continue;
        }
        let state = fs::read_to_string(format!("/sys/class/net/{}/operstate", dev))
            .unwrap_or_default();
        if !state.trim().eq_ignore_ascii_case("up") {
            continue;
        }
        if let Some(i) = tokens.iter().position(|x| *x == "inet") {
            if let Some(addr) = tokens.get(i + 1) {
                let ip: Ipv4Addr = match addr.split('/').next().unwrap_or("").parse() {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if ip.is_loopback() || ip.is_link_local() {
                    continue;
                }
                result.push((dev.to_string(), ip.to_string()));
            }
        }
    }
    result
}

/// 把 TCP 连接用 SO_BINDTODEVICE 绑到指定网卡去连 SERVER_IP:port。
/// 服务器可能禁 ping，但管理端口必须可连，所以只用 TCP，探测超时 1.2s。
fn tcp_probe_dev(dev: &str, server_ip: &str, port: u16) -> bool {
    use std::io;
    use std::mem;
    use std::os::raw::c_void;

    let ip: Ipv4Addr = match server_ip.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return false;
        }
        // SO_BINDTODEVICE 需要以 NUL 结尾的设备名。
        let mut dev_bytes = dev.as_bytes().to_vec();
        dev_bytes.push(0);
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            dev_bytes.as_ptr() as *const c_void,
            dev_bytes.len() as libc::socklen_t,
        ) != 0
        {
            libc::close(fd);
            return false;
        }
        libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        let mut addr: libc::sockaddr_in = mem::zeroed();
        addr.sin_family = libc::AF_INET as u16;
        addr.sin_port = port.to_be();
        // sockaddr_in 的 s_addr 按网络字节序存放。内存里必须直接是 IP 的 4 个字节，
        // 用 from_ne_bytes 才能在大小端主机上都得到正确字节序（小端上 from_be_bytes 会反转）。
        addr.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
        let rc = libc::connect(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        let mut ok = rc == 0;
        if !ok && io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS) {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            if libc::poll(&mut pfd, 1, 1200) > 0 {
                let mut err: libc::c_int = 0;
                let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
                if libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut err as *mut _ as *mut c_void,
                    &mut len,
                ) == 0 && err == 0
                {
                    ok = true;
                }
            }
        }
        libc::close(fd);
        ok
    }
}

/// 取 net_info.ini 里 SERVER_IP 对应的 IP（域名则系统解析），不用 ping。
fn server_ip_addr() -> Option<String> {
    let server = ini_value("/opt/osec/net_info.ini", "SERVER_IP")?;
    if server.is_empty() {
        return None;
    }
    if is_ip_literal(&server) {
        return Some(server);
    }
    let list: Vec<_> = (server.as_str(), 0u16).to_socket_addrs().ok()?.collect();
    list.iter()
        .find(|a| a.is_ipv4())
        .copied()
        .or_else(|| list.first().copied())
        .map(|a| a.ip().to_string())
}

/// 当前路由（默认路由或已有指定路由）已经能连到管理服务器时，不再改路由表。
fn current_route_ok(ip: &str, port: u16) -> bool {
    use std::net::{SocketAddr, SocketAddrV4, TcpStream};
    let parsed: Ipv4Addr = match ip.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let addr = SocketAddr::V4(SocketAddrV4::new(parsed, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(1200)).is_ok()
}

/// 自动探测：哪块网卡能连到 SERVER_IP:port，就用它作为出口。
/// 不靠默认路由，也不靠 ping。
/// 取某块网卡的下一跳：优先默认路由，其次该网卡上任意带 via 的路由。
/// 非直连目标没有下一跳就发不出去，所以必须尽力找到网关。
fn gateway_for_dev(dev: &str) -> Option<String> {
    for args in [
        vec!["route", "show", "default", "dev", dev],
        vec!["route", "show", "dev", dev],
    ] {
        if let Ok(out) = Command::new("ip").args(&args).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let (via, _, _) = parse_route_tokens(line);
                if let Some(via) = via {
                    return Some(via);
                }
            }
        }
    }
    None
}

/// 针对任意目标 IP:port 探测出口，而不是固定用管理服务器。
/// 管理服务器和 VPN 服务器可能在不同网络（例如前者走 enx，后者走 br0）。
fn probed_egress_for(ip: &str, port: u16) -> Option<RouteEgress> {
    for (dev, src) in up_ifaces_with_ipv4() {
        if tcp_probe_dev(&dev, ip, port) {
            let via = gateway_for_dev(&dev);
            log_info!(
                "[vpn-helper] 出口探测成功: {}:{} 可经 {} (src={}, via={})",
                ip,
                port,
                dev,
                src,
                via.as_deref().unwrap_or("(direct)")
            );
            return Some(RouteEgress {
                via,
                dev,
                src: Some(src),
                source: "PROBE",
            });
        }
    }
    None
}

/// 给解析出的服务器 IP 加主机路由，强制它走 DNS 的出口。
/// 用 replace 保证幂等；已有等价路由就跳过，不覆盖管理员配置。
fn ensure_host_route(ip: &str, egress: &RouteEgress) {
    if ip.parse::<IpAddr>().map(|a| a.is_ipv6()).unwrap_or(false) {
        log_warn!("[vpn-helper] {} 是 IPv6，跳过主机路由（当前仅处理 IPv4 出口）", ip);
        return;
    }
    let target = format!("{}/32", ip);

    if let Ok(out) = Command::new("ip").args(["route", "get", ip]).output() {
        if out.status.success() {
            let (cur_via, cur_dev, _) = parse_route_tokens(&String::from_utf8_lossy(&out.stdout));
            if cur_dev.as_deref() == Some(egress.dev.as_str())
                && cur_via.as_deref() == egress.via.as_deref()
            {
                log_info!(
                    "[vpn-helper] 主机路由已存在: {} via {} dev {}",
                    target,
                    egress.via.as_deref().unwrap_or("(direct)"),
                    egress.dev
                );
                return;
            }
        }
    }

    let mut args: Vec<String> = vec!["route".into(), "replace".into(), target.clone()];
    if let Some(via) = &egress.via {
        args.push("via".into());
        args.push(via.clone());
    }
    args.push("dev".into());
    args.push(egress.dev.clone());
    if let Some(src) = &egress.src {
        args.push("src".into());
        args.push(src.clone());
    }

    match Command::new("ip").args(&args).status() {
        Ok(status) if status.success() => log_info!(
            "[vpn-helper] 已添加主机路由: {} via {} dev {}",
            target,
            egress.via.as_deref().unwrap_or("(direct)"),
            egress.dev
        ),
        Ok(status) => log_error!(
            "[vpn-helper] 添加主机路由失败: ip {} 退出码 {}",
            args.join(" "),
            status
        ),
        Err(e) => log_error!("[vpn-helper] 执行 ip 添加主机路由失败: {}", e),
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

    // 三个目标独立判断：当前路由可达就不动；不可达才探测该目标自己的出口。
    // 管理服务器和 VPN/协同签名服务器可能属于不同网络（如 enx 与 br0）。
    let mut targets: Vec<(&str, String, u16)> = Vec::new();
    if let Some(ip) = server_ip_addr() {
        targets.push(("管理服务器", ip, server_port()));
    }
    targets.push(("VPN 网关", vpn_serv_ip.clone(), conf.vpn.serv_port));
    targets.push(("协同签名", cosign_serv_ip.clone(), conf.copysign.serv_port));

    for (name, ip, port) in targets {
        if current_route_ok(&ip, port) {
            log_info!(
                "[vpn-helper] {} {}:{} 当前路由可达，跳过路由配置",
                name, ip, port
            );
            continue;
        }
        // 管理服务器探测失败时仍有基于路由表的兼容回退；VPN/签名目标只信实测出口。
        let egress = probed_egress_for(&ip, port).or_else(|| {
            if name == "管理服务器" {
                server_ip_egress().or_else(|| dns_egress(&conf.dns.servers))
            } else {
                None
            }
        });
        match egress {
            Some(e) => {
                log_info!(
                    "[vpn-helper] {} {}:{} 使用{}出口: via {} dev {}",
                    name,
                    ip,
                    port,
                    e.source,
                    e.via.as_deref().unwrap_or("(direct)"),
                    e.dev
                );
                ensure_host_route(&ip, &e);
            }
            None => log_warn!(
                "[vpn-helper] {} {}:{} 无法确定出口路由（检查网卡是否配置了默认路由/下一跳；仅绑定网卡不能代替路由），跳过主机路由",
                name,
                ip,
                port
            ),
        }
    }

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

    log_info!(
        "[vpn-helper] 调用 FM_coopSignLogin: ip={} port={} (配置地址={})",
        cosign_serv_ip, conf.copysign.serv_port, conf.copysign.serv_ip
    );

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