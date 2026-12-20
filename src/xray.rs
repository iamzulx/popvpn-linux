//! Xray config builder replicating PopTunnelConfig.RenderParsedLink / NormalizeRawConfig
//! (recon/il-PopTunnelConfig.txt) and validated against Xray-core v26.10.31 Linux.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Map, Value};

use crate::crypto::{escape_data_string, unescape_data_string};

fn de_u16_flex<'de, D>(d: D) -> std::result::Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Option::<Value>::deserialize(d)?;
    match v {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => Ok(n.as_u64().unwrap_or(0) as u16),
        Some(Value::String(s)) => Ok(s.trim().parse::<u16>().unwrap_or(0)),
        _ => Ok(0),
    }
}

/// A server description or DTO from the API / share link / synthetic input.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerSpec {
    #[serde(default)]
    pub protocol: String,
    #[serde(
        default,
        alias = "address",
        alias = "hostname",
        alias = "ip_address",
        alias = "server"
    )]
    pub host: String,
    #[serde(default, alias = "server_port", deserialize_with = "de_u16_flex")]
    pub port: u16,
    #[serde(default, alias = "server_name", alias = "serverName")]
    pub sni: Option<String>,
    #[serde(default, alias = "public_key", alias = "publicKey")]
    pub pbk: Option<String>,
    #[serde(default, alias = "sid", alias = "shortId")]
    pub short_id: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default, alias = "xhttp_path")]
    pub path: Option<String>,
    #[serde(default, alias = "host_header", alias = "hostHeader")]
    pub host_header: Option<String>,
    #[serde(default, alias = "service_name", alias = "serviceName")]
    pub service_name: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default, alias = "spider_x", alias = "spiderX", alias = "spx")]
    pub spider_x: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default, alias = "alterId", alias = "aid")]
    pub alter_id: Option<i32>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub node_id: Option<i64>,
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub location_id: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub city_name: Option<String>,
    #[serde(default)]
    pub display_label: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
}

impl ServerSpec {
    pub fn effective_uuid(&self) -> Option<String> {
        if let Some(u) = self.uuid.as_ref().filter(|s| !s.is_empty()) {
            return Some(u.clone());
        }
        // Some DTOs put the UUID in `id` (string). Numeric ids are node ids.
        match &self.id {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    }

    /// Parse a share link (vless://, vmess://, ss://) as done by PopTunnelConfig.Parse
    /// (trojan:// is accepted by Parse and then rejected by RenderParsedLink).
    pub fn from_share_link(link: &str) -> Result<Self> {
        let t = link.trim();
        if t.starts_with("vless://") {
            parse_vless(t)
        } else if t.starts_with("vmess://") {
            parse_vmess(t)
        } else if t.starts_with("ss://") {
            parse_shadowsocks(t)
        } else if t.starts_with("trojan://") {
            bail!("Trojan protocol is strictly rejected.")
        } else {
            bail!("Unrecognized server link scheme.")
        }
    }

    /// Parse either a JSON object (ServerSpec) or a share link.
    pub fn from_config_string(s: &str) -> Result<Self> {
        let t = s.trim();
        if t.starts_with('{') {
            let v: Value = serde_json::from_str(t).context("parse server spec json")?;
            Ok(serde_json::from_value(v).context("deserialize ServerSpec")?)
        } else {
            Self::from_share_link(t)
        }
    }
}

fn parse_query_map(q: &str) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    for part in q.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        m.insert(unescape_data_string(k), unescape_data_string(v));
    }
    m
}

fn normalize_network(n: &str) -> String {
    let l = n.trim().to_lowercase();
    match l.as_str() {
        "" => "tcp".into(),
        "raw" => "tcp".into(),
        "httpupgrade" => "httpupgrade".into(),
        other => other.to_string(),
    }
}

fn parse_vless(t: &str) -> Result<ServerSpec> {
    let mut rest = t.strip_prefix("vless://").unwrap();
    if let Some(h) = rest.find('#') {
        rest = &rest[..h];
    }
    let (main, query) = match rest.find('?') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    let at = main
        .rfind('@')
        .ok_or_else(|| anyhow!("Bad VLESS link: missing @"))?;
    let uuid = unescape_data_string(&main[..at]);
    let hostport = &main[at + 1..];
    let (host, port_s) = hostport
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("Bad VLESS link: invalid host:port"))?;
    let port: u16 = port_s
        .trim()
        .parse()
        .map_err(|_| anyhow!("Bad VLESS link: invalid host:port"))?;
    let q = parse_query_map(query);
    let g = |k: &str, d: &str| q.get(k).cloned().unwrap_or_else(|| d.to_string());
    let network = normalize_network(&g("type", "tcp"));
    let security = g("security", "none");
    let mut scope = ServerSpec {
        protocol: "vless".into(),
        host: host.to_string(),
        port,
        uuid: Some(uuid),
        sni: Some(g("sni", host)),
        path: Some(g("path", "/")),
        host_header: Some(g("host", "")),
        security: Some(security.clone()),
        flow: Some(g("flow", "")),
        network: Some(network.clone()),
        service_name: Some(g("serviceName", "")),
        encryption: Some(g("encryption", "none")),
        pbk: Some(g("pbk", "")),
        short_id: Some(g("sid", "")),
        fingerprint: Some(g("fp", "chrome")),
        spider_x: Some(g("spx", "")),
        ..Default::default()
    };
    if scope.host_header.as_deref().unwrap_or("").is_empty()
        && (network == "ws" || network == "xhttp")
    {
        scope.host_header = scope.sni.clone();
    }
    Ok(scope)
}

fn pad_base64(s: &str) -> String {
    let mut t = s.trim().to_string();
    while t.len() % 4 != 0 {
        t.push('=');
    }
    t
}

fn parse_vmess(t: &str) -> Result<ServerSpec> {
    let body = t.strip_prefix("vmess://").unwrap();
    // Some links append ?query after base64 body.
    let (b64part, query) = match body.find('?') {
        Some(i) => (&body[..i], &body[i + 1..]),
        None => (body, ""),
    };
    let decoded = STANDARD
        .decode(pad_base64(b64part))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64part.trim_end_matches('=')))
        .context("Bad VMess link: base64")?;
    let v: Value = serde_json::from_slice(&decoded).context("Bad VMess link: json")?;
    let sget = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string());
    let host = sget("add").unwrap_or_default();
    let port = match v.get("port") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as u16,
        Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
        _ => 0,
    };
    let uuid = sget("id").unwrap_or_default();
    let net = normalize_network(&sget("net").unwrap_or_else(|| "tcp".into()));
    let security = sget("tls").unwrap_or_else(|| "none".into());
    let sni_raw = sget("sni").unwrap_or_default();
    let sni = if sni_raw.is_empty() { host.clone() } else { sni_raw };
    let alter_id = match v.get("aid") {
        Some(Value::Number(n)) => n.as_i64().map(|x| x as i32),
        Some(Value::String(s)) => s.trim().parse::<i32>().ok(),
        _ => None,
    };
    let mut spec = ServerSpec {
        protocol: "vmess".into(),
        host,
        port,
        uuid: Some(uuid),
        sni: Some(sni),
        path: Some(sget("path").unwrap_or_else(|| "/".into())),
        host_header: Some(sget("host").unwrap_or_default()),
        security: Some(security.clone()),
        network: Some(net),
        fingerprint: Some(sget("fp").unwrap_or_else(|| "chrome".into())),
        alter_id: Some(alter_id.unwrap_or(0)),
        ..Default::default()
    };
    // Query fallback shape (v2 style vmess link: vmess://uuid@host:port?net=..&tls=..)
    if spec.host.is_empty() && body.contains('@') {
        let u = url::Url::parse(t).ok();
        if let Some(u) = u {
            spec.host = u.host_str().unwrap_or("").to_string();
            spec.port = u.port().unwrap_or(0);
            spec.uuid = Some(unescape_data_string(u.username()));
            let q = parse_query_map(query);
            if let Some(n) = q.get("net") {
                spec.network = Some(normalize_network(n));
            }
            if let Some(tl) = q.get("tls") {
                spec.security = Some(tl.clone());
            }
            if let Some(s) = q.get("sni") {
                spec.sni = Some(s.clone());
            }
            if let Some(p) = q.get("path") {
                spec.path = Some(p.clone());
            }
            if let Some(h) = q.get("host") {
                spec.host_header = Some(h.clone());
            }
            if let Some(f) = q.get("fp") {
                spec.fingerprint = Some(f.clone());
            }
            if let Some(c) = q.get("scy") {
                spec.encryption = Some(c.clone());
            }
        }
    }
    Ok(spec)
}

fn parse_shadowsocks(t: &str) -> Result<ServerSpec> {
    let mut rest = t.strip_prefix("ss://").unwrap().to_string();
    if let Some(i) = rest.find('#') {
        rest.truncate(i);
    }
    if let Some(i) = rest.find('?') {
        rest.truncate(i);
    }
    let mut method = "aes-256-gcm".to_string();
    let mut password = String::new();
    let mut host = String::new();
    let mut port: u16 = 0;

    if let Some(at) = rest.rfind('@') {
        let userinfo = &rest[..at];
        let hostport = &rest[at + 1..];
        let (ui_method, ui_pass) = if userinfo.contains(':') {
            let (m, p) = userinfo.split_once(':').unwrap();
            (unescape_data_string(m), unescape_data_string(p))
        } else {
            let dec = STANDARD
                .decode(pad_base64(userinfo))
                .or_else(|_| URL_SAFE_NO_PAD_DECODE(userinfo))
                .context("Bad Shadowsocks link: userinfo base64")?;
            let s = String::from_utf8_lossy(&dec).to_string();
            let (m, p) = s
                .split_once(':')
                .ok_or_else(|| anyhow!("Bad Shadowsocks link: method:password"))?;
            (m.to_string(), p.to_string())
        };
        method = ui_method;
        password = ui_pass;
        let (h, p) = hostport
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("Bad Shadowsocks link: host:port"))?;
        host = h.to_string();
        port = p.trim().parse().unwrap_or(0);
    } else {
        // legacy: ss://base64(method:password@host:port)
        let dec = STANDARD
            .decode(pad_base64(&rest))
            .or_else(|_| URL_SAFE_NO_PAD_DECODE(&rest))
            .context("Bad Shadowsocks link: base64")?;
        let s = String::from_utf8_lossy(&dec).to_string();
        let (mp, hp) = s
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("Bad Shadowsocks link: missing @"))?;
        let (m, p) = mp
            .split_once(':')
            .ok_or_else(|| anyhow!("Bad Shadowsocks link: method:password"))?;
        method = m.to_string();
        password = p.to_string();
        let (h, pt) = hp
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("Bad Shadowsocks link: host:port"))?;
        host = h.to_string();
        port = pt.trim().parse().unwrap_or(0);
    }

    Ok(ServerSpec {
        protocol: "ss".into(),
        host,
        port,
        method: Some(method),
        uuid: Some(password.clone()),
        password: Some(password),
        ..Default::default()
    })
}

fn URL_SAFE_NO_PAD_DECODE(s: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('='))
}

// ---------------------------------------------------------------------------
// Inbound / options
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum InboundMode {
    Tun { name: String },
    Socks { listen: String },
}

impl InboundMode {
    pub fn tag(&self) -> &'static str {
        match self {
            InboundMode::Tun { .. } => "tun-in",
            InboundMode::Socks { .. } => "socks-in",
        }
    }
}

#[derive(Debug, Clone)]
pub struct XrayOpts {
    pub inbound: InboundMode,
    pub stats_api_port: Option<u16>,
    pub allow_lan: bool,
    pub doh_primary: String,
    pub doh_secondary: String,
    pub loglevel: String,
    /// TUN MTU (official default 1280; CLI override via `Mtu` setting / --mtu).
    pub mtu: u16,
    /// Split tunneling rules (Linux extension; xray routing rules include/exclude).
    pub split_tunnel: crate::config::SplitTunnel,
    /// NormalizeRawConfig preferFallback swap (spec-config-full §8.4): when true and the input
    /// has an outbound tagged `fallback`, clone it to tag `proxy` in the proxy slot and drop the
    /// original fallback outbound.
    pub prefer_fallback: bool,
}

impl Default for XrayOpts {
    fn default() -> Self {
        Self {
            inbound: InboundMode::Tun {
                name: "popvpn0".to_string(),
            },
            stats_api_port: Some(0), // 0 = disabled (mirrors Windows nullable null)
            allow_lan: false,
            doh_primary: "https://8.8.8.8/dns-query".to_string(),
            doh_secondary: "https://1.1.1.1/dns-query".to_string(),
            loglevel: "warning".to_string(),
            mtu: 1280,
            split_tunnel: crate::config::SplitTunnel::default(),
            prefer_fallback: false,
        }
    }
}

impl XrayOpts {
    pub fn tun_default() -> Self {
        Self::default()
    }
    pub fn socks(listen: &str) -> Self {
        let mut o = Self::default();
        o.inbound = InboundMode::Socks {
            listen: listen.to_string(),
        };
        o
    }
}

/// PublicInternetRoutes from PopTunnelConfig .cctor (46 CIDRs; excludes RFC1918/reserved).
/// FullTunnelRoutes from official LanRoutes .cctor (exact: single 0.0.0.0/0 entry).
pub const FULL_TUNNEL_ROUTES: [&str; 1] = ["0.0.0.0/0"];
/// Official LanRoutes.FirewallLanSubnets (exact IL .cctor).
pub const FIREWALL_LAN_SUBNETS: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
];

pub const PUBLIC_INTERNET_ROUTES: [&str; 46] = [
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/7",
    "11.0.0.0/8",
    "12.0.0.0/6",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/3",
    "96.0.0.0/4",
    "112.0.0.0/5",
    "120.0.0.0/6",
    "124.0.0.0/7",
    "126.0.0.0/8",
    "128.0.0.0/3",
    "160.0.0.0/5",
    "168.0.0.0/8",
    "169.0.0.0/9",
    "169.128.0.0/10",
    "169.192.0.0/11",
    "169.224.0.0/12",
    "169.240.0.0/13",
    "169.248.0.0/14",
    "169.252.0.0/15",
    "169.255.0.0/16",
    "170.0.0.0/7",
    "172.0.0.0/12",
    "172.32.0.0/11",
    "172.64.0.0/10",
    "172.128.0.0/9",
    "173.0.0.0/8",
    "174.0.0.0/7",
    "176.0.0.0/4",
    "192.0.0.0/9",
    "192.128.0.0/11",
    "192.160.0.0/13",
    "192.169.0.0/16",
    "192.170.0.0/15",
    "192.172.0.0/14",
    "192.176.0.0/12",
    "192.192.0.0/10",
    "193.0.0.0/8",
    "194.0.0.0/7",
    "196.0.0.0/6",
    "200.0.0.0/5",
    "208.0.0.0/4",
];

/// Official allow_lan routing semantics (spec-config-full §8.2): allowLan=true routes only
/// public internet CIDRs into TUN (LAN bypasses VPN), allowLan=false routes full 0.0.0.0/0.
pub fn routing_table_routes(allow_lan: bool) -> Vec<String> {
    if allow_lan {
        PUBLIC_INTERNET_ROUTES
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        FULL_TUNNEL_ROUTES.iter().map(|s| s.to_string()).collect()
    }
}

fn build_inbound(opts: &XrayOpts) -> Value {
    match &opts.inbound {
        InboundMode::Tun { name } => {
            let dc = crate::config::resolve_doh_config(&opts.doh_primary, &opts.doh_secondary);
            json!({
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "name": name,
                    "mtu": opts.mtu.max(576),
                    "gateway": ["198.18.0.1/15"],
                    "dns": [dc.ip1, dc.ip2],
                    "autoSystemRoutingTable": routing_table_routes(opts.allow_lan),
                    "autoOutboundsInterface": "auto"
                }
            })
        }
        InboundMode::Socks { listen } => {
            let (host, port) = match listen.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(1080)),
                None => (listen.clone(), 1080u16),
            };
            json!({
                "tag": "socks-in",
                "protocol": "socks",
                "listen": host,
                "port": port,
                "settings": {"auth": "noauth", "udp": true}
            })
        }
    }
}

fn policy_value() -> Value {
    json!({
        "levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
        "system": {
            "statsInboundUplink": true,
            "statsInboundDownlink": true,
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    })
}

fn dns_servers(opts: &XrayOpts) -> Vec<Value> {
    let dc = crate::config::resolve_doh_config(&opts.doh_primary, &opts.doh_secondary);
    let mut out: Vec<Value> = dc
        .servers
        .iter()
        .map(|u| json!({"address": u, "domains": ["geosite:geolocation-!cn"]}))
        .collect();
    out.push(json!("localhost"));
    out
}

fn split_rule_domain(entry: &str) -> String {
    let t = entry.trim();
    if t.contains(':') {
        t.to_string()
    } else {
        format!("domain:{}", t)
    }
}

/// Split tunneling rules generated as xray field rules (Linux equivalent of per-app/IP split
/// tunneling): exclude -> listed CIDR/domains go `direct`; include -> listed go `proxy` and the
/// default catch-all goes `direct`.
pub fn split_tunnel_rules(tag: &str, split: &crate::config::SplitTunnel) -> (Vec<Value>, Option<&'static str>) {
    if !split.enabled {
        return (Vec::new(), None);
    }
    let mode = split.effective_mode();
    let target = if mode == "include" { "proxy" } else { "direct" };
    let mut rules = Vec::new();
    for cidr in split.cidrs.iter().filter(|c| !c.trim().is_empty()) {
        rules.push(json!({
            "type": "field", "inboundTag": [tag], "ip": [cidr.trim()], "outboundTag": target
        }));
    }
    let domains: Vec<String> = split
        .domains
        .iter()
        .filter(|d| !d.trim().is_empty())
        .map(|d| split_rule_domain(d))
        .collect();
    if !domains.is_empty() {
        rules.push(json!({
            "type": "field", "inboundTag": [tag], "domain": domains, "outboundTag": target
        }));
    }
    let default_tag = if mode == "include" { Some("direct") } else { None };
    (rules, default_tag)
}

pub fn base_rules_with_split(tag: &str, allow_lan: bool, split: &crate::config::SplitTunnel) -> Vec<Value> {
    let mut rules = Vec::new();
    if allow_lan {
        rules.push(json!({
            "type": "field",
            "inboundTag": [tag],
            "ip": FIREWALL_LAN_SUBNETS,
            "outboundTag": "direct"
        }));
    }
    rules.push(json!({
        "type": "field", "inboundTag": [tag], "ip": ["::/0"], "outboundTag": "block"
    }));
    rules.push(json!({
        "type": "field", "inboundTag": [tag], "network": "udp", "port": "443", "outboundTag": "block"
    }));
    rules.push(json!({
        "type": "field", "inboundTag": [tag], "port": "53", "network": "udp,tcp", "outboundTag": "dns-out"
    }));
    let (split_rules, default_tag) = split_tunnel_rules(tag, split);
    for r in split_rules {
        rules.push(r);
    }
    rules.push(json!({
        "type": "field", "inboundTag": [tag], "outboundTag": default_tag.unwrap_or("proxy")
    }));
    rules
}

fn base_rules(tag: &str, allow_lan: bool) -> Vec<Value> {
    base_rules_with_split(tag, allow_lan, &crate::config::SplitTunnel::default())
}

// ---------------------------------------------------------------------------
// Effective server parameters → outbound
// ---------------------------------------------------------------------------

pub struct Effective {
    pub scheme: String, // vless | vmess | ss
    pub network: String,
    pub security: String, // none | tls | reality
    pub tls: bool,
}

pub fn effective_protocol(spec: &ServerSpec) -> Result<Effective> {
    let wire = spec.protocol.trim().to_lowercase();
    let (scheme, def_net, def_sec) = match wire.as_str() {
        "vless_reality" => ("vless", "tcp", "reality"),
        "vless_grpc" => ("vless", "grpc", "tls"),
        "vmess_tls" => ("vmess", "tcp", "tls"),
        "shadowsocks_alt" | "shadowsocks" | "ss" => ("ss", "tcp", "none"),
        "vless" => ("vless", "tcp", "none"),
        "vmess" => ("vmess", "tcp", "none"),
        "" => ("vless", "tcp", "none"),
        other => bail!("buildXrayConfig: unsupported protocol {other}"),
    };
    let network = match spec.network.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => normalize_network(n),
        None => def_net.to_string(),
    };
    let security = match spec.security.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_lowercase(),
        None => def_sec.to_string(),
    };
    let tls = security == "tls" || security == "reality";
    Ok(Effective {
        scheme: scheme.to_string(),
        network,
        security,
        tls,
    })
}

pub fn build_outbound(spec: &ServerSpec) -> Result<Value> {
    if spec.host.trim().is_empty() {
        bail!("server host is empty");
    }
    if spec.port == 0 {
        bail!("server port is 0");
    }
    let eff = effective_protocol(spec)?;
    let uuid = spec.effective_uuid().unwrap_or_default();

    // settings
    let settings = if eff.scheme == "ss" {
        let method = spec
            .method
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "aes-256-gcm".to_string());
        let password = spec
            .password
            .clone()
            .or_else(|| spec.effective_uuid())
            .unwrap_or_default();
        json!({
            "servers": [{
                "address": spec.host,
                "port": spec.port,
                "method": method,
                "password": password
            }]
        })
    } else if eff.scheme == "vmess" {
        json!({
            "vnext": [{
                "address": spec.host,
                "port": spec.port,
                "users": [{
                    "id": uuid,
                    "alterId": spec.alter_id.unwrap_or(0),
                    "security": "auto"
                }]
            }]
        })
    } else {
        // vless
        let mut user = Map::new();
        user.insert("id".into(), json!(uuid));
        user.insert(
            "encryption".into(),
            json!(spec
                .encryption
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "none".to_string())),
        );
        if let Some(flow) = spec.flow.as_ref().filter(|s| !s.trim().is_empty()) {
            user.insert("flow".into(), json!(flow));
        }
        json!({
            "vnext": [{
                "address": spec.host,
                "port": spec.port,
                "users": [Value::Object(user)]
            }]
        })
    };

    let mut outbound = Map::new();
    outbound.insert("tag".into(), json!("proxy"));
    outbound.insert(
        "protocol".into(),
        json!(if eff.scheme == "ss" {
            "shadowsocks"
        } else {
            eff.scheme.as_str()
        }),
    );
    outbound.insert("settings".into(), settings);

    if eff.scheme != "ss" {
        let mut stream = Map::new();
        stream.insert("network".into(), json!(eff.network));
        stream.insert("security".into(), json!(eff.security));
        match eff.security.as_str() {
            "reality" => {
                let sni = spec
                    .sni
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| spec.host.clone());
                let fp = spec
                    .fingerprint
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "chrome".to_string());
                stream.insert(
                    "realitySettings".into(),
                    json!({
                        "serverName": sni,
                        "fingerprint": fp,
                        "publicKey": spec.pbk.clone().unwrap_or_default(),
                        "shortId": spec.short_id.clone().unwrap_or_default(),
                        "spiderX": spec.spider_x.clone().unwrap_or_default()
                    }),
                );
            }
            "tls" => {
                let sni = spec
                    .sni
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| spec.host.clone());
                let fp = spec
                    .fingerprint
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "chrome".to_string());
                stream.insert(
                    "tlsSettings".into(),
                    json!({"serverName": sni, "allowInsecure": false, "fingerprint": fp}),
                );
            }
            _ => {}
        }
        let net = eff.network.to_lowercase();
        if net == "ws" {
            let path = spec
                .path
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let hosthdr = spec
                .host_header
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| spec.host.clone());
            stream.insert(
                "wsSettings".into(),
                json!({"path": path, "headers": {"Host": hosthdr}}),
            );
        } else if net == "grpc" {
            let sn = spec
                .service_name
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "grpc".to_string());
            stream.insert("grpcSettings".into(), json!({"serviceName": sn}));
        } else if net == "xhttp" {
            let path = spec
                .path
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let mut xs = Map::new();
            xs.insert("path".into(), json!(path));
            if let Some(h) = spec
                .host_header
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    spec.sni
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                })
            {
                xs.insert("host".into(), json!(h));
            }
            if let Some(m) = spec.mode.clone().filter(|s| !s.trim().is_empty()) {
                xs.insert("mode".into(), json!(m));
            }
            stream.insert("xhttpSettings".into(), Value::Object(xs));
        } else if net == "httpupgrade" {
            let path = spec
                .path
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let hosthdr = spec
                .host_header
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| spec.host.clone());
            stream.insert(
                "httpupgradeSettings".into(),
                json!({"path": path, "host": hosthdr}),
            );
        }
        outbound.insert("streamSettings".into(), Value::Object(stream));
    }

    Ok(Value::Object(outbound))
}

// ---------------------------------------------------------------------------
// Full config from a parsed server/link (RenderParsedLink shape)
// ---------------------------------------------------------------------------

pub fn build_config_from_server(spec: &ServerSpec, opts: &XrayOpts) -> Result<Value> {
    let proxy = build_outbound(spec)?;
    let tag = opts.inbound.tag();
    let mut root = Map::new();
    root.insert("log".into(), json!({"loglevel": opts.loglevel}));
    root.insert("policy".into(), policy_value());
    root.insert("stats".into(), json!({}));
    root.insert("inbounds".into(), json!([build_inbound(opts)]));
    root.insert(
        "outbounds".into(),
        json!([
            proxy,
            {"tag": "dns-out", "protocol": "dns", "settings": {"nonIPQuery": "drop"}},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"}
        ]),
    );
    root.insert(
        "dns".into(),
        json!({"queryStrategy": "UseIPv4", "servers": dns_servers(opts)}),
    );
    root.insert(
        "routing".into(),
        json!({"domainStrategy": "AsIs", "rules": base_rules_with_split(tag, opts.allow_lan, &opts.split_tunnel)}),
    );
    if let Some(port) = opts.stats_api_port.filter(|p| *p > 0) {
        root.insert(
            "api".into(),
            json!({"tag": "api", "listen": format!("127.0.0.1:{}", port), "services": ["StatsService"]}),
        );
    }
    Ok(Value::Object(root))
}

// ---------------------------------------------------------------------------
// NormalizeRawConfig (raw xray JSON from API config/resolve)
// ---------------------------------------------------------------------------

fn has_rule(rules: &[Value], pred: impl Fn(&Value) -> bool) -> bool {
    rules.iter().any(pred)
}

pub fn normalize_raw_config(raw: &Value, opts: &XrayOpts) -> Result<Value> {
    let mut root = raw
        .as_object()
        .ok_or_else(|| anyhow!("Unsupported static config shape."))?
        .clone();

    // outbounds: reject trojan, rename primary outbound tag to "proxy", ensure aux ones exist.
    let mut outbounds = root
        .get("outbounds")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    for ob in outbounds.iter() {
        let proto = ob
            .get("protocol")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_lowercase();
        if proto == "trojan" {
            bail!("Trojan protocol is strictly rejected.");
        }
    }
    // preferFallback swap (spec §8.4 NormalizeRawConfig): if an outbound is tagged `fallback`
    // and preferFallback=true, clone it, tag clone `proxy`, remove the original, and place the
    // clone in the `proxy` slot (or insert at index 0 when no proxy outbound exists).
    if opts.prefer_fallback {
        if let Some(fi) = outbounds
            .iter()
            .position(|o| o.get("tag").and_then(|x| x.as_str()) == Some("fallback"))
        {
            let mut clone = outbounds.remove(fi);
            if let Some(obj) = clone.as_object_mut() {
                obj.insert("tag".to_string(), json!("proxy"));
            }
            if let Some(pi) = outbounds
                .iter()
                .position(|o| o.get("tag").and_then(|x| x.as_str()) == Some("proxy"))
            {
                outbounds[pi] = clone;
            } else {
                outbounds.insert(0, clone);
            }
        }
    }
    // ensure dns-out/direct/block exist
    let has_tag = |arr: &Vec<Value>, t: &str| {
        arr.iter().any(|o| o.get("tag").and_then(|x| x.as_str()) == Some(t))
    };
    if !has_tag(&outbounds, "dns-out") {
        outbounds.push(json!({"tag": "dns-out", "protocol": "dns", "settings": {"nonIPQuery": "drop"}}));
    } else {
        for o in outbounds.iter_mut() {
            if o.get("tag").and_then(|x| x.as_str()) == Some("dns-out") {
                if let Some(obj) = o.as_object_mut() {
                    let s = obj.entry("settings").or_insert_with(|| json!({}));
                    if let Some(so) = s.as_object_mut() {
                        so.insert("nonIPQuery".into(), json!("drop"));
                    }
                }
            }
        }
    }
    if !has_tag(&outbounds, "direct") {
        outbounds.push(json!({"tag": "direct", "protocol": "freedom"}));
    }
    if !has_tag(&outbounds, "block") {
        outbounds.push(json!({"tag": "block", "protocol": "blackhole"}));
    }
    // primary outbound: first non-aux outbound -> tag "proxy"
    let aux = ["dns-out", "direct", "block"];
    let primary_idx = outbounds.iter().position(|o| {
        let t = o.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        !aux.contains(&t)
    });
    if let Some(i) = primary_idx {
        if let Some(obj) = outbounds[i].as_object_mut() {
            let cur = obj.get("tag").and_then(|x| x.as_str()).unwrap_or("");
            if cur.is_empty() || cur == "proxy" || cur == "fallback" {
                obj.insert("tag".into(), json!("proxy"));
            }
        }
    }
    root.insert("outbounds".into(), Value::Array(outbounds));

    // inbounds
    let mut inbounds = root
        .get("inbounds")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let ours = build_inbound(opts);
    match &opts.inbound {
        InboundMode::Socks { .. } => {
            inbounds = vec![ours];
        }
        InboundMode::Tun { .. } => {
            let mut replaced = false;
            for ib in inbounds.iter_mut() {
                if ib.get("protocol").and_then(|x| x.as_str()) == Some("tun") {
                    *ib = ours.clone();
                    replaced = true;
                    break;
                }
            }
            if !replaced {
                inbounds.insert(0, ours.clone());
            }
        }
    }
    root.insert("inbounds".into(), Value::Array(inbounds));

    // log / stats / policy
    root.entry("log").or_insert_with(|| json!({"loglevel": opts.loglevel}));
    root.insert("stats".into(), json!({}));
    root.insert("policy".into(), policy_value());

    // dns: keep existing custom servers, append only missing marker DoH servers (spec §8.4)
    let marker_servers = dns_servers(opts);
    match root.get("dns").cloned() {
        Some(Value::Object(mut existing)) => {
            let mut servers = existing
                .get("servers")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            for ms in marker_servers {
                let present = servers.iter().any(|s| {
                    s == &ms
                        || (s.is_object()
                            && s.get("address").and_then(|x| x.as_str())
                                == ms.as_str())
                });
                if !present {
                    servers.push(ms);
                }
            }
            existing.insert("servers".into(), Value::Array(servers));
            existing
                .entry("queryStrategy".to_string())
                .or_insert_with(|| json!("UseIPv4"));
            root.insert("dns".into(), Value::Object(existing));
        }
        _ => {
            root.insert(
                "dns".into(),
                json!({"queryStrategy": "UseIPv4", "servers": marker_servers}),
            );
        }
    }

    // routing
    let tag = opts.inbound.tag();
    let mut routing = root
        .get("routing")
        .and_then(|x| x.as_object())
        .cloned()
        .unwrap_or_default();
    routing.insert("domainStrategy".into(), json!("AsIs"));
    let mut rules = routing
        .get("rules")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    // ensure rule matching our inbound tag first
    let has_dns53 = has_rule(&rules, |r| {
        r.get("outboundTag").and_then(|x| x.as_str()) == Some("dns-out")
            && r.get("port").and_then(|x| x.as_str()) == Some("53")
    });
    let has_udp443 = has_rule(&rules, |r| {
        r.get("network").and_then(|x| x.as_str()) == Some("udp")
            && r.get("port").and_then(|x| x.as_str()) == Some("443")
            && r.get("outboundTag").and_then(|x| x.as_str()) == Some("block")
    });
    let has_v6block = has_rule(&rules, |r| {
        r.get("outboundTag").and_then(|x| x.as_str()) == Some("block")
            && r.get("ip")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().any(|i| i.as_str() == Some("::/0")))
            .unwrap_or(false)
    });
    let has_proxy_rule = has_rule(&rules, |r| {
        r.get("inboundTag")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().any(|i| i.as_str() == Some(tag)))
            .unwrap_or(false)
            && r.get("outboundTag").and_then(|x| x.as_str()) == Some("proxy")
            && r.get("port").is_none()
            && r.get("ip").is_none()
            && r.get("network").is_none()
    });
    if !has_dns53 {
        rules.push(json!({"type": "field", "inboundTag": [tag], "port": "53", "network": "udp,tcp", "outboundTag": "dns-out"}));
    }
    if !has_udp443 {
        rules.push(json!({"type": "field", "inboundTag": [tag], "network": "udp", "port": "443", "outboundTag": "block"}));
    }
    if !has_v6block {
        rules.push(json!({"type": "field", "inboundTag": [tag], "ip": ["::/0"], "outboundTag": "block"}));
    }
    if !has_proxy_rule {
        rules.push(json!({"type": "field", "inboundTag": [tag], "outboundTag": "proxy"}));
    }
    // Split tunneling (Linux extension): inject rules before the catch-all proxy rule; in
    // include mode the catch-all flips to direct so only listed destinations use the VPN.
    if opts.split_tunnel.enabled {
        let (split_rules, default_tag) = split_tunnel_rules(tag, &opts.split_tunnel);
        let insert_at = rules
            .iter()
            .position(|r| {
                r.get("inboundTag")
                    .and_then(|x| x.as_array())
                    .map(|a| a.iter().any(|i| i.as_str() == Some(tag)))
                    .unwrap_or(false)
                    && r.get("outboundTag").and_then(|x| x.as_str()) == Some("proxy")
                    && r.get("port").is_none()
                    && r.get("ip").is_none()
                    && r.get("domain").is_none()
                    && r.get("network").is_none()
            })
            .unwrap_or(rules.len());
        for (i, sr) in split_rules.into_iter().enumerate() {
            rules.insert(insert_at + i, sr);
        }
        if let Some(def) = default_tag {
            let proxy_idx = rules.iter().position(|r| {
                r.get("inboundTag")
                    .and_then(|x| x.as_array())
                    .map(|a| a.iter().any(|i| i.as_str() == Some(tag)))
                    .unwrap_or(false)
                    && r.get("outboundTag").and_then(|x| x.as_str()) == Some("proxy")
                    && r.get("port").is_none()
                    && r.get("ip").is_none()
                    && r.get("domain").is_none()
                    && r.get("network").is_none()
            });
            if let Some(idx) = proxy_idx {
                if let Some(obj) = rules[idx].as_object_mut() {
                    obj.insert("outboundTag".into(), json!(def));
                }
            }
        }
    }
    routing.insert("rules".into(), Value::Array(rules));
    root.insert("routing".into(), Value::Object(routing));

    if let Some(port) = opts.stats_api_port.filter(|p| *p > 0) {
        root.insert(
            "api".into(),
            json!({"tag": "api", "listen": format!("127.0.0.1:{}", port), "services": ["StatsService"]}),
        );
    }
    Ok(Value::Object(root))
}

/// High level: render any API config string (share link, URL list, or xray JSON) into a config.
pub fn render_config(raw: &str, opts: &XrayOpts) -> Result<Value> {
    let t = raw.trim();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).context("parse raw xray JSON config")?;
        // Raw config may itself be a nested server config shape with `config` / `static_config`.
        if v.get("outbounds").is_none() && v.get("inbounds").is_none() {
            match v.get("config").or_else(|| v.get("static_config")) {
                Some(Value::String(inner)) if !inner.trim().is_empty() => {
                    return render_config(inner, opts);
                }
                Some(Value::Object(o)) => {
                    let mut inner = o.clone();
                    // tolerate wrapper key nested as string inside object too
                    if inner.get("outbounds").is_none() && inner.get("inbounds").is_none() {
                        if let Some(txt) = inner
                            .get("config")
                            .or_else(|| inner.get("static_config"))
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.trim().is_empty())
                        {
                            return render_config(txt, opts);
                        }
                    }
                    return normalize_raw_config(&Value::Object(inner), opts);
                }
                _ => {}
            }
        }
        return normalize_raw_config(&v, opts);
    }
    // possibly a newline-separated subscription list; take first non-empty line
    let first = t
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| anyhow!("empty config string"))?;
    let spec = ServerSpec::from_share_link(first)?;
    build_config_from_server(&spec, opts)
}

/// Synthetic server DTO used by `--dry-run` (offline demo / tests).
pub fn synthetic_server(wire: &str) -> ServerSpec {
    match wire {
        "vless_grpc" => ServerSpec {
            protocol: "vless_grpc".into(),
            host: "grpc.example.popvpn.app".into(),
            port: 443,
            uuid: Some("9f8e7d6c-5b4a-3210-fedc-ba9876543210".into()),
            sni: Some("grpc.example.popvpn.app".into()),
            service_name: Some("grpc".into()),
            fingerprint: Some("chrome".into()),
            ..Default::default()
        },
        "vmess_tls" => ServerSpec {
            protocol: "vmess_tls".into(),
            host: "nova.example.popvpn.app".into(),
            port: 443,
            uuid: Some("9f8e7d6c-5b4a-3210-fedc-ba9876543210".into()),
            sni: Some("nova.example.popvpn.app".into()),
            path: Some("/vm".into()),
            host_header: Some("nova.example.popvpn.app".into()),
            network: Some("ws".into()),
            fingerprint: Some("chrome".into()),
            ..Default::default()
        },
        "shadowsocks_alt" => ServerSpec {
            protocol: "shadowsocks_alt".into(),
            host: "pulse.example.popvpn.app".into(),
            port: 8388,
            method: Some("aes-256-gcm".into()),
            password: Some("synthetic-ss-password".into()),
            ..Default::default()
        },
        "vless" => ServerSpec {
            protocol: "vless".into(),
            host: "edge.example.popvpn.app".into(),
            port: 443,
            uuid: Some("9f8e7d6c-5b4a-3210-fedc-ba9876543210".into()),
            sni: Some("edge.example.popvpn.app".into()),
            network: Some("xhttp".into()),
            security: Some("tls".into()),
            path: Some("/api/v1/xhttp".into()),
            host_header: Some("edge.example.popvpn.app".into()),
            fingerprint: Some("chrome".into()),
            ..Default::default()
        },
        _ => ServerSpec {
            protocol: "vless_reality".into(),
            host: "apex.example.popvpn.app".into(),
            port: 443,
            uuid: Some("9f8e7d6c-5b4a-3210-fedc-ba9876543210".into()),
            sni: Some("www.cloudflare.com".into()),
            pbk: Some("A".repeat(43)),
            short_id: Some("0123abcd".into()),
            spider_x: Some("/".into()),
            fingerprint: Some("chrome".into()),
            flow: Some("xtls-rprx-vision".into()),
            network: Some("tcp".into()),
            ..Default::default()
        },
    }
}

pub fn wire_name_valid(wire: &str) -> bool {
    matches!(
        wire,
        "vless_reality"
            | "vless_grpc"
            | "vmess_tls"
            | "shadowsocks_alt"
            | "vless"
            | "vmess"
            | "shadowsocks"
            | "ss"
    )
}

pub fn display_label(wire: &str) -> &'static str {
    match wire {
        "vless_reality" => "Apex Reality",
        "vless_grpc" => "Apex Stream",
        "vmess_tls" => "Nova TLS",
        "shadowsocks_alt" => "Pulse Stealth",
        "vless" => "Apex",
        "vmess" => "Nova",
        "shadowsocks" | "ss" => "Pulse",
        _ => "Unknown",
    }
}

/// Keep escape_data_string referenced (used for URL building elsewhere).
pub fn url_escape(s: &str) -> String {
    escape_data_string(s)
}

// ---------------------------------------------------------------------------
// Endpoint extraction for a specific outbound tag (DPI preflight / fallback swap)
// ---------------------------------------------------------------------------

/// Extract (address, port) from an xray config outbound with the given tag.
/// Handles vnext/servers shapes (vless/vmess/shadowsocks) and address strings; port
/// defaults to 443 when absent/<=0. `tag == "*proxy*"` matches tag `proxy` or the
/// first non-aux outbound.
pub fn outbound_endpoint(cfg: &serde_json::Value, tag: &str) -> Option<(String, u16)> {
    let outbounds = cfg.get("outbounds").and_then(|x| x.as_array())?;
    let aux = ["dns-out", "direct", "block"];
    let ob = if tag == "*proxy*" {
        outbounds
            .iter()
            .find(|o| o.get("tag").and_then(|x| x.as_str()) == Some("proxy"))
            .or_else(|| {
                outbounds.iter().find(|o| {
                    let t = o.get("tag").and_then(|x| x.as_str()).unwrap_or("");
                    !aux.contains(&t)
                })
            })?
    } else {
        outbounds
            .iter()
            .find(|o| o.get("tag").and_then(|x| x.as_str()) == Some(tag))?
    };
    let settings = ob.get("settings")?;
    let mut addr: Option<String> = None;
    let mut port: Option<u16> = None;
    for key in ["vnext", "servers"] {
        if let Some(arr) = settings.get(key).and_then(|x| x.as_array()) {
            if let Some(first) = arr.first() {
                if let Some(a) = first.get("address").and_then(|x| x.as_str()) {
                    if !a.trim().is_empty() {
                        addr = Some(a.trim().to_string());
                    }
                }
                port = first
                    .get("port")
                    .and_then(|p| {
                        p.as_u64()
                            .map(|v| v as u16)
                            .or_else(|| p.as_str().and_then(|s| s.parse::<u16>().ok()))
                    })
                    .or(port);
            }
        }
    }
    if addr.is_none() {
        if let Some(a) = settings
            .get("address")
            .or_else(|| settings.get("host"))
            .and_then(|x| x.as_str())
        {
            if !a.trim().is_empty() {
                addr = Some(a.trim().to_string());
            }
        }
    }
    if addr.is_none() {
        if let Some(a) = ob.get("server").and_then(|x| x.as_str()) {
            if !a.trim().is_empty() {
                addr = Some(a.trim().to_string());
            }
        }
    }
    let addr = addr?;
    let port = port.filter(|p| *p > 0).unwrap_or(443);
    Some((addr, port))
}

/// TLS SNI for an outbound (reality/tls streamSettings.serverName) or None.
pub fn outbound_sni(cfg: &serde_json::Value, tag: &str) -> Option<String> {
    let outbounds = cfg.get("outbounds").and_then(|x| x.as_array())?;
    let ob = if tag == "*proxy*" {
        outbounds
            .iter()
            .find(|o| o.get("tag").and_then(|x| x.as_str()) == Some("proxy"))
            .or_else(|| outbounds.first())?
    } else {
        outbounds
            .iter()
            .find(|o| o.get("tag").and_then(|x| x.as_str()) == Some(tag))?
    };
    let ss = ob.get("streamSettings")?;
    for k in ["realitySettings", "tlsSettings"] {
        if let Some(s) = ss.get(k).and_then(|x| x.get("serverName")).and_then(|x| x.as_str()) {
            if !s.trim().is_empty() {
                return Some(s.trim().to_string());
            }
        }
    }
    None
}

/// True when the config contains an outbound tagged `fallback`.
pub fn has_fallback_outbound(cfg: &serde_json::Value) -> bool {
    cfg.get("outbounds")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().any(|o| o.get("tag").and_then(|x| x.as_str()) == Some("fallback")))
        .unwrap_or(false)
}
