use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::config::AppConfig;
use crate::core::models::HostKeyRule;
use crate::core::policy::wildcard_match;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerTargetContext {
    pub remote_endpoints: Vec<SocketAddr>,
    pub cli_host: Option<String>,
    pub cli_port: Option<u16>,
    pub ambiguous_multi_ip: bool,
}

impl PeerTargetContext {
    pub fn has_usable_target(&self) -> bool {
        let has_tcp = !self.ambiguous_multi_ip && !self.remote_endpoints.is_empty();
        let has_cli = self
            .cli_host
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty());
        has_tcp || has_cli
    }

    pub fn from_manual_query(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::default();
        }

        let host_part = trimmed
            .rsplit_once('@')
            .map(|(_, rhs)| rhs)
            .unwrap_or(trimmed);

        if let Ok(sock) = host_part.parse::<SocketAddr>() {
            let ip = normalize_ip(sock.ip());
            return Self {
                remote_endpoints: vec![SocketAddr::new(ip, sock.port())],
                cli_host: Some(ip.to_string()),
                cli_port: Some(sock.port()),
                ambiguous_multi_ip: false,
            };
        }

        let stripped_brackets = host_part
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_part);

        if let Ok(ip) = stripped_brackets.parse::<IpAddr>() {
            let ip = normalize_ip(ip);
            return Self {
                remote_endpoints: vec![SocketAddr::new(ip, 22)],
                cli_host: Some(ip.to_string()),
                cli_port: None,
                ambiguous_multi_ip: false,
            };
        }

        if let Some((h, port)) = split_host_port(host_part) {
            return Self {
                remote_endpoints: Vec::new(),
                cli_host: Some(h.to_string()),
                cli_port: Some(port),
                ambiguous_multi_ip: false,
            };
        }

        Self {
            remote_endpoints: Vec::new(),
            cli_host: Some(host_part.to_string()),
            cli_port: None,
            ambiguous_multi_ip: false,
        }
    }

    pub fn format_target_display(&self, user: Option<&str>) -> Option<String> {
        let tcp = if !self.ambiguous_multi_ip {
            self.remote_endpoints.first().copied()
        } else {
            None
        };
        let cli_host = self
            .cli_host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty());

        let base = match (tcp, cli_host) {
            (Some(ep), Some(host)) => {
                let ip = normalize_ip(ep.ip());
                let ip_str = format_ip_with_optional_port(ip, ep.port());
                if host.eq_ignore_ascii_case(&ip.to_string()) {
                    ip_str
                } else {
                    format!("{ip_str} ({host})")
                }
            }
            (Some(ep), None) => format_ip_with_optional_port(normalize_ip(ep.ip()), ep.port()),
            (None, Some(host)) => match self.cli_port {
                Some(port) if port != 22 => format!("{host}:{port}"),
                _ => host.to_string(),
            },
            (None, None) => return None,
        };

        Some(match user.map(str::trim).filter(|u| !u.is_empty()) {
            Some(u) => format!("{u}@{base}"),
            None => base,
        })
    }
}

fn format_ip_with_optional_port(ip: IpAddr, port: u16) -> String {
    if port == 22 {
        ip.to_string()
    } else {
        match ip {
            IpAddr::V4(v4) => format!("{v4}:{port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        }
    }
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchSpecificity {
    Wildcard,
    ExactHost,
    ExactHostPort,
    Cidr(u8),
    ExactIp,
    ExactIpPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedPattern {
    ExactIpPort(IpAddr, u16),
    ExactIp(IpAddr),
    CidrV4 { network: u32, prefix_len: u8 },
    CidrV6 { network: u128, prefix_len: u8 },
    ExactHostPort(String, u16),
    ExactHost(String),
    Wildcard(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteResolutionKind {
    DisabledAll,
    NoTargetAll,
    Matched,
    FallbackAll,
    FallbackUnboundOnly,
}

#[derive(Debug, Clone)]
pub struct RouteResolution<'a, T> {
    pub kind: RouteResolutionKind,
    pub keys: Vec<&'a T>,
    pub matched_rules: Vec<&'a HostKeyRule>,
}

pub fn select_keys_for_target<'a, T, F>(
    config: &'a AppConfig,
    keys: &'a [T],
    get_fingerprint: F,
    target: &PeerTargetContext,
) -> RouteResolution<'a, T>
where
    F: Fn(&T) -> &str,
{
    if !config.host_routing_enabled {
        return RouteResolution {
            kind: RouteResolutionKind::DisabledAll,
            keys: keys.iter().collect(),
            matched_rules: Vec::new(),
        };
    }

    if !target.has_usable_target() {
        return RouteResolution {
            kind: RouteResolutionKind::NoTargetAll,
            keys: keys.iter().collect(),
            matched_rules: Vec::new(),
        };
    }

    let mut best_tier: Option<MatchSpecificity> = None;
    let mut matched_rules: Vec<&'a HostKeyRule> = Vec::new();

    for rule in &config.host_routes {
        if !rule.enabled {
            continue;
        }
        if let Some(spec) = match_rule_specificity(rule, target) {
            match best_tier {
                None => {
                    best_tier = Some(spec);
                    matched_rules.push(rule);
                }
                Some(current) if spec > current => {
                    best_tier = Some(spec);
                    matched_rules.clear();
                    matched_rules.push(rule);
                }
                Some(current) if spec == current => {
                    matched_rules.push(rule);
                }
                Some(_) => {}
            }
        }
    }

    if !matched_rules.is_empty() {
        let mut selected: Vec<&'a T> = Vec::new();
        let mut seen_fps: HashSet<&str> = HashSet::new();

        for rule in &matched_rules {
            let fp = rule.key_fingerprint.trim();
            if fp.is_empty() || !seen_fps.insert(fp) {
                continue;
            }
            if let Some(key) = keys.iter().find(|k| get_fingerprint(k) == fp) {
                selected.push(key);
            }
        }

        return RouteResolution {
            kind: RouteResolutionKind::Matched,
            keys: selected,
            matched_rules,
        };
    }

    if config.route_exclude_bound_keys_on_fallback {
        let bound_fps: HashSet<&str> = config
            .host_routes
            .iter()
            .filter(|r| r.enabled && !r.host_pattern.trim().is_empty())
            .map(|r| r.key_fingerprint.trim())
            .filter(|fp| !fp.is_empty())
            .collect();

        let filtered = keys
            .iter()
            .filter(|k| !bound_fps.contains(get_fingerprint(k)))
            .collect();

        return RouteResolution {
            kind: RouteResolutionKind::FallbackUnboundOnly,
            keys: filtered,
            matched_rules: Vec::new(),
        };
    }

    RouteResolution {
        kind: RouteResolutionKind::FallbackAll,
        keys: keys.iter().collect(),
        matched_rules: Vec::new(),
    }
}

pub fn route_count_for_key(config: &AppConfig, fingerprint: &str) -> usize {
    config
        .host_routes
        .iter()
        .filter(|r| r.enabled && r.key_fingerprint == fingerprint)
        .count()
}

fn match_rule_specificity(
    rule: &HostKeyRule,
    target: &PeerTargetContext,
) -> Option<MatchSpecificity> {
    let mut best: Option<MatchSpecificity> = None;
    for token in split_pattern_tokens(&rule.host_pattern) {
        let Some(parsed) = parse_single_pattern(token) else {
            continue;
        };
        if let Some(spec) = match_parsed_pattern(&parsed, target) {
            best = Some(match best {
                Some(prev) => prev.max(spec),
                None => spec,
            });
        }
    }
    best
}

fn split_pattern_tokens(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn split_host_port(token: &str) -> Option<(&str, u16)> {
    let (host, port_str) = token.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((host, port))
}

fn parse_single_pattern(token: &str) -> Option<ParsedPattern> {
    let t = token.trim();
    if t.is_empty() {
        return None;
    }

    if let Some((addr_str, prefix_str)) = t.split_once('/') {
        let clean_addr = addr_str
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(addr_str);
        if let Ok(prefix_len) = prefix_str.parse::<u8>() {
            if let Ok(v4) = clean_addr.parse::<Ipv4Addr>()
                && prefix_len <= 32
            {
                let mask = ipv4_mask(prefix_len);
                let network = u32::from(v4) & mask;
                return Some(ParsedPattern::CidrV4 {
                    network,
                    prefix_len,
                });
            }
            if let Ok(v6) = clean_addr.parse::<Ipv6Addr>()
                && prefix_len <= 128
            {
                let mask = ipv6_mask(prefix_len);
                let network = u128::from(v6) & mask;
                return Some(ParsedPattern::CidrV6 {
                    network,
                    prefix_len,
                });
            }
        }
    }

    if let Ok(sock) = t.parse::<SocketAddr>() {
        return Some(ParsedPattern::ExactIpPort(
            normalize_ip(sock.ip()),
            sock.port(),
        ));
    }

    let stripped = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(t);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return Some(ParsedPattern::ExactIp(normalize_ip(ip)));
    }

    if t.contains('*') {
        return Some(ParsedPattern::Wildcard(t.to_ascii_lowercase()));
    }

    if let Some((host, port)) = split_host_port(t) {
        return Some(ParsedPattern::ExactHostPort(
            host.to_ascii_lowercase(),
            port,
        ));
    }

    Some(ParsedPattern::ExactHost(t.to_ascii_lowercase()))
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

fn match_parsed_pattern(
    pattern: &ParsedPattern,
    target: &PeerTargetContext,
) -> Option<MatchSpecificity> {
    let tcp_endpoints: &[SocketAddr] = if target.ambiguous_multi_ip {
        &[]
    } else {
        &target.remote_endpoints
    };

    let cli_host = target
        .cli_host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty());
    let cli_ip = cli_host.and_then(|h| {
        let stripped = h
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(h);
        stripped.parse::<IpAddr>().ok().map(normalize_ip)
    });

    match pattern {
        ParsedPattern::ExactIpPort(pat_ip, pat_port) => {
            if tcp_endpoints
                .iter()
                .any(|ep| normalize_ip(ep.ip()) == *pat_ip && ep.port() == *pat_port)
            {
                return Some(MatchSpecificity::ExactIpPort);
            }
            if let Some(ip) = cli_ip
                && ip == *pat_ip
                && target.cli_port == Some(*pat_port)
            {
                return Some(MatchSpecificity::ExactIpPort);
            }
            None
        }
        ParsedPattern::ExactIp(pat_ip) => {
            if tcp_endpoints
                .iter()
                .any(|ep| normalize_ip(ep.ip()) == *pat_ip)
            {
                return Some(MatchSpecificity::ExactIp);
            }
            if cli_ip == Some(*pat_ip) {
                return Some(MatchSpecificity::ExactIp);
            }
            None
        }
        ParsedPattern::CidrV4 {
            network,
            prefix_len,
        } => {
            let mask = ipv4_mask(*prefix_len);
            let matches_ip = |ip: IpAddr| match normalize_ip(ip) {
                IpAddr::V4(v4) => (u32::from(v4) & mask) == *network,
                IpAddr::V6(_) => false,
            };
            if tcp_endpoints.iter().any(|ep| matches_ip(ep.ip()))
                || cli_ip.is_some_and(matches_ip)
            {
                Some(MatchSpecificity::Cidr(*prefix_len))
            } else {
                None
            }
        }
        ParsedPattern::CidrV6 {
            network,
            prefix_len,
        } => {
            let mask = ipv6_mask(*prefix_len);
            let matches_ip = |ip: IpAddr| match normalize_ip(ip) {
                IpAddr::V6(v6) => (u128::from(v6) & mask) == *network,
                IpAddr::V4(_) => false,
            };
            if tcp_endpoints.iter().any(|ep| matches_ip(ep.ip()))
                || cli_ip.is_some_and(matches_ip)
            {
                Some(MatchSpecificity::Cidr(*prefix_len))
            } else {
                None
            }
        }
        ParsedPattern::ExactHostPort(pat_host, pat_port) => {
            let host = cli_host?;
            if !host.eq_ignore_ascii_case(pat_host) {
                return None;
            }
            let port_matches = target.cli_port == Some(*pat_port)
                || tcp_endpoints.iter().any(|ep| ep.port() == *pat_port);
            if port_matches {
                Some(MatchSpecificity::ExactHostPort)
            } else {
                None
            }
        }
        ParsedPattern::ExactHost(pat_host) => {
            let host = cli_host?;
            if host.eq_ignore_ascii_case(pat_host) {
                Some(MatchSpecificity::ExactHost)
            } else {
                None
            }
        }
        ParsedPattern::Wildcard(pat) => {
            for ep in tcp_endpoints {
                let ip = normalize_ip(ep.ip());
                let ip_str = ip.to_string();
                let ip_port = format!("{ip_str}:{}", ep.port());
                if wildcard_match(pat, &ip_str) || wildcard_match(pat, &ip_port) {
                    return Some(MatchSpecificity::Wildcard);
                }
            }
            if let Some(host) = cli_host {
                if wildcard_match(pat, host) {
                    return Some(MatchSpecificity::Wildcard);
                }
                if let Some(port) = target.cli_port {
                    let host_port = format!("{host}:{port}");
                    if wildcard_match(pat, &host_port) {
                        return Some(MatchSpecificity::Wildcard);
                    }
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    struct DummyKey {
        name: &'static str,
        fp: &'static str,
    }

    fn sample_keys() -> Vec<DummyKey> {
        vec![
            DummyKey {
                name: "VPS-Tokyo",
                fp: "SHA256:tokyo",
            },
            DummyKey {
                name: "VPS-US",
                fp: "SHA256:us",
            },
            DummyKey {
                name: "Corp-Subnet",
                fp: "SHA256:corp",
            },
            DummyKey {
                name: "General-GitHub",
                fp: "SHA256:general",
            },
        ]
    }

    fn rule(id: &str, pattern: &str, fp: &str, name: &str) -> HostKeyRule {
        HostKeyRule {
            id: id.to_string(),
            host_pattern: pattern.to_string(),
            key_fingerprint: fp.to_string(),
            key_name: name.to_string(),
            note: String::new(),
            enabled: true,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn exact_ip_and_port_specificity_beats_cidr_and_wildcard() {
        let keys = sample_keys();
        let cfg = AppConfig {
            host_routing_enabled: true,
            host_routes: vec![
                rule("r1", "10.0.*.*", "SHA256:general", "General-GitHub"),
                rule("r2", "10.0.0.0/16", "SHA256:corp", "Corp-Subnet"),
                rule("r3", "10.0.1.0/24", "SHA256:us", "VPS-US"),
                rule("r4", "10.0.1.5", "SHA256:tokyo", "VPS-Tokyo"),
                rule("r5", "10.0.1.5:2222", "SHA256:us", "VPS-US"),
            ],
            ..Default::default()
        };

        let target_2222 = PeerTargetContext {
            remote_endpoints: vec!["10.0.1.5:2222".parse().unwrap()],
            ..Default::default()
        };
        let res = select_keys_for_target(&cfg, &keys, |k| k.fp, &target_2222);
        assert_eq!(res.kind, RouteResolutionKind::Matched);
        assert_eq!(
            res.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["VPS-US"]
        );

        let target_22 = PeerTargetContext {
            remote_endpoints: vec!["10.0.1.5:22".parse().unwrap()],
            ..Default::default()
        };
        let res = select_keys_for_target(&cfg, &keys, |k| k.fp, &target_22);
        assert_eq!(
            res.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["VPS-Tokyo"]
        );

        let target_sub24 = PeerTargetContext {
            remote_endpoints: vec!["10.0.1.99:22".parse().unwrap()],
            ..Default::default()
        };
        let res = select_keys_for_target(&cfg, &keys, |k| k.fp, &target_sub24);
        assert_eq!(
            res.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["VPS-US"]
        );

        let target_sub16 = PeerTargetContext {
            remote_endpoints: vec!["10.0.9.9:22".parse().unwrap()],
            ..Default::default()
        };
        let res = select_keys_for_target(&cfg, &keys, |k| k.fp, &target_sub16);
        assert_eq!(
            res.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["Corp-Subnet"]
        );
    }

    #[test]
    fn supports_comma_separated_targets_ipv6_and_mapped_ipv4() {
        let keys = sample_keys();
        let cfg = AppConfig {
            host_routing_enabled: true,
            host_routes: vec![
                rule("r1", "45.76.12.34, 45.76.12.35", "SHA256:tokyo", "VPS-Tokyo"),
                rule("r2", "2001:db8:abcd::/48", "SHA256:us", "VPS-US"),
            ],
            ..Default::default()
        };

        let mapped_v6: SocketAddr = "[::ffff:45.76.12.35]:22".parse().unwrap();
        let target = PeerTargetContext {
            remote_endpoints: vec![mapped_v6],
            ..Default::default()
        };
        let res = select_keys_for_target(&cfg, &keys, |k| k.fp, &target);
        assert_eq!(res.kind, RouteResolutionKind::Matched);
        assert_eq!(
            res.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["VPS-Tokyo"]
        );

        let v6_target = PeerTargetContext::from_manual_query("[2001:db8:abcd::42]:22");
        let res_v6 = select_keys_for_target(&cfg, &keys, |k| k.fp, &v6_target);
        assert_eq!(
            res_v6.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["VPS-US"]
        );
    }

    #[test]
    fn fallback_modes_and_no_target_behavior() {
        let keys = sample_keys();
        let mut cfg = AppConfig {
            host_routing_enabled: true,
            route_exclude_bound_keys_on_fallback: false,
            host_routes: vec![
                rule("r1", "45.76.12.34", "SHA256:tokyo", "VPS-Tokyo"),
                rule("r2", "104.22.88.99", "SHA256:us", "VPS-US"),
            ],
            ..Default::default()
        };

        let unmatched = PeerTargetContext::from_manual_query("github.com");
        let res_all = select_keys_for_target(&cfg, &keys, |k| k.fp, &unmatched);
        assert_eq!(res_all.kind, RouteResolutionKind::FallbackAll);
        assert_eq!(res_all.keys.len(), 4);

        cfg.route_exclude_bound_keys_on_fallback = true;
        let res_unbound = select_keys_for_target(&cfg, &keys, |k| k.fp, &unmatched);
        assert_eq!(res_unbound.kind, RouteResolutionKind::FallbackUnboundOnly);
        assert_eq!(
            res_unbound.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["Corp-Subnet", "General-GitHub"]
        );

        let no_target = PeerTargetContext::default();
        let res_none = select_keys_for_target(&cfg, &keys, |k| k.fp, &no_target);
        assert_eq!(res_none.kind, RouteResolutionKind::NoTargetAll);
        assert_eq!(res_none.keys.len(), 4);

        let ambiguous = PeerTargetContext {
            remote_endpoints: vec![
                "45.76.12.34:22".parse().unwrap(),
                "104.22.88.99:22".parse().unwrap(),
            ],
            ambiguous_multi_ip: true,
            ..Default::default()
        };
        let res_ambig = select_keys_for_target(&cfg, &keys, |k| k.fp, &ambiguous);
        assert_eq!(res_ambig.kind, RouteResolutionKind::NoTargetAll);
        assert_eq!(res_ambig.keys.len(), 4);
    }

    #[test]
    fn same_tier_multiple_rules_returns_all_deduplicated() {
        let keys = sample_keys();
        let cfg = AppConfig {
            host_routing_enabled: true,
            host_routes: vec![
                rule("r1", "45.76.12.34", "SHA256:tokyo", "VPS-Tokyo"),
                rule("r2", "45.76.12.34", "SHA256:us", "VPS-US"),
                rule("r3", "45.76.12.34", "SHA256:tokyo", "VPS-Tokyo"),
            ],
            ..Default::default()
        };

        let target = PeerTargetContext::from_manual_query("45.76.12.34");
        let res = select_keys_for_target(&cfg, &keys, |k| k.fp, &target);
        assert_eq!(
            res.keys.iter().map(|k| k.name).collect::<Vec<_>>(),
            vec!["VPS-Tokyo", "VPS-US"]
        );
    }

    #[test]
    fn formats_display_target_with_user_port_and_alias() {
        let ctx = PeerTargetContext {
            remote_endpoints: vec!["45.76.12.34:2222".parse().unwrap()],
            cli_host: Some("vps-tokyo".to_string()),
            cli_port: Some(2222),
            ambiguous_multi_ip: false,
        };
        assert_eq!(
            ctx.format_target_display(Some("root")).as_deref(),
            Some("root@45.76.12.34:2222 (vps-tokyo)")
        );

        let ip_only = PeerTargetContext {
            remote_endpoints: vec!["45.76.12.34:22".parse().unwrap()],
            cli_host: Some("45.76.12.34".to_string()),
            cli_port: None,
            ambiguous_multi_ip: false,
        };
        assert_eq!(
            ip_only.format_target_display(Some("ubuntu")).as_deref(),
            Some("ubuntu@45.76.12.34")
        );
    }

    #[test]
    fn disabled_routing_and_host_specificity_and_cli_ip_matching() {
        let keys = sample_keys();
        let mut cfg = AppConfig {
            host_routing_enabled: false,
            host_routes: vec![rule("r1", "45.76.12.34", "SHA256:tokyo", "VPS-Tokyo")],
            ..Default::default()
        };

        let target = PeerTargetContext::from_manual_query("45.76.12.34");
        let disabled_res = select_keys_for_target(&cfg, &keys, |k| k.fp, &target);
        assert_eq!(disabled_res.kind, RouteResolutionKind::DisabledAll);
        assert_eq!(disabled_res.keys.len(), 4);

        cfg.host_routing_enabled = true;
        cfg.host_routes = vec![
            rule("r1", "*.example.com", "SHA256:general", "General-GitHub"),
            rule("r2", "prod.example.com", "SHA256:us", "VPS-US"),
            rule("r3", "prod.example.com:2222", "SHA256:tokyo", "VPS-Tokyo"),
        ];

        let host_port = PeerTargetContext::from_manual_query("prod.example.com:2222");
        let res_hp = select_keys_for_target(&cfg, &keys, |k| k.fp, &host_port);
        assert_eq!(res_hp.keys[0].name, "VPS-Tokyo");

        let host_only = PeerTargetContext::from_manual_query("prod.example.com");
        let res_h = select_keys_for_target(&cfg, &keys, |k| k.fp, &host_only);
        assert_eq!(res_h.keys[0].name, "VPS-US");

        let wildcard = PeerTargetContext::from_manual_query("staging.example.com");
        let res_w = select_keys_for_target(&cfg, &keys, |k| k.fp, &wildcard);
        assert_eq!(res_w.keys[0].name, "General-GitHub");

        cfg.host_routes = vec![rule("r4", "1.2.3.4:2222", "SHA256:tokyo", "VPS-Tokyo")];
        let cli_ip_target = PeerTargetContext {
            remote_endpoints: Vec::new(),
            cli_host: Some("1.2.3.4".to_string()),
            cli_port: Some(2222),
            ambiguous_multi_ip: false,
        };
        let res_cli = select_keys_for_target(&cfg, &keys, |k| k.fp, &cli_ip_target);
        assert_eq!(res_cli.kind, RouteResolutionKind::Matched);
        assert_eq!(res_cli.keys[0].name, "VPS-Tokyo");
    }

    #[test]
    fn cidr_zero_prefix_and_disabled_rules_and_route_count() {
        let keys = sample_keys();
        let mut disabled_rule = rule("r0", "0.0.0.0/0", "SHA256:tokyo", "VPS-Tokyo");
        disabled_rule.enabled = false;
        let cfg = AppConfig {
            host_routing_enabled: true,
            host_routes: vec![
                disabled_rule,
                rule("r1", "0.0.0.0/0", "SHA256:corp", "Corp-Subnet"),
                rule("r2", "::/0", "SHA256:us", "VPS-US"),
            ],
            ..Default::default()
        };

        assert_eq!(route_count_for_key(&cfg, "SHA256:tokyo"), 0);
        assert_eq!(route_count_for_key(&cfg, "SHA256:corp"), 1);

        let v4 = PeerTargetContext::from_manual_query("8.8.8.8");
        assert_eq!(
            select_keys_for_target(&cfg, &keys, |k| k.fp, &v4).keys[0].name,
            "Corp-Subnet"
        );

        let v6 = PeerTargetContext::from_manual_query("2606:4700::1111");
        assert_eq!(
            select_keys_for_target(&cfg, &keys, |k| k.fp, &v6).keys[0].name,
            "VPS-US"
        );
    }

    #[test]
    fn manual_query_and_display_formatting_edge_cases() {
        assert_eq!(PeerTargetContext::from_manual_query("   "), PeerTargetContext::default());

        let user_host = PeerTargetContext::from_manual_query("git@github.com:2222");
        assert_eq!(user_host.cli_host.as_deref(), Some("github.com"));
        assert_eq!(user_host.cli_port, Some(2222));
        assert_eq!(
            user_host.format_target_display(Some("git")).as_deref(),
            Some("git@github.com:2222")
        );

        let v6_bare = PeerTargetContext::from_manual_query("[::1]");
        assert_eq!(
            v6_bare.format_target_display(None).as_deref(),
            Some("::1")
        );

        let v6_custom = PeerTargetContext {
            remote_endpoints: vec!["[2001:db8::1]:2222".parse().unwrap()],
            cli_host: Some("v6box".to_string()),
            cli_port: Some(2222),
            ambiguous_multi_ip: false,
        };
        assert_eq!(
            v6_custom.format_target_display(None).as_deref(),
            Some("[2001:db8::1]:2222 (v6box)")
        );

        let ambiguous_with_cli = PeerTargetContext {
            remote_endpoints: vec![
                "1.1.1.1:22".parse().unwrap(),
                "2.2.2.2:22".parse().unwrap(),
            ],
            cli_host: Some("bastion".to_string()),
            cli_port: Some(22),
            ambiguous_multi_ip: true,
        };
        assert!(ambiguous_with_cli.has_usable_target());
        assert_eq!(
            ambiguous_with_cli.format_target_display(None).as_deref(),
            Some("bastion")
        );
    }
}
