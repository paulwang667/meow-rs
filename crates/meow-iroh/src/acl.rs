//! Edge-side local ACL — the SSRF boundary of a residential exit node.
//!
//! The edge opens the real TCP connection from the owner's own machine, so it
//! must refuse any target that could reach the owner's LAN, the machine itself,
//! or cloud metadata services. This check is **mandatory and local**: the
//! gateway's ACL is never trusted for this, because a compromised or buggy
//! gateway must not be able to turn a residential node into a pivot into its
//! own home network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::wire::Target;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclDecision {
    Allow,
    Deny,
}

impl AclDecision {
    pub fn is_allowed(self) -> bool {
        self == Self::Allow
    }
}

/// Ports that are routinely abused from residential proxies (mail relay,
/// Windows file sharing, Redis). Refused even for public destinations.
const BLOCKED_PORTS: &[u16] = &[
    25,    // SMTP submission (open relay / spam)
    135,   // Windows RPC
    139,   // NetBIOS
    445,   // SMB
    6379,  // Redis
    11211, // Memcached
];

/// Decide on a resolved IP + port. This is the authoritative check applied
/// immediately before `TcpStream::connect`, on the actual address the OS will
/// dial (so DNS rebinding to a private IP cannot slip through).
pub fn check_ip(ip: IpAddr, port: u16) -> AclDecision {
    if BLOCKED_PORTS.contains(&port) {
        return AclDecision::Deny;
    }
    let allowed = match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    };
    if allowed {
        AclDecision::Allow
    } else {
        AclDecision::Deny
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8, loopback, 169.254/16 (incl. cloud metadata 169.254.169.254)
    if o[0] == 0 || o[0] == 127 || (o[0] == 169 && o[1] == 254) {
        return false;
    }
    // private 10/8, 172.16/12, 192.168/16
    if o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) {
        return false;
    }
    // carrier-grade NAT 100.64/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    // 192.0.0.0/16 IETF protocol assignments (incl. 192.0.2/24 TEST-NET-1),
    // 198.51.100/24 TEST-NET-2, 203.0.113/24 TEST-NET-3, 198.18/15
    // benchmarking, 224/4 multicast, 240/4 reserved.
    if (o[0] == 192 && o[1] == 0)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 224
    {
        return false;
    }
    true
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let s = ip.segments();
    // IPv4-mapped: apply the v4 rules to the embedded address.
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_public_v4(v4);
    }
    // fc00::/7 unique local
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 link-local
    if (s[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // ::/128, ::1 already covered; 2001:db8::/32 documentation
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    true
}

/// Cheap pre-check on an unresolved target. Returns Deny only when the target
/// is unambiguously unsafe (literal private IP, obvious localhost name).
/// The resolved-IP check still runs before dialing — this is defense in depth,
/// not a replacement.
pub fn check_target(target: &Target, port: u16) -> AclDecision {
    if BLOCKED_PORTS.contains(&port) {
        return AclDecision::Deny;
    }
    match target {
        Target::Ipv4(b) => check_ip(IpAddr::V4(Ipv4Addr::from(*b)), port),
        Target::Ipv6(b) => check_ip(IpAddr::V6(Ipv6Addr::from(*b)), port),
        Target::Domain(d) => {
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower == "metadata.google.internal"
            {
                return AclDecision::Deny;
            }
            AclDecision::Allow
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_loopback_private_linklocal_metadata() {
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "240.0.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(check_ip(ip, 443), AclDecision::Deny, "{ip}");
        }
    }

    #[test]
    fn allows_public_v4() {
        for ip in ["8.8.8.8", "1.1.1.1", "1.0.0.1", "172.32.0.1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(check_ip(ip, 443), AclDecision::Allow, "{ip}");
        }
    }

    #[test]
    fn denies_ipv6_ula_linklocal_and_mapped_private() {
        for ip in [
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(check_ip(ip, 443), AclDecision::Deny, "{ip}");
        }
        let public: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(check_ip(public, 443), AclDecision::Allow);
    }

    #[test]
    fn blocks_abuse_ports_even_for_public_ip() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        for port in [25, 135, 139, 445, 6379, 11211] {
            assert_eq!(check_ip(ip, port), AclDecision::Deny, "port {port}");
        }
    }

    #[test]
    fn domain_precheck_denies_obvious_local_names() {
        for name in [
            "localhost",
            "foo.localhost",
            "printer.local",
            "host.internal",
            "metadata.google.internal",
            "LOCALHOST.",
        ] {
            assert_eq!(
                check_target(&Target::Domain(name.into()), 443),
                AclDecision::Deny,
                "{name}"
            );
        }
        assert_eq!(
            check_target(&Target::Domain("www.gstatic.com".into()), 443),
            AclDecision::Allow
        );
    }
}
