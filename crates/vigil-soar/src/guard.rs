//! Addresses a playbook must never block, whatever the alert says: this
//! machine, the management PC, the storage server. Blocking them would cut
//! Vigil off from its own agents. The agent checks again on its side.

use std::net::IpAddr;

/// One `a.b.c.d/n` (or bare address) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, bits) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let net: IpAddr = addr.parse().map_err(|_| format!("`{s}`는 IP 주소가 아닙니다"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b.parse::<u8>().ok().filter(|b| *b <= max).ok_or_else(|| format!("`{s}`의 접두사 길이가 틀렸습니다"))?,
            None => max,
        };
        Ok(Self { net, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => prefix_eq(u32::from(n) as u128, u32::from(i) as u128, self.bits, 32),
            (IpAddr::V6(n), IpAddr::V6(i)) => prefix_eq(u128::from(n), u128::from(i), self.bits, 128),
            _ => false,
        }
    }
}

fn prefix_eq(a: u128, b: u128, bits: u8, width: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let shift = u32::from(width - bits);
    (a >> shift) == (b >> shift)
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let max = if self.net.is_ipv4() { 32 } else { 128 };
        if self.bits == max { write!(f, "{}", self.net) } else { write!(f, "{}/{}", self.net, self.bits) }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Guard {
    protected: Vec<Cidr>,
}

impl Guard {
    /// `list` is comma separated (`VIGIL_SOAR_PROTECT`), e.g.
    /// `192.0.2.10, 198.51.100.0/24`.
    pub fn from_list(list: &str) -> Result<Self, String> {
        let protected = list.split(',').filter(|s| !s.trim().is_empty()).map(Cidr::parse).collect::<Result<_, _>>()?;
        Ok(Self { protected })
    }

    pub fn protected(&self) -> Vec<String> {
        self.protected.iter().map(ToString::to_string).collect()
    }

    /// `Err(reason)` when `ip` must not be blocked.
    pub fn check(&self, ip: IpAddr) -> Result<(), String> {
        if let Some(why) = never_blockable(ip) {
            return Err(why.into());
        }
        match self.protected.iter().find(|c| c.contains(ip)) {
            Some(c) => Err(format!("보호 목록({c})에 있는 주소")),
            None => Ok(()),
        }
    }
}

/// Addresses no host should ever drop traffic from.
pub fn never_blockable(ip: IpAddr) -> Option<&'static str> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if ip.is_loopback() {
        Some("루프백 주소")
    } else if ip.is_unspecified() {
        Some("지정되지 않은 주소")
    } else if ip.is_multicast() {
        Some("멀티캐스트 주소")
    } else if matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.is_link_local()) {
        Some("브로드캐스트·링크 로컬 주소")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_lists_and_special_addresses() {
        let g = Guard::from_list("192.0.2.10, 198.51.100.0/24 ,fd00::/8").unwrap();
        assert!(g.check("192.0.2.10".parse().unwrap()).is_err());
        assert!(g.check("192.0.2.11".parse().unwrap()).is_ok());
        assert!(g.check("198.51.100.148".parse().unwrap()).is_err());
        assert!(g.check("10.10.1.1".parse().unwrap()).is_ok());
        assert!(g.check("fd12::1".parse().unwrap()).is_err());
        assert!(g.check("127.0.0.1".parse().unwrap()).is_err());
        assert!(g.check("::ffff:127.0.0.1".parse().unwrap()).is_err());
        assert!(g.check("0.0.0.0".parse().unwrap()).is_err());
        assert_eq!(g.protected(), ["192.0.2.10", "198.51.100.0/24", "fd00::/8"]);
        assert!(Guard::from_list("10.0.0.0/33").is_err());
        assert!(Guard::from_list("nope").is_err());
        assert!(Guard::from_list("").unwrap().check("8.8.8.8".parse().unwrap()).is_ok());
    }
}
