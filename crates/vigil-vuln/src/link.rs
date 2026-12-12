//! How vulnerabilities bear on events.
//!
//! - An alert can name a CVE (Suricata `ET EXPLOIT ... CVE-2021-44228`).
//!   If the attacked host has that CVE unfixed, it is an attack on a
//!   vulnerable target: the strongest link.
//! - An alert says which service was attacked (SSH brute force -> openssh).
//!   Vulnerabilities in that service's packages are related.
//! - A host with a KEV-listed vulnerability is a likelier victim of any
//!   attack.

/// CVE ids in free text, upper-cased, without duplicates. Accepts the
/// Suricata metadata form `CVE_2021_44228` too.
pub fn cves_in(text: &str) -> Vec<String> {
    let up = text.to_ascii_uppercase();
    let b = up.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(off) = up[i..].find("CVE") {
        let s = i + off;
        i = s + 3;
        let sep = |k: usize| b.get(k).is_some_and(|c| *c == b'-' || *c == b'_');
        if !sep(s + 3) {
            continue;
        }
        let year: String = up[s + 4..].chars().take_while(char::is_ascii_digit).collect();
        if year.len() != 4 || !sep(s + 8) {
            continue;
        }
        let num: String = up[s + 9..].chars().take_while(char::is_ascii_digit).collect();
        if num.len() < 4 {
            continue;
        }
        let id = format!("CVE-{year}-{num}");
        if !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// Source packages behind the service an alert is about, judged from the
/// rule id and title. Empty when the service is unknown.
pub fn service_packages(rule_id: &str, title: &str) -> &'static [&'static str] {
    let t = format!("{rule_id} {title}").to_ascii_lowercase();
    let has = |w: &str| t.contains(w);
    if has("ssh") {
        &["openssh"]
    } else if has("sudo") {
        &["sudo"]
    } else if has("http") || has("web") || has("apache") || has("nginx") {
        &["nginx", "apache2", "openssl"]
    } else if has("tls") || has("ssl") {
        &["openssl", "gnutls28"]
    } else if has("dns") {
        &["bind9", "systemd"]
    } else if has("smb") || has("samba") {
        &["samba"]
    } else {
        &[]
    }
}

/// Out of [`vigil_common::risk::caps::VULNERABILITY`] (10).
pub mod points {
    /// The alert's CVE is unfixed on the attacked host.
    pub const CVE_MATCH: u8 = 10;
    /// The host has an unfixed KEV-listed vulnerability.
    pub const KEV_ON_HOST: u8 = 6;
    /// The attacked service has an unfixed vulnerability of CVSS 9.0+.
    pub const CRITICAL_IN_SERVICE: u8 = 4;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_cves_and_services() {
        assert_eq!(
            cves_in("ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228) cve_2021_44228 CVE-2021-44228"),
            vec!["CVE-2021-44228".to_owned()]
        );
        assert_eq!(cves_in("CVE-21-1 or CVE-2024-12 or CVEX"), Vec::<String>::new());
        assert_eq!(service_packages("vigil-ssh-brute-force", "SSH brute force"), &["openssh"]);
        assert_eq!(service_packages("suricata-2001219", "ET SCAN Potential SSH Scan"), &["openssh"]);
        assert!(service_packages("aegis-win-recon", "Windows recon commands").is_empty());
    }
}
