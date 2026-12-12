//! Which OSV ecosystem a host's packages belong to, and which packages are
//! left out of lookups.

/// OSV ecosystem for `/etc/os-release` `ID` and `VERSION_ID`, e.g.
/// `ubuntu` + `24.04` -> `Ubuntu:24.04:LTS`. `None` = not supported.
pub fn osv_ecosystem(os_id: &str, version: &str) -> Option<String> {
    match os_id {
        "ubuntu" => {
            let (year, month) = version.split_once('.')?;
            let year: u32 = year.parse().ok()?;
            // LTS releases are the April releases of even years.
            let lts = month == "04" && year.is_multiple_of(2);
            Some(if lts { format!("Ubuntu:{version}:LTS") } else { format!("Ubuntu:{version}") })
        }
        "debian" => Some(format!("Debian:{}", version.split('.').next()?)),
        _ => None,
    }
}

/// Kernel source packages: hundreds of advisories each, many for drivers a
/// host never loads, and several kernels stay installed side by side. They
/// would drown everything else, so they are not looked up.
pub fn skipped(package: &str) -> bool {
    package == "linux" || package.starts_with("linux-signed") || package.starts_with("linux-meta")
        || package.starts_with("linux-hwe") || package.starts_with("linux-lowlatency")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystems() {
        assert_eq!(osv_ecosystem("ubuntu", "24.04").as_deref(), Some("Ubuntu:24.04:LTS"));
        assert_eq!(osv_ecosystem("ubuntu", "25.10").as_deref(), Some("Ubuntu:25.10"));
        assert_eq!(osv_ecosystem("debian", "12").as_deref(), Some("Debian:12"));
        assert_eq!(osv_ecosystem("windows", "11"), None);
        assert!(skipped("linux") && skipped("linux-signed-hwe-6.8") && !skipped("linux-firmware") && !skipped("openssh"));
    }
}
