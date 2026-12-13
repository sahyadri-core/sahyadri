//! Peak/current RSS from /proc (Linux), same method as the O1 bench.
pub fn rss_kb() -> (Option<u64>, Option<u64>) {
    let Ok(s) = std::fs::read_to_string("/proc/self/status") else { return (None, None) };
    let get = |k: &str| -> Option<u64> { s.lines().find(|l| l.starts_with(k))?.split_whitespace().nth(1)?.parse().ok() };
    (get("VmHWM:"), get("VmRSS:"))
}
#[cfg(test)]
mod tests {
    #[test]
    fn reads_rss() {
        let (hwm, rss) = super::rss_kb();
        assert!(hwm.is_some() && rss.is_some());
    }
}
