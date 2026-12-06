//! The process's memory policy (DEF-044 T9).

/// Turns transparent huge pages off for this process, on Linux; elsewhere it does nothing.
/// Returns whether they are off.
///
/// Nodes whose kernel backs anonymous memory with 2 MiB huge pages whenever it can (`always`,
/// as on the arm64 nodes of the test cluster) make a sparsely used heap resident in 2 MiB
/// blocks: there the sync bench's heap stood two to three times higher than on a machine set to
/// `madvise`, for the same work. The service calls this first thing, before its heap grows, and
/// the setting holds for every thread of the process.
pub fn no_transparent_huge_pages() -> bool {
    #[cfg(target_os = "linux")]
    {
        rustix::thread::disable_transparent_huge_pages(true).is_ok()
            && rustix::thread::transparent_huge_pages_are_disabled().unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    /// DEF-044 T9 (R-2, peak memory): the process turns transparent huge pages off for itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn transparent_huge_pages_are_off_for_the_process() {
        assert!(super::no_transparent_huge_pages());
        assert!(rustix::thread::transparent_huge_pages_are_disabled().expect("prctl"));
    }
}
