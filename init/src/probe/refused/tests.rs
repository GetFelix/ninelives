use super::*;

#[test]
fn only_ekeyrejected_counts_as_the_profiles_refusal() {
    assert_eq!(refused_problem("mount", Err(libc::EKEYREJECTED)), None);
    assert!(refused_problem("mount", Err(libc::EPERM)).is_some());
    assert!(refused_problem("socket", Ok(3)).is_some());
}

/// Each refused call is one `images/seccomp/felixd.toml` does not allow,
/// and the allowed one is, so the test image's service tests the profile.
#[test]
fn the_calls_match_felixds_profile() {
    let profile = include_str!("../../../../images/seccomp/felixd.toml");
    assert!(profile.contains("calls = [\"socket\"]"));
    assert!(!profile.contains("\"mount\""));
    assert!(!profile.contains("\"unshare\""));
    assert!(!profile.contains("\"listen\""));
    // socket is allowed only for AF_INET and AF_INET6.
    assert!(profile.contains("args = [{ arg = 0, in = [2, 10] }]"));
}
