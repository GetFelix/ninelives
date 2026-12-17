use super::*;

#[test]
fn only_enosys_passes_a_call() {
    assert_eq!(call_problem("bpf", Err(libc::ENOSYS)), None);
    for errno in [
        libc::EPERM,
        libc::EINVAL,
        libc::EFAULT,
        libc::ENOENT,
        libc::EKEYREJECTED,
    ] {
        let why = call_problem("bpf", Err(errno)).expect("not ENOSYS");
        assert!(why.starts_with("bpf failed with errno"), "{why}");
    }
    assert!(call_problem("iopl", Ok(0)).is_some_and(|w| w.contains("returned 0")));
}

#[test]
fn only_absence_passes_a_path() {
    assert_eq!(path_problem(Err(libc::ENOENT)), 0);
    assert_eq!(path_problem(Ok(())), NOSYS_PATH);
    assert_eq!(path_problem(Err(libc::EACCES)), NOSYS_UNREADABLE);
}

#[test]
fn the_paths_are_k2s_and_k3s() {
    assert_eq!(
        paths(),
        [
            "/proc/modules",
            "/proc/self/ns/net",
            "/proc/self/ns/ipc",
            "/proc/self/ns/uts",
            "/proc/self/ns/time",
            "/proc/self/ns/user",
            "/dev/userfaultfd",
        ]
    );
}

#[test]
fn every_call_k2_and_k3_name_is_made_once() {
    let names: Vec<&str> = calls().iter().map(|c| c.name).collect();
    let mut want = vec![
        "init_module",
        "finit_module",
        "kexec_load",
        "kexec_file_load",
        "io_uring_setup",
        "bpf",
        "userfaultfd",
        "add_key",
        "keyctl",
        "msgget",
        "shmget",
        "semget",
        "mq_open",
        "kcmp",
        "name_to_handle_at",
    ];
    #[cfg(target_arch = "x86_64")]
    want.extend(["modify_ldt", "iopl", "ioperm", "uselib"]);
    #[cfg(target_arch = "aarch64")]
    want.push("perf_event_open");
    assert_eq!(names, want);
    let mut nrs: Vec<libc::c_long> = calls().iter().map(|c| c.nr).collect();
    nrs.sort_unstable();
    nrs.dedup();
    assert_eq!(nrs.len(), names.len(), "two calls share a number");
}

#[test]
fn the_ipc_key_is_not_ipc_private() {
    // IPC_PRIVATE (0) makes a new object even without IPC_CREAT.
    assert_ne!(IPC_KEY, 0);
    for call in calls().iter().filter(|c| c.name.ends_with("get")) {
        assert_eq!(call.args, [IPC_KEY, 0, 0, 0, 0, 0], "{}", call.name);
    }
}
