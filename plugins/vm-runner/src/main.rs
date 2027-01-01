//! `nl-runner`: process 1 in a NineLives container-app VM (`docs/components/app-runner.md`).
//!
//! 1. Mounts `/proc`, `/sys`, `/dev`, `/run/nl`.
//! 2. Reads the canonical JSON description from the read-only `serial=app` disk
//!    and announces itself over `/dev/virtio-ports/ninelives.app.0`.
//! 3. Mounts container EROFS disks (`c0..c3`) read-only and app volumes (`v-*`)
//!    read-write, formatting a volume as ext4 **only** when its first and last
//!    MiB are all zeros (invariant R3).
//! 4. Generates per-app secrets via `getrandom(2)` into `<first-vol>/generated/`
//!    (never inside `<vol>/data`).
//! 5. Brings up `lo` and DHCPv4 on the guest NIC.
//! 6. Spawns each container in isolated mount/PID/IPC/UTS namespaces with a
//!    minimal `/dev` (R8), masked `/proc` & `/sys`, dropped capabilities, and
//!    `no_new_privs` for non-root users.
//! 7. Supervises restarts (`restart::Restarts`), streams bounded stdout/stderr
//!    logs, runs HTTP health checks, reports 10s figures, proxies `ask`
//!    questions over loopback HTTP, and handles graceful `stop`.

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;

use std::process::ExitCode;

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    use std::io::Write as _;
    let _ = std::io::stderr().write_all(b"nl-runner only runs inside a Linux guest VM\n");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux_main::run()
}

#[cfg(target_os = "linux")]
mod linux_main {
    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::thread;
    use std::time::{Duration, Instant};

    use nl_runner::blank;
    use nl_runner::channel::{
        self, AskHead, ContainerState, FromGuest, LogStream, MAX_BODY_BYTES, MAX_CHUNK,
        MAX_IN_FLIGHT, MAX_LOG_TEXT, NotReason, PROTOCOL_VERSION, ToGuest, VolumeFigure,
    };
    use nl_runner::description::{Check, Description, MAX_BYTES};
    use nl_runner::http;
    use nl_runner::passwd;
    use nl_runner::plan::{self, Launch, Mount, Plan};
    use nl_runner::restart::{Next, Restarts};

    use crate::sys::{self, MS_RDONLY, SIGKILL, SIGTERM, SpawnedContainer};

    const RUNNER_VERSION: &str = env!("CARGO_PKG_VERSION");
    const CHANNEL_PATH: &str = "/dev/virtio-ports/ninelives.app.0";
    const FIGURES_EVERY: Duration = Duration::from_secs(10);
    const DEFAULT_STOP_MS: u32 = 30_000;

    fn log_console(msg: &str) {
        if let Ok(mut f) = OpenOptions::new().write(true).open("/dev/console") {
            let _ = f.write_all(b"nl-runner: ");
            let _ = f.write_all(msg.as_bytes());
            let _ = f.write_all(b"\n");
        } else {
            let _ = io::stderr().write_all(b"nl-runner: ");
            let _ = io::stderr().write_all(msg.as_bytes());
            let _ = io::stderr().write_all(b"\n");
        }
    }

    struct Channel {
        file: Option<File>,
        read_buf: Vec<u8>,
    }

    impl Channel {
        fn open() -> Self {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(CHANNEL_PATH)
                .ok();
            if let Some(f) = &file {
                let _ = sys::set_nonblocking(f.as_raw_fd());
            }
            Self {
                file,
                read_buf: Vec::new(),
            }
        }

        fn send(&mut self, frame: &FromGuest) {
            if let Some(f) = &mut self.file
                && let Err(e) = frame.write_to(f)
                && e.kind() != io::ErrorKind::WouldBlock
            {
                log_console(&format!("channel write error: {e}"));
            }
        }

        fn poll_frames(&mut self) -> Vec<ToGuest> {
            let Some(f) = &mut self.file else {
                return Vec::new();
            };
            let mut tmp = [0u8; 8192];
            loop {
                match f.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(slice) = tmp.get(..n) {
                            self.read_buf.extend_from_slice(slice);
                        }
                        if self.read_buf.len() > channel::MAX_FRAME.saturating_mul(4) {
                            self.read_buf.clear();
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            let mut out = Vec::new();
            loop {
                if self.read_buf.len() < 4 {
                    break;
                }
                let len_arr: [u8; 4] = match self.read_buf.get(0..4).and_then(|s| s.try_into().ok())
                {
                    Some(a) => a,
                    None => break,
                };
                let len = usize::try_from(u32::from_be_bytes(len_arr)).unwrap_or(usize::MAX);
                if len == 0 || len > channel::MAX_FRAME {
                    // Broken frame from host: drop buffer and wait for fresh hello.
                    self.read_buf.clear();
                    break;
                }
                let total = 4usize.saturating_add(len);
                if self.read_buf.len() < total {
                    break;
                }
                let kind = self.read_buf.get(4).copied().unwrap_or(0);
                let body = self.read_buf.get(5..total).unwrap_or_default().to_vec();
                self.read_buf.drain(..total);
                if let Ok(frame) = ToGuest::decode(kind, &body) {
                    out.push(frame);
                }
            }
            out
        }
    }

    struct PendingQuestion {
        answer_idx: u8,
        within_ms: u32,
        head: AskHead,
        body: Vec<u8>,
        too_large: bool,
    }

    struct ContainerSlot {
        launch: Launch,
        check: Option<Check>,
        restarts: Restarts,
        running: Option<SpawnedContainer>,
        next_start: Option<Instant>,
        next_check: Option<Instant>,
        healthy: Option<bool>,
        dropped_out: u64,
        dropped_err: u64,
    }

    pub(crate) fn run() -> ExitCode {
        if let Err(e) = sys::init_guest_fs() {
            log_console(&format!("failed to initialize guest filesystems: {e}"));
            sys::sync_and_poweroff();
        }
        let mut chan = Channel::open();

        let (desc, desc_sha) = match read_description() {
            Ok(pair) => pair,
            Err(why) => {
                log_console(&format!("refused description: {why}"));
                chan.send(&FromGuest::State {
                    container: "runner".to_owned(),
                    state: ContainerState::Failed { reason: why },
                });
                thread::sleep(Duration::from_secs(1));
                sys::sync_and_poweroff();
            }
        };

        chan.send(&FromGuest::Hello {
            version: PROTOCOL_VERSION,
            runner_version: RUNNER_VERSION.to_owned(),
            description_sha256: desc_sha.clone(),
        });
        log_console(&format!(
            "loaded description sha256={desc_sha} ({} container(s), {} volume(s))",
            desc.containers.len(),
            desc.volumes.len()
        ));

        let plan = plan::plan(&desc);
        if let Err(why) = prepare_mounts_and_secrets(&plan) {
            log_console(&format!("mount/setup failed: {why}"));
            chan.send(&FromGuest::State {
                container: "runner".to_owned(),
                state: ContainerState::Failed { reason: why },
            });
            thread::sleep(Duration::from_secs(1));
            sys::sync_and_poweroff();
        }

        let resolv_conf = sys::bring_up_network();
        let hostname = desc
            .containers
            .first()
            .map_or_else(|| "nl-app".to_owned(), |c| c.name.clone());

        let mut slots: Vec<ContainerSlot> = plan
            .launches
            .into_iter()
            .zip(desc.containers.iter())
            .map(|(launch, c)| ContainerSlot {
                launch,
                check: c.check.clone(),
                restarts: Restarts::new(),
                running: None,
                next_start: Some(Instant::now()),
                next_check: None,
                healthy: None,
                dropped_out: 0,
                dropped_err: 0,
            })
            .collect();

        let boot_time = Instant::now();
        let mut last_figures = Instant::now();
        let mut pending: BTreeMap<u64, PendingQuestion> = BTreeMap::new();
        let mut stop_within_ms: Option<u32> = None;

        loop {
            let now = Instant::now();

            // 1. Start due containers.
            for slot in &mut slots {
                if slot.running.is_none()
                    && !slot.restarts.failed()
                    && slot.next_start.is_some_and(|t| now >= t)
                {
                    slot.next_start = None;
                    chan.send(&FromGuest::State {
                        container: slot.launch.name.clone(),
                        state: ContainerState::Starting,
                    });
                    match start_slot(&slot.launch, &hostname, &resolv_conf) {
                        Ok(spawned) => {
                            log_console(&format!(
                                "{}: started pid={}",
                                slot.launch.name, spawned.pid
                            ));
                            slot.running = Some(spawned);
                            slot.healthy = None;
                            slot.next_check = slot.check.as_ref().map(|ch| {
                                now.checked_add(Duration::from_secs(u64::from(ch.every_s)))
                                    .unwrap_or(now)
                            });
                            chan.send(&FromGuest::State {
                                container: slot.launch.name.clone(),
                                state: ContainerState::Up,
                            });
                        }
                        Err(e) => {
                            let reason = format!("spawn failed: {e}");
                            log_console(&format!("{}: {reason}", slot.launch.name));
                            let elapsed_ms =
                                u64::try_from(now.duration_since(boot_time).as_millis())
                                    .unwrap_or(u64::MAX);
                            match slot.restarts.ended(elapsed_ms) {
                                Next::StartIn(ms) => {
                                    slot.next_start = now.checked_add(Duration::from_millis(ms));
                                    chan.send(&FromGuest::State {
                                        container: slot.launch.name.clone(),
                                        state: ContainerState::Ended { code: 126 },
                                    });
                                }
                                Next::Failed => {
                                    chan.send(&FromGuest::State {
                                        container: slot.launch.name.clone(),
                                        state: ContainerState::Failed { reason },
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // 2. Drain container stdout/stderr pipes into channel log frames.
            for slot in &mut slots {
                if let Some(proc) = &mut slot.running {
                    drain_pipe(
                        &mut proc.stdout,
                        &slot.launch.name,
                        LogStream::Stdout,
                        &mut slot.dropped_out,
                        &mut chan,
                    );
                    drain_pipe(
                        &mut proc.stderr,
                        &slot.launch.name,
                        LogStream::Stderr,
                        &mut slot.dropped_err,
                        &mut chan,
                    );
                }
            }

            // 3. Reap exited containers and schedule backoff restarts.
            while let Some((pid, code)) = sys::reap_any() {
                if let Some(slot) = slots
                    .iter_mut()
                    .find(|s| s.running.as_ref().is_some_and(|r| r.pid == pid))
                {
                    if let Some(mut proc) = slot.running.take() {
                        drain_pipe(
                            &mut proc.stdout,
                            &slot.launch.name,
                            LogStream::Stdout,
                            &mut slot.dropped_out,
                            &mut chan,
                        );
                        drain_pipe(
                            &mut proc.stderr,
                            &slot.launch.name,
                            LogStream::Stderr,
                            &mut slot.dropped_err,
                            &mut chan,
                        );
                    }
                    slot.next_check = None;
                    let elapsed_ms = u64::try_from(now.duration_since(boot_time).as_millis())
                        .unwrap_or(u64::MAX);
                    match slot.restarts.ended(elapsed_ms) {
                        Next::StartIn(ms) => {
                            log_console(&format!(
                                "{}: exited code={code}, restarting in {ms}ms",
                                slot.launch.name
                            ));
                            slot.next_start = now.checked_add(Duration::from_millis(ms));
                            chan.send(&FromGuest::State {
                                container: slot.launch.name.clone(),
                                state: ContainerState::Ended { code },
                            });
                        }
                        Next::Failed => {
                            let reason =
                                format!("exited 5 times in 10 minutes (last code {code})");
                            log_console(&format!("{}: failed: {reason}", slot.launch.name));
                            chan.send(&FromGuest::State {
                                container: slot.launch.name.clone(),
                                state: ContainerState::Failed { reason },
                            });
                        }
                    }
                }
            }

            // 4. Periodic HTTP health checks.
            for slot in &mut slots {
                if slot.running.is_some()
                    && let Some(ch) = &slot.check
                    && slot.next_check.is_some_and(|t| now >= t)
                {
                    slot.next_check = now
                        .checked_add(Duration::from_secs(u64::from(ch.every_s)))
                        .or(Some(now));
                    let ok = http::health_check(ch.http, &ch.path, Duration::from_secs(3));
                    if slot.healthy != Some(ok) {
                        slot.healthy = Some(ok);
                        log_console(&format!(
                            "{}: health check http :{}{}: {}",
                            slot.launch.name,
                            ch.http,
                            ch.path,
                            if ok { "well" } else { "ill" }
                        ));
                        chan.send(&FromGuest::State {
                            container: slot.launch.name.clone(),
                            state: if ok {
                                ContainerState::Well
                            } else {
                                ContainerState::Ill
                            },
                        });
                    }
                }
            }

            // 5. Handle host frames (`Hello`, `Ask`, `Bytes`, `Drop`, `Stop`).
            for frame in chan.poll_frames() {
                match frame {
                    ToGuest::Hello { .. } => {
                        pending.clear();
                        chan.send(&FromGuest::Hello {
                            version: PROTOCOL_VERSION,
                            runner_version: RUNNER_VERSION.to_owned(),
                            description_sha256: desc_sha.clone(),
                        });
                        for slot in &slots {
                            let state = if slot.restarts.failed() {
                                ContainerState::Failed {
                                    reason: "failed".to_owned(),
                                }
                            } else if slot.running.is_some() {
                                match slot.healthy {
                                    Some(true) => ContainerState::Well,
                                    Some(false) => ContainerState::Ill,
                                    None => ContainerState::Up,
                                }
                            } else {
                                ContainerState::Starting
                            };
                            chan.send(&FromGuest::State {
                                container: slot.launch.name.clone(),
                                state,
                            });
                        }
                    }
                    ToGuest::Ask {
                        question,
                        answer,
                        within_ms,
                        head,
                    } => {
                        if pending.len() >= MAX_IN_FLIGHT {
                            chan.send(&FromGuest::Not {
                                question,
                                reason: NotReason::Busy,
                            });
                            continue;
                        }
                        if usize::from(answer) >= desc.answers.len() {
                            chan.send(&FromGuest::Not {
                                question,
                                reason: NotReason::UnknownAnswer,
                            });
                            continue;
                        }
                        pending.insert(
                            question,
                            PendingQuestion {
                                answer_idx: answer,
                                within_ms,
                                head,
                                body: Vec::new(),
                                too_large: false,
                            },
                        );
                    }
                    ToGuest::Bytes {
                        question,
                        last,
                        data,
                    } => {
                        if let Some(q) = pending.get_mut(&question) {
                            if q.body.len().saturating_add(data.len()) > MAX_BODY_BYTES {
                                q.too_large = true;
                                q.body.clear();
                            } else if !q.too_large {
                                q.body.extend_from_slice(&data);
                            }
                        }
                        if last && let Some(q) = pending.remove(&question) {
                            answer_question(question, q, &desc, &mut chan);
                        }
                    }
                    ToGuest::Drop { question } => {
                        pending.remove(&question);
                    }
                    ToGuest::Stop { within_ms } => {
                        stop_within_ms = Some(if within_ms == 0 {
                            DEFAULT_STOP_MS
                        } else {
                            within_ms
                        });
                    }
                }
            }

            // 6. Emit figures every 10s.
            if now.duration_since(last_figures) >= FIGURES_EVERY {
                last_figures = now;
                chan.send(&collect_figures(&desc));
            }

            // 7. Graceful shutdown on `Stop`.
            if let Some(within_ms) = stop_within_ms {
                graceful_stop(&mut slots, &desc, within_ms);
                sys::sync_and_poweroff();
            }

            thread::sleep(Duration::from_millis(50));
        }
    }

    fn read_description() -> Result<(Description, String), String> {
        let dev = sys::resolve_virtio_disk("app")
            .ok_or_else(|| "virtio disk with serial=app not found".to_owned())?;
        let mut f = File::open(&dev).map_err(|e| format!("open {}: {e}", dev.display()))?;
        let mut buf = vec![0u8; MAX_BYTES];
        let mut filled = 0usize;
        while filled < buf.len() {
            let slice = buf
                .get_mut(filled..)
                .ok_or_else(|| "description buffer slice".to_owned())?;
            match f.read(slice) {
                Ok(0) => break,
                Ok(n) => filled = filled.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read {}: {e}", dev.display())),
            }
        }
        let used = buf.get(..filled).unwrap_or_default();
        let end = used.iter().position(|b| *b == 0).unwrap_or(used.len());
        let raw = used.get(..end).unwrap_or_default();
        let desc = Description::read(used).map_err(|e| e.to_string())?;
        let sha = channel::sha256_hex(raw);
        Ok((desc, sha))
    }

    fn prepare_mounts_and_secrets(plan: &Plan) -> Result<(), String> {
        for m in &plan.mounts {
            match m {
                Mount::Image { device, at } => {
                    let serial = device
                        .strip_prefix("/dev/disk/by-id/virtio-")
                        .unwrap_or(device.as_str());
                    let dev = sys::resolve_virtio_disk(serial)
                        .ok_or_else(|| format!("image disk {serial} not found"))?;
                    fs::create_dir_all(at).map_err(|e| format!("mkdir {at}: {e}"))?;
                    let dev_str = dev.to_string_lossy();
                    sys::mount_fs(Some(&dev_str), at, Some("erofs"), MS_RDONLY, None)
                        .map_err(|e| format!("mount erofs {dev_str} -> {at}: {e}"))?;
                }
                Mount::Volume { device, at } => {
                    let serial = device
                        .strip_prefix("/dev/disk/by-id/virtio-")
                        .unwrap_or(device.as_str());
                    let dev = sys::resolve_virtio_disk(serial)
                        .ok_or_else(|| format!("volume disk {serial} not found"))?;
                    fs::create_dir_all(at).map_err(|e| format!("mkdir {at}: {e}"))?;
                    let dev_str = dev.to_string_lossy();
                    if sys::mount_fs(Some(&dev_str), at, Some("ext4"), 0, None).is_err() {
                        // R3: format ONLY if first and last MiB are all zeros!
                        let file =
                            File::open(&dev).map_err(|e| format!("open volume {dev_str}: {e}"))?;
                        let len = sys::block_device_len(&file)
                            .map_err(|e| format!("size of {dev_str}: {e}"))?;
                        let is_blank = blank::is_blank(&file, len)
                            .map_err(|e| format!("blank check on {dev_str}: {e}"))?;
                        if !is_blank {
                            return Err(format!(
                                "volume {serial} could not be mounted and is not blank (R3 refuses to format)"
                            ));
                        }
                        drop(file);
                        format_ext4(&dev_str)?;
                        sys::mount_fs(Some(&dev_str), at, Some("ext4"), 0, None)
                            .map_err(|e| format!("mount formatted ext4 {dev_str} -> {at}: {e}"))?;
                    }
                    fs::create_dir_all(format!("{at}/data"))
                        .map_err(|e| format!("mkdir {at}/data: {e}"))?;
                    fs::create_dir_all(format!("{at}/generated"))
                        .map_err(|e| format!("mkdir {at}/generated: {e}"))?;
                }
            }
        }

        // Generate any missing secret values using getrandom(2).
        for val in &plan.values {
            let p = Path::new(&val.kept);
            if p.exists() {
                continue;
            }
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
            let count = usize::try_from(val.bytes).unwrap_or(32).min(4096);
            let mut raw = vec![0u8; count];
            sys::fill_random(&mut raw).map_err(|e| format!("getrandom {}: {e}", val.name))?;
            // Encode as lowercase hex so password files are always valid UTF-8
            // without NUL or newline characters.
            let mut text = String::with_capacity(count.saturating_mul(2));
            for b in raw {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
                    text.push(char::from(hi));
                }
                if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
                    text.push(char::from(lo));
                }
            }
            fs::write(p, text.as_bytes()).map_err(|e| format!("write secret {}: {e}", val.name))?;
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o444));
        }

        Ok(())
    }

    fn format_ext4(dev: &str) -> Result<(), String> {
        for bin in ["/sbin/mke2fs", "/usr/sbin/mke2fs", "/bin/mke2fs", "mke2fs"] {
            if let Ok(status) = Command::new(bin)
                .args(["-q", "-F", "-t", "ext4", "-m", "0", dev])
                .status()
            {
                if status.success() {
                    return Ok(());
                }
                return Err(format!("mke2fs on {dev} exited with {status}"));
            }
        }
        Err(format!(
            "mke2fs not available in runner initramfs to format {dev}"
        ))
    }

    fn start_slot(
        launch: &Launch,
        hostname: &str,
        resolv_conf: &str,
    ) -> io::Result<SpawnedContainer> {
        let passwd_text =
            fs::read_to_string(format!("{}/etc/passwd", launch.image)).unwrap_or_default();
        let group_text =
            fs::read_to_string(format!("{}/etc/group", launch.image)).unwrap_or_default();
        let ids = passwd::resolve(&launch.user, &passwd_text, &group_text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        sys::spawn_container(launch, &ids, hostname, resolv_conf)
    }

    fn drain_pipe(
        file: &mut File,
        container: &str,
        stream: LogStream,
        dropped: &mut u64,
        chan: &mut Channel,
    ) {
        let mut buf = [0u8; MAX_LOG_TEXT];
        for _ in 0..4 {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let text = buf.get(..n).unwrap_or_default().to_vec();
                    if matches!(stream, LogStream::Stderr) {
                        for line in String::from_utf8_lossy(&text).lines().take(8) {
                            if !line.trim().is_empty() {
                                log_console(&format!("{container} [stderr]: {line}"));
                            }
                        }
                    }
                    let prev_dropped = *dropped;
                    *dropped = 0;
                    chan.send(&FromGuest::Log {
                        container: container.to_owned(),
                        stream,
                        dropped: prev_dropped,
                        text,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn answer_question(
        question: u64,
        pending: PendingQuestion,
        desc: &Description,
        chan: &mut Channel,
    ) {
        if pending.too_large {
            chan.send(&FromGuest::Not {
                question,
                reason: NotReason::TooLarge,
            });
            return;
        }
        let Some(ans) = desc.answers.get(usize::from(pending.answer_idx)) else {
            chan.send(&FromGuest::Not {
                question,
                reason: NotReason::UnknownAnswer,
            });
            return;
        };
        let path = match channel::substitute_path(&ans.path, pending.head.param.as_deref()) {
            Ok(p) => p,
            Err(reason) => {
                chan.send(&FromGuest::Not { question, reason });
                return;
            }
        };
        let timeout_ms = pending.within_ms.min(ans.within_ms).max(100);
        let req = http::Request {
            method: &ans.method,
            port: ans.port,
            path: &path,
            idempotency_key: Some(&pending.head.key),
            content_type: (!pending.head.content_type.is_empty())
                .then_some(pending.head.content_type.as_str()),
            body: &pending.body,
            timeout: Duration::from_millis(u64::from(timeout_ms)),
        };
        match http::send(&req) {
            Ok(resp) => {
                chan.send(&FromGuest::Answer {
                    question,
                    status: resp.status,
                    content_type: resp.content_type,
                });
                if resp.body.is_empty() {
                    chan.send(&FromGuest::Bytes {
                        question,
                        last: true,
                        data: Vec::new(),
                    });
                } else {
                    let total = resp.body.len();
                    let mut off = 0usize;
                    while off < total {
                        let end = off.saturating_add(MAX_CHUNK).min(total);
                        let last = end == total;
                        let chunk = resp.body.get(off..end).unwrap_or_default().to_vec();
                        chan.send(&FromGuest::Bytes {
                            question,
                            last,
                            data: chunk,
                        });
                        off = end;
                    }
                }
            }
            Err(reason) => {
                chan.send(&FromGuest::Not { question, reason });
            }
        }
    }

    fn collect_figures(desc: &Description) -> FromGuest {
        let memory_bytes = read_memory_used_bytes();
        let cpu_ms = read_cpu_ms();
        let volumes = desc
            .volumes
            .iter()
            .filter_map(|v| {
                let (used_bytes, free_bytes) =
                    sys::stat_volume(&format!("{}/volumes/{v}", plan::RUN))?;
                Some(VolumeFigure {
                    name: v.clone(),
                    used_bytes,
                    free_bytes,
                })
            })
            .collect();
        FromGuest::Figures {
            memory_bytes,
            cpu_ms,
            volumes,
        }
    }

    fn read_memory_used_bytes() -> u64 {
        let Ok(text) = fs::read_to_string("/proc/meminfo") else {
            return 0;
        };
        let mut total_kib = 0u64;
        let mut avail_kib = 0u64;
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            match (
                parts.next(),
                parts.next().and_then(|v| v.parse::<u64>().ok()),
            ) {
                (Some("MemTotal:"), Some(v)) => total_kib = v,
                (Some("MemAvailable:"), Some(v)) => avail_kib = v,
                _ => {}
            }
        }
        total_kib.saturating_sub(avail_kib).saturating_mul(1024)
    }

    fn read_cpu_ms() -> u64 {
        let Ok(text) = fs::read_to_string("/proc/stat") else {
            return 0;
        };
        let Some(first) = text.lines().next() else {
            return 0;
        };
        let mut fields = first.split_whitespace();
        if fields.next() != Some("cpu") {
            return 0;
        }
        let nums: Vec<u64> = fields.filter_map(|s| s.parse::<u64>().ok()).collect();
        let user = nums.first().copied().unwrap_or(0);
        let nice = nums.get(1).copied().unwrap_or(0);
        let sys = nums.get(2).copied().unwrap_or(0);
        // USER_HZ is 100 on Linux x86_64/aarch64 -> 10 ms per tick.
        user.saturating_add(nice)
            .saturating_add(sys)
            .saturating_mul(10)
    }

    fn graceful_stop(slots: &mut [ContainerSlot], desc: &Description, within_ms: u32) {
        for slot in slots.iter() {
            if let Some(proc) = &slot.running {
                let _ = sys::send_signal(proc.pid, SIGTERM);
            }
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(u64::from(within_ms)))
            .unwrap_or_else(Instant::now);
        while Instant::now() < deadline {
            while let Some((pid, _)) = sys::reap_any() {
                if let Some(slot) = slots
                    .iter_mut()
                    .find(|s| s.running.as_ref().is_some_and(|r| r.pid == pid))
                {
                    slot.running = None;
                }
            }
            if slots.iter().all(|s| s.running.is_none()) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        for slot in slots.iter() {
            if let Some(proc) = &slot.running {
                let _ = sys::send_signal(proc.pid, SIGKILL);
            }
        }
        thread::sleep(Duration::from_millis(100));
        for v in &desc.volumes {
            let _ = sys::umount_lazy(&format!("{}/volumes/{v}", plan::RUN));
        }
    }
}
