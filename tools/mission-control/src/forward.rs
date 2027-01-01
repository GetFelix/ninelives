//! Built-in one-click dev-cluster localhost port-forwarder for Mission Control desktop.
//!
//! Embeds [`scripts/dev_forward.py`] so even a standalone macOS `.dmg` or Linux
//! AppImage build can forward a guest VM's VLAN/LAN TCP port to `127.0.0.1` over
//! `~/.ninelives-dev/run/switch.sock` and open the app directly in the user's
//! browser with zero terminal commands.

/// Whether a local dev-cluster switch socket is present on this machine.
#[cfg(all(feature = "desktop", unix))]
pub(crate) fn dev_switch_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("NINELIVES_DEV")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".ninelives-dev"))
        })?;
    let sock = base.join("run").join("switch.sock");
    sock.exists().then_some(sock)
}

#[cfg(not(all(feature = "desktop", unix)))]
#[allow(dead_code)]
pub(crate) fn dev_switch_available() -> bool {
    false
}

#[cfg(all(feature = "desktop", unix))]
pub(crate) fn dev_switch_available() -> bool {
    dev_switch_path().is_some()
}

/// Parameters required to start a localhost port-forwarder to a guest VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForwardTarget {
    pub(crate) vm: String,
    pub(crate) target_ip: String,
    pub(crate) gateway_ip: String,
    pub(crate) vlan: Option<u16>,
    pub(crate) target_mac: Option<String>,
    pub(crate) remote_port: u16,
    pub(crate) local_port: u16,
    pub(crate) url: String,
}

#[cfg(all(feature = "desktop", unix))]
mod native {
    use std::collections::BTreeMap;
    use std::net::{SocketAddr, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use super::{ForwardTarget, dev_switch_path};

    const DEV_FORWARD_PY: &str = include_str!("../../../scripts/dev_forward.py");

    struct ActiveForward {
        child: Child,
        local_port: u16,
        url: String,
    }

    fn registry() -> &'static Mutex<BTreeMap<(String, u16), ActiveForward>> {
        static REG: OnceLock<Mutex<BTreeMap<(String, u16), ActiveForward>>> = OnceLock::new();
        REG.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    fn prune_exited(map: &mut BTreeMap<(String, u16), ActiveForward>) {
        map.retain(|_, entry| matches!(entry.child.try_wait(), Ok(None)));
    }

    pub(crate) fn active_url(vm: &str, remote_port: u16) -> Option<String> {
        let mut map = registry().lock().ok()?;
        prune_exited(&mut map);
        map.get(&(vm.to_string(), remote_port))
            .map(|e| e.url.clone())
    }

    pub(crate) fn stop(vm: &str, remote_port: u16) {
        if let Ok(mut map) = registry().lock()
            && let Some(mut entry) = map.remove(&(vm.to_string(), remote_port))
        {
            let _ = entry.child.kill();
            let _ = entry.child.wait();
        }
    }

    pub(crate) fn open_browser(url: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        let status = Command::new("open").arg(url).status();
        #[cfg(not(target_os = "macos"))]
        let status = Command::new("xdg-open").arg(url).status();
        match status {
            Ok(s) if s.success() => Ok(()),
            Ok(s) => Err(format!("browser launcher exited with {s}")),
            Err(e) => Err(format!("could not open browser: {e}")),
        }
    }

    /// Starts (or reuses) a managed `dev_forward.py` process for `target`, waits
    /// briefly for `127.0.0.1:<local_port>` to listen, and opens `target.url`
    /// in the system browser.
    pub(crate) fn start_and_open(target: &ForwardTarget) -> Result<String, String> {
        let key = (target.vm.clone(), target.remote_port);
        {
            let mut map = registry()
                .lock()
                .map_err(|_| "forwarder state lock poisoned".to_string())?;
            prune_exited(&mut map);
            if let Some(existing) = map.get(&key) {
                let url = existing.url.clone();
                drop(map);
                open_browser(&url)?;
                return Ok(url);
            }
        }

        let Some(sock) = dev_switch_path() else {
            return Err(
                "Local dev cluster switch (~/.ninelives-dev/run/switch.sock) was not found."
                    .to_string(),
            );
        };

        let port_spec = if target.remote_port == target.local_port {
            target.remote_port.to_string()
        } else {
            format!("{}:{}", target.remote_port, target.local_port)
        };

        let mut cmd = Command::new("python3");
        cmd.arg("-c")
            .arg(DEV_FORWARD_PY)
            .arg("--switch")
            .arg(&sock)
            .arg("--target-ip")
            .arg(&target.target_ip)
            .arg("--local-ip")
            .arg(&target.gateway_ip);
        if let Some(vlan) = target.vlan {
            cmd.arg("--vlan").arg(vlan.to_string());
        }
        if let Some(mac) = &target.target_mac
            && !mac.is_empty()
        {
            cmd.arg("--target-mac").arg(mac);
        }
        cmd.arg(&port_spec)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("could not launch python3 port-forwarder: {e}"))?;

        let addr: SocketAddr = ([127, 0, 0, 1], target.local_port).into();
        let started = Instant::now();
        let mut ready = false;
        while started.elapsed() < Duration::from_secs(3) {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!(
                    "port-forwarder exited early ({status}); is port {} already in use?",
                    target.local_port
                ));
            }
            if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "timed out waiting for 127.0.0.1:{} to listen",
                target.local_port
            ));
        }

        let url = target.url.clone();
        {
            let mut map = registry()
                .lock()
                .map_err(|_| "forwarder state lock poisoned".to_string())?;
            map.insert(
                key,
                ActiveForward {
                    child,
                    local_port: target.local_port,
                    url: url.clone(),
                },
            );
        }

        let _ = open_browser(&url);
        Ok(url)
    }

    #[allow(dead_code)]
    pub(crate) fn active_local_port(vm: &str, remote_port: u16) -> Option<u16> {
        let mut map = registry().lock().ok()?;
        prune_exited(&mut map);
        map.get(&(vm.to_string(), remote_port))
            .map(|e| e.local_port)
    }
}

#[cfg(all(feature = "desktop", unix))]
pub(crate) use native::{active_url, start_and_open, stop};

#[cfg(not(all(feature = "desktop", unix)))]
#[allow(dead_code)]
pub(crate) fn active_url(_vm: &str, _remote_port: u16) -> Option<String> {
    None
}

#[cfg(not(all(feature = "desktop", unix)))]
#[allow(dead_code)]
pub(crate) fn start_and_open(_target: &ForwardTarget) -> Result<String, String> {
    Err(
        "One-click localhost forwarding is available in the desktop Mission Control app."
            .to_string(),
    )
}

#[cfg(not(all(feature = "desktop", unix)))]
#[allow(dead_code)]
pub(crate) fn stop(_vm: &str, _remote_port: u16) {}
