#!/usr/bin/env python3
"""Local dev-cluster HTTP Host-header web gateway (`*.localhost`) over dev_switch.

  dev_web_gateway.py --switch PATH [--bind 127.0.0.1] [--port 8080]
                     [--fx PATH] [--nl-web PATH] [--routes-out PATH]
                     [--engine auto|nl-web|python] [--refresh-secs 3]

Routes incoming HTTP requests on `127.0.0.1:<port>` by `Host` header (stripping
`:port`, e.g. `openbao.localhost:8080` -> `openbao.localhost`) straight into
guest VMs running on the dev cluster's VLAN (`app-net` VLAN 120 or untagged LAN)
via `dev_forward.SwitchForwarder` userspace tunnels over `dev_switch.sock` —
with zero `/etc/hosts` edits and no separate `tools/cluster.sh forward` terminal
per web app.

Discovers routes from two sources (refreshed periodically and on cache miss):
  1. Explicit `/web/<host>` specs from admission (`fx web ls --json`)
  2. Auto-discovered HTTP Library app VMs from IPAM (`/proc/ipam`), such as:
       - `openbao.localhost` -> `openbao-vault:8200` (OpenBao UI `/ui/`)
       - `forgejo.localhost` -> `repo-forgejo:3000` (Forgejo Git `/`)
       - `caddy.localhost`   -> `web-caddy:80` (Caddy `/`)

When `--nl-web` points to a compiled `nl-web` binary (from `kit/bin/nl-web`)
and `--engine` is `auto` or `nl-web`, manages the VLAN tunnels + live
`web-routes.json` hot-reload file and supervises `nl-web --dev-http` on
`127.0.0.1:<port>`. Otherwise runs the built-in stdlib Python HTTP/1.1 Host
router directly.

Standard library only (Python 3.9+, macOS and Linux).
"""
from __future__ import annotations

import argparse
import dataclasses
import html
import json
import os
import pathlib
import re
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
from typing import Callable, Iterable

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import dev_forward  # noqa: E402

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 8080
DEFAULT_REFRESH_SECS = 3.0
MAX_HEAD_BYTES = 64 * 1024
MAX_BODY_BYTES = 64 * 1024 * 1024
CLIENT_TIMEOUT = 15.0
UPSTREAM_TIMEOUT = 15.0

# Known Library HTTP web apps: (vm substring, short *.localhost label, guest port, default path).
KNOWN_WEB_APPS: tuple[tuple[str, str, int, str], ...] = (
    ("openbao", "openbao", 8200, "/ui/"),
    ("vault", "openbao", 8200, "/ui/"),
    ("forgejo", "forgejo", 3000, "/"),
    ("caddy", "caddy", 80, "/"),
)

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOP_BY_HOP = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
})
_STATUS_REASONS = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


def valid_dns_host(name: str) -> bool:
    """RFC 1123 lowercase multi-label hostname check matching `system/web/src/host.rs`."""
    if not name or len(name) > 246 or "." not in name:
        return False
    labels = name.split(".")
    if labels[-1].isdigit():
        return False
    return all(_HOST_LABEL_RE.match(label) is not None for label in labels)


def normalize_host(raw: str | None) -> str | None:
    """Normalize an HTTP Host header: strip `:port` and trailing `.`, lowercase."""
    if raw is None:
        return None
    text = raw.strip()
    if not text or any(c.isspace() or ord(c) < 0x20 for c in text):
        return None
    if ":" in text:
        host_part, port_part = text.rsplit(":", 1)
        if not port_part.isdigit():
            return None
        text = host_part
    text = text.rstrip(".").lower()
    if text in ("localhost", "127.0.0.1"):
        return text
    return text if valid_dns_host(text) else None


def extract_host_port(raw: str | None) -> str | None:
    """Return numeric port string from Host header if present."""
    if not raw or ":" not in raw:
        return None
    _, port = raw.strip().rsplit(":", 1)
    return port if port.isdigit() and 1 <= int(port) <= 65535 else None


@dataclasses.dataclass(frozen=True)
class WebRoute:
    """One resolved `Host` -> guest VM HTTP route."""

    host: str
    vm: str
    port: int
    endpoint: dev_forward.VmEndpoint | None
    source: str  # "web-spec" or "auto"
    default_path: str = "/"
    primary: bool = True
    spec: dict | None = None

    def url(self, listen_port: int) -> str:
        port_part = "" if listen_port == 80 else f":{listen_port}"
        path = self.default_path if self.default_path.startswith("/") else f"/{self.default_path}"
        return f"http://{self.host}{port_part}{path}"


def parse_all_ipam_endpoints(records: Iterable[dict]) -> dict[str, dev_forward.VmEndpoint]:
    """Fold `/proc/ipam` records into `{vm_name: VmEndpoint}` preferring VLAN/LAN over tunnels."""
    networks: dict[str, dict] = {}
    leases: dict[tuple[str, str], dict] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        key = dev_forward._decode_bytes_field(rec.get("key"))
        if not key:
            continue
        text = dev_forward._decode_bytes_field(rec.get("payload"))
        if not text:
            if key.startswith("network/"):
                networks.pop(key[len("network/"):], None)
            elif key.startswith("lease/"):
                parts = key.split("/", 2)
                if len(parts) == 3:
                    leases.pop((parts[1], parts[2]), None)
            continue
        try:
            body = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(body, dict):
            continue
        if key.startswith("network/"):
            networks[key[len("network/"):]] = body
        elif key.startswith("lease/"):
            parts = key.split("/", 2)
            if len(parts) == 3:
                leases[(parts[1], parts[2])] = body

    by_vm: dict[str, dev_forward.VmEndpoint] = {}
    for (vm_name, _card), lease in sorted(leases.items()):
        addr = lease.get("address")
        if not addr or lease.get("refused"):
            continue
        net_name = str(lease.get("network", ""))
        net = networks.get(net_name)
        if not net:
            continue
        subnet = str(net.get("subnet", ""))
        if not subnet:
            continue
        try:
            gw = dev_forward.pick_local_ip(subnet, str(addr), net.get("gateway"))
        except ValueError:
            continue
        ep = dev_forward.VmEndpoint(
            vm=vm_name,
            network=net_name,
            kind=str(net.get("kind", "private")),
            vlan=int(net.get("vlan", 0)),
            ip=str(addr),
            mac=str(lease.get("mac", "")),
            gateway=gw,
            subnet=subnet,
        )
        prev = by_vm.get(vm_name)
        if prev is None or (prev.is_tunnel and not ep.is_tunnel):
            by_vm[vm_name] = ep
    return by_vm


def parse_web_ls_json(raw: str | dict) -> dict[str, dict]:
    """Parse `fx web ls --json` output (or a flat host -> spec mapping) into `{host: spec}`."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            return {}
    elif isinstance(raw, dict):
        doc = raw
    else:
        return {}

    if not isinstance(doc, dict):
        return {}

    addresses = doc.get("addresses")
    if isinstance(addresses, dict):
        out: dict[str, dict] = {}
        for host, entry in addresses.items():
            norm = normalize_host(host)
            if not norm or not isinstance(entry, dict):
                continue
            spec = entry.get("spec") if isinstance(entry.get("spec"), dict) else entry
            if isinstance(spec, dict):
                out[norm] = spec
        return out

    out = {}
    for host, spec in doc.items():
        norm = normalize_host(host)
        if norm and isinstance(spec, dict):
            out[norm] = spec
    return out


def _guess_web_app(vm_name: str) -> tuple[str, int, str] | None:
    low = vm_name.lower()
    for needle, alias, port, default_path in KNOWN_WEB_APPS:
        if needle in low:
            return alias, port, default_path
    return None


def _sanitize_label(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return cleaned[:63].strip("-")


def build_routes(
    ipam_endpoints: dict[str, dev_forward.VmEndpoint],
    web_specs: dict[str, dict] | None = None,
) -> dict[str, WebRoute]:
    """Combine explicit `/web/<host>` specs and auto-discovered Library HTTP app VMs."""
    routes: dict[str, WebRoute] = {}

    # 1. Explicit `/web/<host>` specs from admission take highest priority.
    for host, spec in sorted((web_specs or {}).items()):
        norm = normalize_host(host)
        if not norm or not valid_dns_host(norm):
            continue
        pages = spec.get("pages")
        if not isinstance(pages, dict):
            continue
        to = str(pages.get("to") or "").strip()
        try:
            port = int(pages.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not to or not (1 <= port <= 65535):
            continue
        app = str(spec.get("app") or "").strip()
        full_vm = f"{app}-{to}" if app else to
        if full_vm in ipam_endpoints:
            resolved_vm = full_vm
            ep = ipam_endpoints[full_vm]
        elif to in ipam_endpoints:
            resolved_vm = to
            ep = ipam_endpoints[to]
        else:
            resolved_vm = full_vm
            ep = None
        routes[norm] = WebRoute(
            host=norm,
            vm=resolved_vm,
            port=port,
            endpoint=ep,
            source="web-spec",
            default_path="/",
            primary=True,
            spec=spec,
        )

    # 2. Auto-discover known HTTP Library app VMs from IPAM leases, preferring
    #    reachable VLAN/LAN endpoints over isolated private tunnels.
    for vm_name, ep in sorted(ipam_endpoints.items(), key=lambda kv: (kv[1].is_tunnel, kv[0])):
        guess = _guess_web_app(vm_name)
        if guess is None:
            continue
        alias, port, default_path = guess
        short_host = f"{alias}.localhost"
        vm_label = _sanitize_label(vm_name)
        vm_host = f"{vm_label}.localhost" if vm_label else ""
        synth_spec = {
            "app": alias,
            "pages": {"to": vm_name, "port": port},
            "who": "anyone",
            "recorded": False,
        }
        added_short = False
        if short_host not in routes:
            routes[short_host] = WebRoute(
                host=short_host,
                vm=vm_name,
                port=port,
                endpoint=ep,
                source="auto",
                default_path=default_path,
                primary=True,
                spec=synth_spec,
            )
            added_short = True
        if vm_host and vm_host != short_host and vm_host not in routes and valid_dns_host(vm_host):
            routes[vm_host] = WebRoute(
                host=vm_host,
                vm=vm_name,
                port=port,
                endpoint=ep,
                source="auto",
                default_path=default_path,
                primary=not added_short,
                spec=synth_spec,
            )

    return routes


def render_nl_web_routes_doc(
    routes: dict[str, WebRoute],
    vm_leases: dict[tuple[str, int], str],
) -> dict:
    """Build the structured JSON document consumed by `nl-web --routes-file`."""
    out_routes: dict[str, dict] = {}
    out_leases: dict[str, str] = {}
    for host, route in sorted(routes.items()):
        if not valid_dns_host(host):
            continue
        spec = route.spec or {
            "app": _sanitize_label(route.vm) or "app",
            "pages": {"to": route.vm, "port": route.port},
            "who": "anyone",
            "recorded": False,
        }
        out_routes[host] = spec
        addr = vm_leases.get((route.vm, route.port))
        if addr:
            out_leases[f"{route.vm}:{route.port}"] = addr
            pages = spec.get("pages")
            if isinstance(pages, dict):
                to = str(pages.get("to") or "")
                app = str(spec.get("app") or "")
                if app and to:
                    out_leases[f"{app}-{to}:{route.port}"] = addr
                if to:
                    out_leases[f"{to}:{route.port}"] = addr
    return {"routes": out_routes, "vm_leases": out_leases}


class TunnelPool:
    """Manages per-VM `SwitchForwarder` userspace VLAN tunnels on ephemeral loopback ports."""

    def __init__(self, switch_path: pathlib.Path, *, verbose: bool = False):
        self.switch_path = switch_path
        self.verbose = verbose
        self._lock = threading.Lock()
        # key = (target_ip, wire_vlan, remote_port)
        self._entries: dict[
            tuple[str, int | None, int],
            tuple[dev_forward.SwitchForwarder, threading.Thread, int, bytes | None],
        ] = {}
        self._mac_seq = 1

    def _alloc_mac(self) -> bytes:
        # Locally administered unicast range 02:00:4e:4c:fe:01.. (decrementing
        # byte 4 every 255 tunnels), completely disjoint from dev_switch (00:01),
        # machines (52:54:00:4e:4c:xx), and standalone dev_forward (ff:01).
        n = self._mac_seq
        self._mac_seq += 1
        hi = 0xFE - (((n - 1) // 255) & 0x3F)
        lo = ((n - 1) % 255) + 1
        return bytes([0x02, 0x00, 0x4E, 0x4C, hi, lo])

    def ensure_tunnel(
        self,
        endpoint: dev_forward.VmEndpoint,
        remote_port: int,
    ) -> tuple[str, int, dev_forward.SwitchForwarder]:
        key = (endpoint.ip, endpoint.wire_vlan, remote_port)
        target_mac = dev_forward.parse_mac(endpoint.mac) if endpoint.mac else None
        with self._lock:
            existing = self._entries.get(key)
            if existing is not None:
                fwd, thr, local_port, old_mac = existing
                if thr.is_alive() and not fwd.stopping and old_mac == target_mac:
                    return "127.0.0.1", local_port, fwd
                self._close_locked(key)

            proxy_mac = self._alloc_mac()
            fwd = dev_forward.SwitchForwarder(
                self.switch_path,
                endpoint.ip,
                endpoint.gateway,
                [(remote_port, 0)],
                vlan=endpoint.wire_vlan,
                target_mac=target_mac,
                bind="127.0.0.1",
                proxy_mac=proxy_mac,
            )
            fwd.verbose = self.verbose
            local_port = fwd.bound_ports()[0][1]
            thr = threading.Thread(
                target=self._run_forwarder,
                args=(fwd,),
                name=f"nl-web-tunnel-{endpoint.ip}:{remote_port}",
                daemon=True,
            )
            thr.start()
            self._entries[key] = (fwd, thr, local_port, target_mac)
            return "127.0.0.1", local_port, fwd

    @staticmethod
    def _run_forwarder(fwd: dev_forward.SwitchForwarder) -> None:
        try:
            fwd.run()
        finally:
            fwd.close()

    def _close_locked(self, key: tuple[str, int | None, int]) -> None:
        entry = self._entries.pop(key, None)
        if entry is None:
            return
        fwd, thr, _, _ = entry
        fwd.stop()
        thr.join(timeout=1.5)

    def prune(self, active_keys: set[tuple[str, int | None, int]]) -> None:
        with self._lock:
            stale = [k for k in self._entries if k not in active_keys]
            for k in stale:
                self._close_locked(k)

    def close(self) -> None:
        with self._lock:
            for k in list(self._entries):
                self._close_locked(k)


class RouteDiscovery:
    """Fetches and caches IPAM + `/web/<host>` routes from the running dev cluster."""

    def __init__(
        self,
        fetcher: Callable[[], tuple[dict[str, dev_forward.VmEndpoint], dict[str, dict]]],
        *,
        min_refresh_gap: float = 0.5,
    ):
        self._fetcher = fetcher
        self._min_refresh_gap = min_refresh_gap
        self._lock = threading.Lock()
        self._routes: dict[str, WebRoute] = {}
        self._last_refresh = 0.0

    def snapshot(self) -> dict[str, WebRoute]:
        with self._lock:
            return dict(self._routes)

    def refresh(self, *, force: bool = False) -> dict[str, WebRoute]:
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._last_refresh) < self._min_refresh_gap:
                return dict(self._routes)
            self._last_refresh = now
        try:
            endpoints, web_specs = self._fetcher()
            built = build_routes(endpoints, web_specs)
        except Exception as e:
            print(f"[web-gateway] route refresh failed: {e}", file=sys.stderr, flush=True)
            return self.snapshot()
        with self._lock:
            self._routes = built
            return dict(self._routes)


def make_fx_fetcher(
    fx_bin: pathlib.Path,
    fx_env: dict[str, str] | None = None,
) -> Callable[[], tuple[dict[str, dev_forward.VmEndpoint], dict[str, dict]]]:
    """Build a discovery callback backed by `fx cat /proc/ipam` and `fx web ls --json`."""
    env = dict(os.environ if fx_env is None else fx_env)

    def fetch() -> tuple[dict[str, dev_forward.VmEndpoint], dict[str, dict]]:
        endpoints: dict[str, dev_forward.VmEndpoint] = {}
        web_specs: dict[str, dict] = {}

        ipam = subprocess.run(
            [str(fx_bin), "cat", "/proc/ipam", "--last", "500", "--json"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if ipam.returncode == 0 and ipam.stdout.strip():
            try:
                records = json.loads(ipam.stdout).get("records", [])
                endpoints = parse_all_ipam_endpoints(records)
            except json.JSONDecodeError:
                pass

        web_ls = subprocess.run(
            [str(fx_bin), "web", "ls", "--json"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if web_ls.returncode == 0 and web_ls.stdout.strip():
            web_specs = parse_web_ls_json(web_ls.stdout)

        return endpoints, web_specs

    return fetch


def _read_http_request(conn: socket.socket) -> tuple[str, str, str, list[tuple[str, str]], bytes] | None:
    """Read and validate one HTTP/1.1 request from a client socket."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) >= MAX_HEAD_BYTES:
            raise ValueError("headers-too-large")
        chunk = conn.recv(4096)
        if not chunk:
            if not buf:
                return None
            raise ValueError("incomplete-head")
        buf += chunk

    head_end = buf.index(b"\r\n\r\n")
    head_bytes = bytes(buf[:head_end])
    body = bytearray(buf[head_end + 4 :])
    try:
        head_str = head_bytes.decode("latin-1")
    except UnicodeDecodeError as e:
        raise ValueError("bad-head") from e

    lines = head_str.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise ValueError("bad-request-line")
    method, target, version = parts
    if not method.isalpha() or not target.startswith("/") or version not in ("HTTP/1.1", "HTTP/1.0"):
        raise ValueError("bad-request-line")

    headers: list[tuple[str, str]] = []
    content_length: int | None = None
    has_te = False
    for line in lines[1:]:
        if ":" not in line:
            raise ValueError("bad-header")
        k, v = line.split(":", 1)
        name = k.strip()
        val = v.strip()
        low = name.lower()
        if low == "content-length":
            if content_length is not None or not val.isdigit():
                raise ValueError("bad-content-length")
            content_length = int(val)
        elif low == "transfer-encoding":
            has_te = True
        headers.append((name, val))

    if has_te and content_length is not None:
        raise ValueError("ambiguous-framing")

    if content_length is not None:
        if content_length > MAX_BODY_BYTES:
            raise ValueError("payload-too-large")
        while len(body) < content_length:
            chunk = conn.recv(min(65536, content_length - len(body)))
            if not chunk:
                raise ValueError("truncated-body")
            body += chunk
        del body[content_length:]

    return method, target, version, headers, bytes(body)


def _send_response(
    conn: socket.socket,
    status: int,
    body: bytes,
    *,
    content_type: str = "text/plain; charset=utf-8",
    extra_headers: list[tuple[str, str]] | None = None,
) -> None:
    reason = _STATUS_REASONS.get(status, "Status")
    lines = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "Connection: close",
    ]
    for k, v in extra_headers or []:
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    conn.sendall(head + body)


def _render_routes_page(
    title: str,
    subtitle: str,
    routes: dict[str, WebRoute],
    listen_port: int,
    *,
    want_html: bool,
) -> tuple[str, bytes]:
    primary = [r for r in routes.values() if r.primary]
    primary.sort(key=lambda r: r.host)
    if want_html:
        if primary:
            items = "\n".join(
                f'      <li><a href="{html.escape(r.url(listen_port))}">{html.escape(r.url(listen_port))}</a> '
                f'<small>({html.escape(r.vm)}:{r.port}, {html.escape(r.source)})</small></li>'
                for r in primary
            )
            section = f"    <ul>\n{items}\n    </ul>"
        else:
            section = (
                "    <p>No web apps are currently active. Start an app from Mission Control "
                "or open a route with <code>tools/cluster.sh fx web open &lt;name&gt;.localhost ...</code>.</p>"
            )
        page = (
            "<!doctype html>\n"
            "<html><head><meta charset='utf-8'>"
            f"<title>{html.escape(title)}</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1.25rem;"
            "color:#18181b;line-height:1.5}code{background:#f4f4f5;padding:.1rem .35rem;border-radius:4px}"
            "a{color:#0f62fe}</style></head><body>\n"
            f"  <h1>{html.escape(title)}</h1>\n"
            f"  <p>{html.escape(subtitle)}</p>\n"
            f"{section}\n"
            "</body></html>\n"
        )
        return "text/html; charset=utf-8", page.encode("utf-8")

    lines = [title, subtitle, ""]
    if primary:
        lines.append("Active *.localhost routes:")
        for r in primary:
            lines.append(f"  - {r.url(listen_port)}  -> {r.vm}:{r.port} ({r.source})")
    else:
        lines.append("No active *.localhost web routes yet.")
        lines.append("Start a Library app in Mission Control or run `tools/cluster.sh fx web open <name>.localhost ...`.")
    return "text/plain; charset=utf-8", ("\n".join(lines) + "\n").encode("utf-8")


def _render_booting_503(
    route: WebRoute,
    detail: str,
    *,
    want_html: bool,
) -> tuple[str, bytes]:
    title = f"{route.host} is still starting"
    if want_html:
        page = (
            "<!doctype html>\n"
            "<html><head><meta charset='utf-8'>"
            "<meta http-equiv='refresh' content='3'>"
            f"<title>{html.escape(title)}</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1.25rem;"
            "color:#18181b;line-height:1.5}code{background:#f4f4f5;padding:.1rem .35rem;border-radius:4px}</style>"
            "</head><body>\n"
            f"  <h1>{html.escape(title)}</h1>\n"
            f"  <p>VM <code>{html.escape(route.vm)}:{route.port}</code> is not accepting HTTP connections yet: "
            f"{html.escape(detail)}</p>\n"
            "  <p>This page refreshes automatically every 3 seconds.</p>\n"
            "</body></html>\n"
        )
        return "text/html; charset=utf-8", page.encode("utf-8")
    msg = (
        f"503 Service Unavailable: {route.host} ({route.vm}:{route.port}) is still starting.\n"
        f"{detail}\n"
        "Retry in a few seconds.\n"
    )
    return "text/plain; charset=utf-8", msg.encode("utf-8")


class _GatewayTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], gateway: "DevWebGateway"):
        self.gateway = gateway
        super().__init__(server_address, _GatewayHandler)


class _GatewayHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        conn.settimeout(CLIENT_TIMEOUT)
        gw: DevWebGateway = self.server.gateway  # type: ignore[attr-defined]
        gw.handle_client(conn, self.client_address[0])


class DevWebGateway:
    """Built-in stdlib Python VLAN-backed HTTP Host-header reverse proxy."""

    def __init__(
        self,
        switch_path: pathlib.Path,
        discovery: RouteDiscovery,
        *,
        bind: str = DEFAULT_BIND,
        port: int = DEFAULT_PORT,
        refresh_secs: float = DEFAULT_REFRESH_SECS,
        verbose: bool = False,
        upstream_timeout: float = UPSTREAM_TIMEOUT,
    ):
        self.switch_path = switch_path
        self.discovery = discovery
        self.bind = bind
        self.requested_port = port
        self.refresh_secs = refresh_secs
        self.verbose = verbose
        self.upstream_timeout = upstream_timeout
        self.tunnels = TunnelPool(switch_path, verbose=verbose)
        self.server = _GatewayTCPServer((bind, port), self)
        self.listen_port: int = self.server.server_address[1]
        self._stop_event = threading.Event()
        self._refresh_thread: threading.Thread | None = None
        self._serve_thread: threading.Thread | None = None

    def start(self) -> None:
        self.discovery.refresh(force=True)
        self._refresh_thread = threading.Thread(
            target=self._refresh_loop,
            name="nl-web-refresh",
            daemon=True,
        )
        self._refresh_thread.start()
        self._serve_thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="nl-web-http",
            daemon=True,
        )
        self._serve_thread.start()

    def serve_forever(self) -> None:
        self.discovery.refresh(force=True)
        self._refresh_thread = threading.Thread(
            target=self._refresh_loop,
            name="nl-web-refresh",
            daemon=True,
        )
        self._refresh_thread.start()
        try:
            self.server.serve_forever(poll_interval=0.2)
        finally:
            self.close()

    def stop(self, *_) -> None:
        self._stop_event.set()
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def close(self) -> None:
        self._stop_event.set()
        self.server.shutdown()
        self.server.server_close()
        if self._serve_thread is not None:
            self._serve_thread.join(timeout=2)
        if self._refresh_thread is not None:
            self._refresh_thread.join(timeout=2)
        self.tunnels.close()

    def _refresh_loop(self) -> None:
        while not self._stop_event.wait(self.refresh_secs):
            routes = self.discovery.refresh(force=True)
            active = {
                (r.endpoint.ip, r.endpoint.wire_vlan, r.port)
                for r in routes.values()
                if r.endpoint is not None and not r.endpoint.is_tunnel
            }
            self.tunnels.prune(active)

    def handle_client(self, conn: socket.socket, client_ip: str) -> None:
        try:
            parsed = _read_http_request(conn)
        except ValueError as e:
            code = {
                "headers-too-large": 431,
                "payload-too-large": 413,
            }.get(str(e), 400)
            _send_response(conn, code, f"Bad request ({e}).\n".encode("utf-8"))
            return
        except OSError:
            return

        if parsed is None:
            return
        method, target, _version, headers, body = parsed
        raw_host = next((v for k, v in headers if k.lower() == "host"), None)
        accept = next((v for k, v in headers if k.lower() == "accept"), "")
        want_html = "text/html" in accept.lower()

        host = normalize_host(raw_host)
        if host is None:
            _send_response(conn, 400, b"Missing or invalid Host header.\n")
            return

        routes = self.discovery.snapshot()
        if host in ("localhost", "127.0.0.1"):
            routes = self.discovery.refresh()
            ctype, page = _render_routes_page(
                "NineLives Dev Web Gateway",
                f"Listening on http://{self.bind}:{self.listen_port}",
                routes,
                self.listen_port,
                want_html=want_html,
            )
            _send_response(conn, 200, page, content_type=ctype)
            return

        route = routes.get(host)
        if route is None or route.endpoint is None:
            routes = self.discovery.refresh()
            route = routes.get(host)

        if route is None:
            ctype, page = _render_routes_page(
                f"No route for {host}",
                f"Host {host} does not match any running dev-cluster web app or /web/<host> binding.",
                routes,
                self.listen_port,
                want_html=want_html,
            )
            _send_response(conn, 404, page, content_type=ctype)
            return

        if route.endpoint is None:
            ctype, page = _render_booting_503(
                route,
                "waiting for an IPAM lease (the VM may still be booting)",
                want_html=want_html,
            )
            _send_response(conn, 503, page, content_type=ctype, extra_headers=[("Retry-After", "2")])
            return

        if route.endpoint.is_tunnel:
            ctype, page = _render_booting_503(
                route,
                f"network {route.endpoint.network!r} is an isolated private tunnel (vlan {route.endpoint.vlan}); "
                "attach a VLAN network such as app-net (vlan 120) to reach it from this computer",
                want_html=want_html,
            )
            _send_response(conn, 503, page, content_type=ctype, extra_headers=[("Retry-After", "5")])
            return

        try:
            local_host, local_port, _fwd = self.tunnels.ensure_tunnel(route.endpoint, route.port)
        except OSError as e:
            ctype, page = _render_booting_503(route, f"VLAN tunnel setup failed: {e}", want_html=want_html)
            _send_response(conn, 503, page, content_type=ctype, extra_headers=[("Retry-After", "2")])
            return

        self._proxy_http(conn, client_ip, host, raw_host, method, target, headers, body, route, local_host, local_port, want_html)

    def _proxy_http(
        self,
        client: socket.socket,
        client_ip: str,
        host: str,
        raw_host: str | None,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        body: bytes,
        route: WebRoute,
        local_host: str,
        local_port: int,
        want_html: bool,
    ) -> None:
        port_part = extract_host_port(raw_host)
        forwarded_host = f"{host}:{port_part}" if port_part else host

        req_lines = [f"{method} {target} HTTP/1.1"]
        for k, v in headers:
            low = k.lower()
            if low in _HOP_BY_HOP or low in (
                "host",
                "content-length",
                "x-forwarded-for",
                "x-forwarded-proto",
                "x-forwarded-host",
            ):
                continue
            req_lines.append(f"{k}: {v}")
        req_lines.append(f"Host: {forwarded_host}")
        req_lines.append(f"X-Forwarded-For: {client_ip}")
        req_lines.append("X-Forwarded-Proto: http")
        req_lines.append(f"X-Forwarded-Host: {forwarded_host}")
        if body or method in ("POST", "PUT", "PATCH"):
            req_lines.append(f"Content-Length: {len(body)}")
        req_lines.append("Connection: close")
        wire_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body

        try:
            upstream = socket.create_connection((local_host, local_port), timeout=self.upstream_timeout)
        except OSError as e:
            ctype, page = _render_booting_503(route, f"tunnel connect failed: {e}", want_html=want_html)
            _send_response(client, 503, page, content_type=ctype, extra_headers=[("Retry-After", "2")])
            return

        sent_headers = False
        try:
            upstream.settimeout(self.upstream_timeout)
            upstream.sendall(wire_req)

            resp_buf = bytearray()
            while b"\r\n\r\n" not in resp_buf:
                if len(resp_buf) >= MAX_HEAD_BYTES:
                    _send_response(client, 502, b"502 Bad Gateway: upstream response headers too large.\n")
                    return
                chunk = upstream.recv(8192)
                if not chunk:
                    # Guest VM closed TCP before sending HTTP headers (ARP/SYN timeout or port not listening yet).
                    ctype, page = _render_booting_503(
                        route,
                        f"guest {route.endpoint.ip}:{route.port} closed or refused the connection (the app inside the VM may still be starting)",
                        want_html=want_html,
                    )
                    _send_response(client, 503, page, content_type=ctype, extra_headers=[("Retry-After", "2")])
                    return
                resp_buf += chunk

            head_end = resp_buf.index(b"\r\n\r\n")
            raw_head = bytes(resp_buf[:head_end]).decode("latin-1", "replace")
            rest = bytes(resp_buf[head_end + 4 :])
            lines = raw_head.split("\r\n")
            if not lines or not (lines[0].startswith("HTTP/1.1 ") or lines[0].startswith("HTTP/1.0 ")):
                _send_response(client, 502, b"502 Bad Gateway: malformed upstream HTTP status line.\n")
                return

            out_lines = [lines[0]]
            for line in lines[1:]:
                if ":" not in line:
                    continue
                k, _ = line.split(":", 1)
                low = k.strip().lower()
                if low in ("connection", "keep-alive", "proxy-connection", "x-ninelives-recorded"):
                    continue
                out_lines.append(line)
            out_lines.append("X-NineLives-Recorded: false")
            out_lines.append("Connection: close")
            sent_headers = True
            client.sendall(("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1"))
            if rest:
                client.sendall(rest)
            while True:
                chunk = upstream.recv(32768)
                if not chunk:
                    break
                client.sendall(chunk)
        except socket.timeout:
            if not sent_headers:
                ctype, page = _render_booting_503(
                    route,
                    f"timed out waiting for {route.endpoint.ip}:{route.port} (the VM may still be booting)",
                    want_html=want_html,
                )
                try:
                    _send_response(client, 503, page, content_type=ctype, extra_headers=[("Retry-After", "2")])
                except OSError:
                    pass
        except OSError as e:
            if not sent_headers:
                ctype, page = _render_booting_503(
                    route,
                    f"guest {route.endpoint.ip}:{route.port} refused or reset the connection ({e})",
                    want_html=want_html,
                )
                try:
                    _send_response(client, 503, page, content_type=ctype, extra_headers=[("Retry-After", "2")])
                except OSError:
                    pass
        finally:
            upstream.close()


class NlWebSupervisor:
    """Supervises the real Rust `nl-web --dev-http` binary backed by `TunnelPool`."""

    def __init__(
        self,
        nl_web_bin: pathlib.Path,
        switch_path: pathlib.Path,
        discovery: RouteDiscovery,
        routes_path: pathlib.Path,
        *,
        bind: str = DEFAULT_BIND,
        port: int = DEFAULT_PORT,
        refresh_secs: float = DEFAULT_REFRESH_SECS,
        verbose: bool = False,
    ):
        self.nl_web_bin = nl_web_bin
        self.switch_path = switch_path
        self.discovery = discovery
        self.routes_path = routes_path
        self.bind = bind
        self.port = port
        self.refresh_secs = refresh_secs
        self.verbose = verbose
        self.tunnels = TunnelPool(switch_path, verbose=verbose)
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._last_written = ""

    def sync_once(self) -> dict[str, WebRoute]:
        routes = self.discovery.refresh(force=True)
        vm_leases: dict[tuple[str, int], str] = {}
        active_keys: set[tuple[str, int | None, int]] = set()
        for route in routes.values():
            ep = route.endpoint
            if ep is None or ep.is_tunnel:
                continue
            active_keys.add((ep.ip, ep.wire_vlan, route.port))
            try:
                local_host, local_port, _ = self.tunnels.ensure_tunnel(ep, route.port)
                vm_leases[(route.vm, route.port)] = f"{local_host}:{local_port}"
            except OSError as e:
                print(f"[web-gateway] tunnel failed for {route.vm}:{route.port}: {e}", file=sys.stderr, flush=True)
        self.tunnels.prune(active_keys)

        doc = render_nl_web_routes_doc(routes, vm_leases)
        payload = json.dumps(doc, indent=2, sort_keys=True) + "\n"
        if payload != self._last_written:
            self.routes_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.routes_path.with_name(f".{self.routes_path.name}.tmp")
            tmp.write_text(payload, encoding="utf-8")
            tmp.replace(self.routes_path)
            self._last_written = payload
        return routes

    def stop(self, *_) -> None:
        self._stop_event.set()
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.terminate()
            except OSError:
                pass

    def run(self) -> int:
        self.sync_once()
        cmd = [
            str(self.nl_web_bin),
            "--dev-http",
            f"{self.bind}:{self.port}",
            "--routes-file",
            str(self.routes_path),
            "--reload-ms",
            "250",
        ]
        self._proc = subprocess.Popen(cmd)
        try:
            while not self._stop_event.is_set():
                if self._proc.poll() is not None:
                    return int(self._proc.returncode or 0)
                if self._stop_event.wait(self.refresh_secs):
                    break
                self.sync_once()
            return 0
        finally:
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=2)
            self.tunnels.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--switch", type=pathlib.Path, required=True, help="path to dev_switch.sock")
    ap.add_argument("--fx", type=pathlib.Path, required=True, help="path to fx binary")
    ap.add_argument("--bind", default=DEFAULT_BIND, help=f"local bind address (default: {DEFAULT_BIND})")
    ap.add_argument("--port", type=int, default=int(os.environ.get("NL_WEB_PORT", str(DEFAULT_PORT))),
                    help=f"local HTTP port (default: $NL_WEB_PORT or {DEFAULT_PORT})")
    ap.add_argument("--nl-web", type=pathlib.Path, default=None, help="optional path to compiled nl-web binary")
    ap.add_argument("--routes-out", type=pathlib.Path, default=None, help="path for hot-reloaded nl-web routes JSON")
    ap.add_argument("--engine", choices=("auto", "nl-web", "python"), default="auto",
                    help="gateway engine: auto (use nl-web if given), nl-web, or python")
    ap.add_argument("--refresh-secs", type=float, default=DEFAULT_REFRESH_SECS, help="route discovery interval in seconds")
    ap.add_argument("--verbose", action="store_true", help="log VLAN forwarder events")
    args = ap.parse_args(argv)

    discovery = RouteDiscovery(make_fx_fetcher(args.fx))
    use_nl_web = (
        args.engine == "nl-web"
        or (args.engine == "auto" and args.nl_web is not None and args.nl_web.is_file() and os.access(args.nl_web, os.X_OK))
    )
    if use_nl_web:
        if args.nl_web is None or not args.nl_web.is_file():
            print("dev_web_gateway: --engine nl-web requires an executable --nl-web path", file=sys.stderr)
            return 2
        routes_out = args.routes_out or args.switch.with_name("web-routes.json")
        sup = NlWebSupervisor(
            args.nl_web,
            args.switch,
            discovery,
            routes_out,
            bind=args.bind,
            port=args.port,
            refresh_secs=args.refresh_secs,
            verbose=args.verbose,
        )
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, sup.stop)
        return sup.run()

    gw = DevWebGateway(
        args.switch,
        discovery,
        bind=args.bind,
        port=args.port,
        refresh_secs=args.refresh_secs,
        verbose=args.verbose,
    )
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, gw.stop)
    print(f"[web-gateway] listening on http://{args.bind}:{gw.listen_port} (python VLAN HTTP router)", flush=True)
    gw.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
