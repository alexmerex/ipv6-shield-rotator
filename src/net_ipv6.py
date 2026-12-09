"""Windows Wi-Fi / LAN IPv6 /64 Subnet Discovery & Kernel Address Lifecycle Controller.

Operating Principles (Nguyên lý vận hành):
1. Zero-Packet Default Route Probe: Connects a `SOCK_DGRAM` UDP socket to Cloudflare/Google
   IPv6 (`2606:4700:4700::1111:53`) to query the Windows kernel IPv6 routing table (`::/0`)
   in <0.5ms without sending network packets.
2. Locale-Independent Prefix & Interface Discovery: Parses CIDR blocks and interface indices
   directly from `netsh interface ipv6 show route` (`2000::/3`, prefix <= /64), working
   identically across English, Vietnamese, and CJK Windows installations.
3. RFC 6724 Source Isolation (`skipassource=true` + `store=active`):
   - `skipassource=true` prevents Windows from automatically picking rotating pool IPs for
     normal non-proxied apps (Zalo, Discord, games, system services), while allowing our
     proxy server to explicitly `bind((leased_ipv6, 0))`.
   - `store=active` keeps addresses strictly in volatile kernel RAM (auto-wiped on reboot).
4. Duplicate Address Detection (DAD) Readiness Gate: Newly added IPv6 addresses start in
   `Tentative` state (~1.0-1.5s) where `bind()` raises `WSAEADDRNOTAVAIL (10049)`.
   `add_ipv6_and_wait_ready` polls actual `AF_INET6` socket bindability until `Preferred`,
   automatically rolling back the NIC entry on timeout or task cancellation.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from typing import Awaitable, Callable, Iterable

import psutil

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
RunnerFn = Callable[[list[str]], Awaitable[tuple[int, str]]]


@dataclass(frozen=True)
class Ipv6PrefixInfo:
    if_index: int
    if_name: str
    network_prefix: ipaddress.IPv6Network
    primary_ip: str
    has_gateway: bool
    existing_global_ips: tuple[str, ...] = ()


def is_global_unicast_v6(ip_str: str) -> bool:
    """Return True if ip_str belongs to IANA Global Unicast 2000::/3."""
    try:
        clean = ip_str.split("%", 1)[0].strip()
        addr = ipaddress.IPv6Address(clean)
        return (int(addr) >> 125) == 0b001
    except ValueError:
        return False


def _probe_default_outbound_v6() -> str | None:
    targets = ("2606:4700:4700::1111", "2001:4860:4860::8888")
    for target in targets:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            sock.connect((target, 53))
            local_ip = sock.getsockname()[0].split("%", 1)[0]
            if is_global_unicast_v6(local_ip):
                return ipaddress.IPv6Address(local_ip).compressed
        except OSError:
            continue
        finally:
            sock.close()
    return None


def parse_route_table_for_prefix(
    route_stdout: str,
    primary_addr: ipaddress.IPv6Address,
) -> tuple[ipaddress.IPv6Network, int] | None:
    """Extract (onlink_prefix, if_index) for primary_addr from `netsh interface ipv6 show route` output."""
    best: tuple[ipaddress.IPv6Network, int] | None = None
    for cidr_token, idx_token in re.findall(
        r"([0-9a-fA-F:]+/\d{1,3})\s+(\d+)\s+\S+",
        route_stdout,
    ):
        try:
            net = ipaddress.IPv6Network(cidr_token, strict=False)
            if_idx = int(idx_token)
        except ValueError:
            continue
        if net.prefixlen < 16 or net.prefixlen > 64 or if_idx <= 0:
            continue
        if not is_global_unicast_v6(str(net.network_address)):
            continue
        if primary_addr in net:
            if best is None or net.prefixlen > best[0].prefixlen:
                best = (net, if_idx)
    return best


def _discover_onlink_prefix_from_routes(
    primary_addr: ipaddress.IPv6Address,
) -> tuple[ipaddress.IPv6Network, int] | None:
    """Query OS IPv6 route table for an on-link Global Unicast prefix (<= /64) and interface index."""
    try:
        proc = subprocess.run(
            ["netsh", "interface", "ipv6", "show", "route"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3.0,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        return None
    return parse_route_table_for_prefix(proc.stdout or "", primary_addr)


def detect_routed_ipv6_prefix() -> Ipv6PrefixInfo | None:
    """Detect active Wi-Fi/LAN interface with routed Global Unicast IPv6 /64 prefix and default gateway."""
    primary_ip = _probe_default_outbound_v6()
    if not primary_ip:
        return None

    primary_addr = ipaddress.IPv6Address(primary_ip)
    matched_if_name: str | None = None
    existing_globals: list[str] = []

    for if_name, snics in psutil.net_if_addrs().items():
        if_v6_globals: list[str] = []
        contains_primary = False
        for snic in snics:
            if snic.family == socket.AF_INET6:
                raw_ip = snic.address.split("%", 1)[0]
                if is_global_unicast_v6(raw_ip):
                    compressed = ipaddress.IPv6Address(raw_ip).compressed
                    if_v6_globals.append(compressed)
                    if compressed == primary_ip:
                        contains_primary = True
        if contains_primary:
            matched_if_name = if_name
            existing_globals = if_v6_globals
            break

    if not matched_if_name:
        return None

    discovered = _discover_onlink_prefix_from_routes(primary_addr)
    if discovered is None:
        return None

    route_prefix, if_index = discovered
    target_prefix = (
        ipaddress.IPv6Network(f"{primary_ip}/64", strict=False)
        if route_prefix.prefixlen <= 64
        else route_prefix
    )

    return Ipv6PrefixInfo(
        if_index=if_index,
        if_name=matched_if_name,
        network_prefix=target_prefix,
        primary_ip=primary_ip,
        has_gateway=True,
        existing_global_ips=tuple(dict.fromkeys(existing_globals)),
    )


def generate_unique_ipv6(
    prefix: ipaddress.IPv6Network,
    excluded: set[str],
    is_burned_fn: Callable[[str], bool],
    max_attempts: int = 10_000,
) -> str:
    """Generate a cryptographically random host IPv6 inside prefix, avoiding host 0/1, excluded, and burned IPs."""
    host_bits = 128 - prefix.prefixlen
    if host_bits < 8:
        raise ValueError(f"Prefix /{prefix.prefixlen} is too narrow for random rotation")

    base_int = int(prefix.network_address)
    for _ in range(max_attempts):
        host_id = secrets.randbits(host_bits)
        if host_id <= 1:
            continue
        candidate = ipaddress.IPv6Address(base_int | host_id).compressed
        if candidate in excluded:
            continue
        if is_burned_fn(candidate):
            continue
        return candidate

    raise RuntimeError("Exhausted attempts generating unique non-burned IPv6 address")


def build_netsh_add_cmd(if_index: int, ipv6: str, prefix_len: int = 64) -> list[str]:
    norm = ipaddress.IPv6Address(ipv6).compressed
    return [
        "netsh",
        "interface",
        "ipv6",
        "add",
        "address",
        f"interface={int(if_index)}",
        f"address={norm}/{int(prefix_len)}",
        "store=active",
        "skipassource=true",
    ]


def build_netsh_delete_cmd(if_index: int, ipv6: str) -> list[str]:
    norm = ipaddress.IPv6Address(ipv6).compressed
    return [
        "netsh",
        "interface",
        "ipv6",
        "delete",
        "address",
        f"interface={int(if_index)}",
        f"address={norm}",
        "store=active",
    ]


def build_netsh_batch_delete_script(if_index: int, ips: Iterable[str]) -> str:
    lines: list[str] = []
    for ip in ips:
        norm = ipaddress.IPv6Address(ip).compressed
        lines.append(
            f"interface ipv6 delete address interface={int(if_index)} address={norm} store=active"
        )
    return "\n".join(lines) + ("\n" if lines else "")


async def default_command_runner(cmd: list[str]) -> tuple[int, str]:
    def _run() -> tuple[int, str]:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
            creationflags=CREATE_NO_WINDOW,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode, output.strip()

    return await asyncio.to_thread(_run)


def probe_ipv6_bind_ready(ipv6: str) -> bool:
    """Return True once Windows DAD finishes (Tentative -> Preferred) and socket bind succeeds."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.bind((ipv6, 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


async def add_ipv6_and_wait_ready(
    if_index: int,
    ipv6: str,
    prefix_len: int = 64,
    timeout_sec: float = 4.0,
    poll_interval_sec: float = 0.15,
    runner: RunnerFn = default_command_runner,
    probe_fn: Callable[[str], bool] = probe_ipv6_bind_ready,
) -> bool:
    cmd = build_netsh_add_cmd(if_index=if_index, ipv6=ipv6, prefix_len=prefix_len)
    rc, _ = await runner(cmd)
    if rc != 0:
        return False

    deadline = time.monotonic() + timeout_sec
    try:
        while True:
            if probe_fn(ipv6):
                return True
            if time.monotonic() >= deadline:
                await remove_ipv6_addresses(if_index, [ipv6], runner=runner)
                return False
            await asyncio.sleep(poll_interval_sec)
    except asyncio.CancelledError:
        await remove_ipv6_addresses(if_index, [ipv6], runner=runner)
        raise


async def remove_ipv6_addresses(
    if_index: int,
    ips: Iterable[str],
    runner: RunnerFn = default_command_runner,
) -> None:
    clean_ips: list[str] = []
    for ip in ips:
        try:
            clean_ips.append(ipaddress.IPv6Address(ip).compressed)
        except ValueError:
            continue

    if not clean_ips:
        return

    if len(clean_ips) == 1:
        await runner(build_netsh_delete_cmd(if_index, clean_ips[0]))
        return

    script_body = build_netsh_batch_delete_script(if_index, clean_ips)
    fd, tmp_path = tempfile.mkstemp(prefix="ipv6shield-del-", suffix=".netsh", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(script_body)
        await runner(["netsh", "-f", tmp_path])
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


def remove_ipv6_addresses_sync(if_index: int, ips: Iterable[str]) -> None:
    """Synchronous cleanup helper used by the out-of-process crash watchdog."""
    clean_ips = []
    for ip in ips:
        try:
            clean_ips.append(ipaddress.IPv6Address(ip).compressed)
        except ValueError:
            continue
    if not clean_ips:
        return
    script_body = build_netsh_batch_delete_script(if_index, clean_ips)
    fd, tmp_path = tempfile.mkstemp(prefix="ipv6shield-wd-", suffix=".netsh", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(script_body)
        subprocess.run(
            ["netsh", "-f", tmp_path],
            capture_output=True,
            timeout=10.0,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        pass
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
