"""Cloudflare WARP Local SOCKS5 Proxy Controller & RFC 1928 Chaining Client.

Operating Principles (Nguyên lý vận hành):
1. Split-Mode Operation (`warp-cli mode proxy`): Runs Cloudflare WARP strictly as a local
   SOCKS5 listener on `127.0.0.1:40000` instead of a full-system TUN adapter. This preserves
   native ISP IPv6 `/64` routing on the Wi-Fi NIC while giving IPv4-only websites an
   encrypted tunnel that masks the user's real home Wi-Fi IPv4 address.
2. Daemon vs. Target Failure Differentiation: Distinguishes local WARP daemon connection
   errors (`WarpDaemonUnreachableError`, triggering auto-reconfiguration) from normal
   upstream target rejections (preventing `warp-cli` subprocess thrashing).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Awaitable, Callable

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
DEFAULT_WARP_EXE = r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe"
WarpRunnerFn = Callable[[list[str]], Awaitable[tuple[int, str]]]


class WarpDaemonUnreachableError(ConnectionError):
    """Raised when the local WARP SOCKS5 daemon port itself cannot be reached."""


@dataclass(frozen=True)
class WarpStatus:
    installed: bool
    connected: bool
    proxy_mode: bool
    proxy_port: int
    message: str


async def _default_warp_runner(args: list[str]) -> tuple[int, str]:
    def _run() -> tuple[int, str]:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
            creationflags=CREATE_NO_WINDOW,
        )
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return proc.returncode, out.strip()

    return await asyncio.to_thread(_run)


class WarpManager:
    """Manages Cloudflare warp-cli in local SOCKS5 proxy mode and chains IPv4 traffic through it."""

    def __init__(
        self,
        exe_path: str | None = None,
        runner: WarpRunnerFn = _default_warp_runner,
        path_exists_fn: Callable[[str], bool] | None = None,
    ) -> None:
        resolved = exe_path or shutil.which("warp-cli") or DEFAULT_WARP_EXE
        self.exe_path = resolved
        self._runner = runner
        self._exists = path_exists_fn or (lambda p: Path(p).exists() or shutil.which(p) is not None)

    def is_installed(self) -> bool:
        return bool(self.exe_path and self._exists(self.exe_path))

    async def get_status(self, expected_port: int = 40000) -> WarpStatus:
        if not self.is_installed():
            return WarpStatus(
                installed=False,
                connected=False,
                proxy_mode=False,
                proxy_port=expected_port,
                message="Chưa cài đặt Cloudflare WARP (warp-cli.exe)",
            )

        rc_st, out_st = await self._runner([self.exe_path, "-j", "--accept-tos", "status"])
        connected = False
        status_label = "Unknown"
        reason_label = ""
        if rc_st == 0 and out_st:
            try:
                parsed = json.loads(out_st)
                status_label = str(parsed.get("status", "Unknown"))
                reason_label = str(parsed.get("reason", ""))
                connected = status_label.lower() == "connected"
            except json.JSONDecodeError:
                connected = "connected" in out_st.lower() and "disconnected" not in out_st.lower()
                status_label = out_st.splitlines()[0] if out_st else "Unknown"

        rc_cfg, out_cfg = await self._runner(
            [self.exe_path, "-j", "--no-paginate", "--accept-tos", "settings", "list"]
        )
        proxy_mode = False
        detected_port = expected_port
        if rc_cfg == 0 and out_cfg:
            parsed_cfg = None
            try:
                parsed_cfg = json.loads(out_cfg)
            except json.JSONDecodeError:
                parsed_cfg = None

            if isinstance(parsed_cfg, dict) and isinstance(parsed_cfg.get("settings"), dict):
                s_obj = parsed_cfg["settings"]
                op_mode = str(s_obj.get("operation_mode", "")).lower()
                proxy_mode = "proxy" in op_mode
                if s_obj.get("proxy_port") is not None:
                    detected_port = int(s_obj["proxy_port"])
            else:
                mode_match = re.search(r"Mode:\s*([A-Za-z0-9_+ -]+)", out_cfg, re.IGNORECASE)
                if mode_match:
                    proxy_mode = "proxy" in mode_match.group(1).strip().lower()
                port_match = re.search(r"(?:Proxy port:|on port)\s*(\d+)", out_cfg, re.IGNORECASE)
                if port_match:
                    detected_port = int(port_match.group(1))

        reason_suffix = f" [{reason_label}]" if reason_label and not connected else ""
        return WarpStatus(
            installed=True,
            connected=connected,
            proxy_mode=proxy_mode,
            proxy_port=detected_port,
            message=f"WARP {status_label}{reason_suffix} ({'Local Proxy' if proxy_mode else 'Tunnel'}:{detected_port})",
        )

    async def ensure_local_proxy_ready(
        self,
        port: int = 40000,
        wait_timeout_sec: float = 6.0,
    ) -> WarpStatus:
        st = await self.get_status(expected_port=port)
        if not st.installed:
            return st
        if st.connected and st.proxy_mode and st.proxy_port == port:
            return st

        compact_msg = st.message.lower().replace(" ", "")
        if "registrationmissing" in compact_msg:
            await self._runner([self.exe_path, "--accept-tos", "registration", "new"])

        if not st.proxy_mode:
            await self._runner([self.exe_path, "--accept-tos", "mode", "proxy"])

        if st.proxy_port != port or not st.proxy_mode:
            await self._runner([self.exe_path, "--accept-tos", "proxy", "port", str(int(port))])

        if not st.connected:
            await self._runner([self.exe_path, "--accept-tos", "connect"])

        deadline = time.monotonic() + wait_timeout_sec
        while time.monotonic() < deadline:
            st = await self.get_status(expected_port=port)
            if st.connected and st.proxy_mode and st.proxy_port == port:
                return st
            await asyncio.sleep(0.25)

        return await self.get_status(expected_port=port)

    async def open_socks5_via_warp(
        self,
        target_host: str,
        target_port: int,
        proxy_host: str = "127.0.0.1",
        proxy_port: int = 40000,
        connect_timeout: float = 10.0,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connect to target_host:target_port via WARP local SOCKS5 proxy (RFC 1928)."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(proxy_host, proxy_port),
                timeout=connect_timeout,
            )
        except Exception as exc:
            raise WarpDaemonUnreachableError(f"Cannot reach WARP local SOCKS5 {proxy_host}:{proxy_port}: {exc}") from exc

        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            method_resp = await asyncio.wait_for(reader.readexactly(2), timeout=connect_timeout)
            if method_resp != b"\x05\x00":
                raise WarpDaemonUnreachableError(f"WARP SOCKS5 auth rejected: {method_resp!r}")

            addr_payload: bytes
            try:
                ip_obj = ipaddress.ip_address(target_host)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    addr_payload = b"\x01" + ip_obj.packed
                else:
                    addr_payload = b"\x04" + ip_obj.packed
            except ValueError:
                host_bytes = target_host.encode("idna")
                if len(host_bytes) > 255:
                    raise ValueError("Target hostname exceeds 255 bytes")
                addr_payload = b"\x03" + bytes([len(host_bytes)]) + host_bytes

            req = b"\x05\x01\x00" + addr_payload + int(target_port).to_bytes(2, "big")
            writer.write(req)
            await writer.drain()

            reply_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=connect_timeout)
            if reply_hdr[0] != 0x05 or reply_hdr[1] != 0x00:
                raise ConnectionError(f"WARP upstream target connect failed with SOCKS5 code {reply_hdr[1]:#x}")

            atyp = reply_hdr[3]
            if atyp == 0x01:
                await asyncio.wait_for(reader.readexactly(4 + 2), timeout=connect_timeout)
            elif atyp == 0x04:
                await asyncio.wait_for(reader.readexactly(16 + 2), timeout=connect_timeout)
            elif atyp == 0x03:
                dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=connect_timeout))[0]
                await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=connect_timeout)
            else:
                raise ConnectionError(f"WARP SOCKS5 invalid reply ATYP {atyp:#x}")

            return reader, writer
        except Exception:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise
