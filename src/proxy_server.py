"""Single-Port Dual-Protocol (HTTP/CONNECT + SOCKS5) Source-Bound Rotating Proxy Server.

Operating Principles (Nguyên lý vận hành):
1. 1-Byte Protocol Multiplexing: Both SOCKS5 (RFC 1928/1929) and HTTP/HTTPS (`CONNECT` +
   plain HTTP forwarding) share a single TCP port (`127.0.0.1:10808`). If the first client
   byte is `0x05`, the stream enters the SOCKS5 state machine; otherwise the byte is
   prepended to the HTTP header parser.
2. Strict AAAA-First Dual-Stack Routing:
   - Resolves `AF_INET6` (`AAAA`) first and binds the outbound socket directly to the
     leased `/64` residential IPv6 (`local_addr=(leased_ipv6, 0)`).
   - Only when a target has NO `AAAA` record (or is an IPv4 literal) does the server apply
     the user's `Ipv4FallbackMode` (`WARP` SOCKS5 chain, `DIRECT` IPv4, or `BLOCK`).
3. Security & Transport Hygiene:
   - UTF-8 constant-time `hmac.compare_digest` credential verification.
   - Loopback bounce protection blocking proxy connections back into `proxy_port` or `ui_port`.
   - Proper TCP half-close (`write_eof`) propagation and `Connection: close` injection on
     plain HTTP requests.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import ipaddress
import socket
from urllib.parse import urlsplit

from src.config import AppSettings, Ipv4FallbackMode
from src.pool_rotator import Ipv6PoolRotator, KillSwitchError, ManagedTunnel
from src.warp_manager import WarpDaemonUnreachableError, WarpManager


class Ipv4BlockedError(ConnectionError):
    """Raised when target is IPv4-only and Strict IPv6-only mode is enabled."""


class SelfConnectBlockedError(ConnectionError):
    """Raised when a proxy client attempts to connect back to the proxy or control-plane port."""


def _parse_host_port(authority: str, default_port: int = 80) -> tuple[str, int]:
    authority = authority.strip()
    if authority.startswith("["):
        if "]:" in authority:
            host, port_s = authority[1:].split("]:", 1)
            port = int(port_s)
        elif authority.endswith("]"):
            host, port = authority[1:-1], default_port
        else:
            raise ValueError(f"Invalid IPv6 authority: {authority}")
    elif ":" in authority:
        host, port_s = authority.rsplit(":", 1)
        port = int(port_s)
    else:
        host, port = authority, default_port

    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range: {port}")
    return host, port


class DualProtocolProxyServer:
    """Single-port auto-detecting HTTP/CONNECT + SOCKS5 rotating IPv6 proxy server."""

    def __init__(
        self,
        settings: AppSettings,
        rotator: Ipv6PoolRotator,
        warp_manager: WarpManager,
        connect_timeout: float = 12.0,
        handshake_timeout: float = 20.0,
    ) -> None:
        self.settings = settings
        self.rotator = rotator
        self.warp_manager = warp_manager
        self.connect_timeout = connect_timeout
        self.handshake_timeout = handshake_timeout

        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int | None = None
        self._warp_init_lock = asyncio.Lock()
        self._warp_ready_cached = False

    @property
    def bound_port(self) -> int:
        return self._bound_port or self.settings.proxy_port

    async def start(self, bind_host: str | None = None, bind_port: int | None = None) -> int:
        host = bind_host if bind_host is not None else self.settings.proxy_host
        port = bind_port if bind_port is not None else self.settings.proxy_port
        self._server = await asyncio.start_server(
            self._handle_client,
            host=host,
            port=port,
            backlog=512,
        )
        self._bound_port = int(self._server.sockets[0].getsockname()[1])
        return self._bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    def _auth_required(self) -> bool:
        return bool(self.settings.proxy_auth_user)

    def _check_credentials(self, user: str, password: str) -> bool:
        if not self._auth_required():
            return True
        u_ok = hmac.compare_digest(
            user.encode("utf-8", "replace"),
            self.settings.proxy_auth_user.encode("utf-8", "replace"),
        )
        p_ok = hmac.compare_digest(
            password.encode("utf-8", "replace"),
            self.settings.proxy_auth_pass.encode("utf-8", "replace"),
        )
        return u_ok and p_ok

    def _check_not_protected_loopback(self, target_host: str, target_port: int) -> None:
        protected_ports = {self.bound_port, self.settings.proxy_port, self.settings.ui_port}
        if target_port not in protected_ports:
            return
        low = target_host.strip().lower()
        if low in {"localhost", "127.0.0.1", "::1", "0.0.0.0", "::"}:
            raise SelfConnectBlockedError(f"Blocked loopback bounce to {target_host}:{target_port}")
        try:
            if ipaddress.ip_address(low).is_loopback:
                raise SelfConnectBlockedError(f"Blocked loopback bounce to {target_host}:{target_port}")
        except ValueError:
            pass

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            first_byte = await asyncio.wait_for(
                client_reader.readexactly(1),
                timeout=self.handshake_timeout,
            )
            if first_byte == b"\x05":
                await self._handle_socks5(client_reader, client_writer)
            else:
                await self._handle_http(first_byte, client_reader, client_writer)
        except Exception:
            pass
        finally:
            try:
                client_writer.close()
            except Exception:
                pass

    async def _connect_ipv4_fallback(
        self,
        target_host: str,
        target_port: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        mode = self.settings.ipv4_mode
        if mode == Ipv4FallbackMode.BLOCK:
            raise Ipv4BlockedError(f"Blocked IPv4-only target {target_host}:{target_port}")

        if mode == Ipv4FallbackMode.DIRECT:
            return await asyncio.wait_for(
                asyncio.open_connection(
                    target_host,
                    target_port,
                    family=socket.AF_INET,
                ),
                timeout=self.connect_timeout,
            )

        if not self._warp_ready_cached:
            async with self._warp_init_lock:
                if not self._warp_ready_cached:
                    st = await self.warp_manager.ensure_local_proxy_ready(port=self.settings.warp_port)
                    if not (st.installed and st.connected and st.proxy_mode):
                        raise ConnectionError(f"Cloudflare WARP Local Proxy unavailable: {st.message}")
                    self._warp_ready_cached = True

        try:
            return await self.warp_manager.open_socks5_via_warp(
                target_host=target_host,
                target_port=target_port,
                proxy_port=self.settings.warp_port,
                connect_timeout=self.connect_timeout,
            )
        except WarpDaemonUnreachableError:
            self._warp_ready_cached = False
            raise

    async def _connect_outbound(
        self,
        target_host: str,
        target_port: int,
        leased_ipv6: str | None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bool]:
        """Return (upstream_reader, upstream_writer, bound_to_ipv6_nic)."""
        self._check_not_protected_loopback(target_host, target_port)

        if leased_ipv6 is None:
            r, w = await self._connect_ipv4_fallback(target_host, target_port)
            return r, w, False

        # 1. Literal IP check
        try:
            ip_lit = ipaddress.ip_address(target_host)
            if isinstance(ip_lit, ipaddress.IPv6Address):
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(
                        ip_lit.compressed,
                        target_port,
                        family=socket.AF_INET6,
                        local_addr=(leased_ipv6, 0),
                    ),
                    timeout=self.connect_timeout,
                )
                return r, w, True
            r, w = await self._connect_ipv4_fallback(ip_lit.compressed, target_port)
            return r, w, False
        except ValueError:
            pass

        # 2. Domain name: resolve AAAA (IPv6) first
        loop = asyncio.get_running_loop()
        v6_addrs: list[str] = []
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(
                    target_host,
                    target_port,
                    family=socket.AF_INET6,
                    type=socket.SOCK_STREAM,
                ),
                timeout=self.connect_timeout,
            )
            seen: set[str] = set()
            for info in infos:
                addr_str = info[4][0].split("%", 1)[0]
                if addr_str not in seen:
                    seen.add(addr_str)
                    v6_addrs.append(addr_str)
        except OSError:
            v6_addrs = []

        if v6_addrs:
            last_err: Exception | None = None
            for addr6 in v6_addrs[:3]:
                try:
                    r, w = await asyncio.wait_for(
                        asyncio.open_connection(
                            addr6,
                            target_port,
                            family=socket.AF_INET6,
                            local_addr=(leased_ipv6, 0),
                        ),
                        timeout=self.connect_timeout,
                    )
                    return r, w, True
                except Exception as exc:
                    last_err = exc
            if not self.settings.kill_switch_enabled:
                r, w = await self._connect_ipv4_fallback(target_host, target_port)
                return r, w, False
            raise ConnectionError(f"IPv6 connection failed for {target_host}: {last_err}")

        # 3. Domain has NO AAAA record -> IPv4-only fallback policy
        r, w = await self._connect_ipv4_fallback(target_host, target_port)
        return r, w, False

    async def _relay_bidirectional(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
        tunnel: ManagedTunnel | None,
    ) -> None:
        async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await src.read(32768)
                    if not chunk:
                        if dst.can_write_eof():
                            try:
                                dst.write_eof()
                            except Exception:
                                pass
                        break
                    if tunnel is not None:
                        tunnel.touch()
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                try:
                    dst.close()
                except Exception:
                    pass

        try:
            await asyncio.gather(
                _pump(client_reader, up_writer),
                _pump(up_reader, client_writer),
                return_exceptions=True,
            )
        finally:
            if tunnel is not None:
                tunnel.mark_closed()
            for w in (up_writer, client_writer):
                try:
                    w.close()
                except Exception:
                    pass

    async def _handle_socks5(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        nmethods = (await asyncio.wait_for(reader.readexactly(1), timeout=self.handshake_timeout))[0]
        methods = await asyncio.wait_for(reader.readexactly(nmethods), timeout=self.handshake_timeout)

        if self._auth_required():
            if 0x02 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x02")
            await writer.drain()

            auth_ver = (await asyncio.wait_for(reader.readexactly(1), timeout=self.handshake_timeout))[0]
            if auth_ver != 0x01:
                writer.write(b"\x01\x01")
                await writer.drain()
                return
            ulen = (await asyncio.wait_for(reader.readexactly(1), timeout=self.handshake_timeout))[0]
            uname = (await asyncio.wait_for(reader.readexactly(ulen), timeout=self.handshake_timeout)).decode("utf-8", "replace")
            plen = (await asyncio.wait_for(reader.readexactly(1), timeout=self.handshake_timeout))[0]
            passwd = (await asyncio.wait_for(reader.readexactly(plen), timeout=self.handshake_timeout)).decode("utf-8", "replace")
            if not self._check_credentials(uname, passwd):
                writer.write(b"\x01\x01")
                await writer.drain()
                return
            writer.write(b"\x01\x00")
            await writer.drain()
        else:
            if 0x00 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x00")
            await writer.drain()

        req_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=self.handshake_timeout)
        ver, cmd, _, atyp = req_hdr
        if ver != 0x05 or cmd != 0x01:
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        if atyp == 0x01:
            raw_v4 = await asyncio.wait_for(reader.readexactly(4), timeout=self.handshake_timeout)
            target_host = str(ipaddress.IPv4Address(raw_v4))
        elif atyp == 0x03:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=self.handshake_timeout))[0]
            target_host = (await asyncio.wait_for(reader.readexactly(dlen), timeout=self.handshake_timeout)).decode("idna")
        elif atyp == 0x04:
            raw_v6 = await asyncio.wait_for(reader.readexactly(16), timeout=self.handshake_timeout)
            target_host = str(ipaddress.IPv6Address(raw_v6))
        else:
            writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        target_port = int.from_bytes(
            await asyncio.wait_for(reader.readexactly(2), timeout=self.handshake_timeout),
            "big",
        )
        if not (1 <= target_port <= 65535):
            writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        try:
            leased_ipv6, lease_tunnel = self.rotator.acquire_lease()
        except KillSwitchError:
            writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        up_writer: asyncio.StreamWriter | None = None
        try:
            try:
                up_reader, up_writer, is_v6_bound = await self._connect_outbound(
                    target_host,
                    target_port,
                    leased_ipv6,
                )
            except (Ipv4BlockedError, SelfConnectBlockedError):
                writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            except Exception:
                writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return

            if is_v6_bound and lease_tunnel is not None and leased_ipv6 is not None:
                uw = up_writer
                lease_tunnel.close_callback = lambda: (writer.close(), uw.close())
                lease_tunnel.touch()
                packed6 = ipaddress.IPv6Address(leased_ipv6).packed
                writer.write(b"\x05\x00\x00\x04" + packed6 + b"\x00\x00")
                active_tunnel: ManagedTunnel | None = lease_tunnel
            else:
                if lease_tunnel is not None:
                    lease_tunnel.mark_closed()
                writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                active_tunnel = None

            await writer.drain()
            await self._relay_bidirectional(reader, writer, up_reader, up_writer, active_tunnel)
        finally:
            if lease_tunnel is not None:
                lease_tunnel.mark_closed()
            if up_writer is not None:
                try:
                    up_writer.close()
                except Exception:
                    pass

    def _validate_http_auth(self, header_lines: list[str]) -> bool:
        if not self._auth_required():
            return True
        for line in header_lines:
            if line.lower().startswith("proxy-authorization:"):
                val = line.split(":", 1)[1].strip()
                if val.lower().startswith("basic "):
                    b64_part = val[6:].strip()
                    try:
                        decoded = base64.b64decode(b64_part).decode("utf-8", "replace")
                        if ":" in decoded:
                            u, p = decoded.split(":", 1)
                            return self._check_credentials(u, p)
                    except Exception:
                        return False
        return False

    async def _handle_http(
        self,
        first_byte: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        buf = bytearray(first_byte)
        while b"\r\n\r\n" not in buf:
            if len(buf) > 65536:
                writer.write(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            chunk = await asyncio.wait_for(reader.read(4096), timeout=self.handshake_timeout)
            if not chunk:
                return
            buf.extend(chunk)

        hdr_end = buf.index(b"\r\n\r\n")
        raw_head = bytes(buf[:hdr_end]).decode("latin1")
        leftover_body = bytes(buf[hdr_end + 4 :])
        lines = raw_head.split("\r\n")
        if not lines:
            return

        req_parts = lines[0].split(" ")
        if len(req_parts) < 3:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return

        method, uri, http_ver = req_parts[0].upper(), req_parts[1], req_parts[2]
        header_lines = lines[1:]

        if not self._validate_http_auth(header_lines):
            writer.write(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                b'Proxy-Authenticate: Basic realm="IPv6Shield"\r\n'
                b"Connection: close\r\n\r\n"
            )
            await writer.drain()
            return

        try:
            leased_ipv6, lease_tunnel = self.rotator.acquire_lease()
        except KillSwitchError as exc:
            msg = str(exc).encode("utf-8")
            writer.write(
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                + f"Content-Length: {len(msg)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + msg
            )
            await writer.drain()
            return

        up_writer: asyncio.StreamWriter | None = None
        try:
            if method == "CONNECT":
                try:
                    target_host, target_port = _parse_host_port(uri, default_port=443)
                except ValueError:
                    writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    return

                try:
                    up_reader, up_writer, is_v6_bound = await self._connect_outbound(
                        target_host,
                        target_port,
                        leased_ipv6,
                    )
                except Exception as exc:
                    body = f"Proxy upstream connect error: {exc}".encode("utf-8")
                    writer.write(
                        b"HTTP/1.1 502 Bad Gateway\r\n"
                        + f"Content-Length: {len(body)}\r\n".encode("ascii")
                        + b"Connection: close\r\n\r\n"
                        + body
                    )
                    await writer.drain()
                    return

                if is_v6_bound and lease_tunnel is not None:
                    uw = up_writer
                    lease_tunnel.close_callback = lambda: (writer.close(), uw.close())
                    lease_tunnel.touch()
                    active_tunnel: ManagedTunnel | None = lease_tunnel
                else:
                    if lease_tunnel is not None:
                        lease_tunnel.mark_closed()
                    active_tunnel = None

                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                if leftover_body:
                    up_writer.write(leftover_body)
                    await up_writer.drain()
                await self._relay_bidirectional(reader, writer, up_reader, up_writer, active_tunnel)
                return

            # Plain HTTP Forwarding
            parsed = urlsplit(uri)
            if parsed.scheme and parsed.hostname:
                target_host = parsed.hostname
                try:
                    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
                except ValueError:
                    writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    return
                origin_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            else:
                host_hdr = ""
                for h in header_lines:
                    if h.lower().startswith("host:"):
                        host_hdr = h.split(":", 1)[1].strip()
                        break
                if not host_hdr:
                    writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    return
                try:
                    target_host, target_port = _parse_host_port(host_hdr, default_port=80)
                except ValueError:
                    writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    return
                origin_path = uri

            try:
                up_reader, up_writer, is_v6_bound = await self._connect_outbound(
                    target_host,
                    target_port,
                    leased_ipv6,
                )
            except Exception as exc:
                body = f"Proxy upstream error: {exc}".encode("utf-8")
                writer.write(
                    b"HTTP/1.1 502 Bad Gateway\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                await writer.drain()
                return

            if is_v6_bound and lease_tunnel is not None:
                uw = up_writer
                lease_tunnel.close_callback = lambda: (writer.close(), uw.close())
                lease_tunnel.touch()
                active_tunnel = lease_tunnel
            else:
                if lease_tunnel is not None:
                    lease_tunnel.mark_closed()
                active_tunnel = None

            rebuilt = [f"{req_parts[0]} {origin_path} {http_ver}"]
            for h in header_lines:
                low = h.lower()
                if low.startswith(("proxy-authorization:", "proxy-connection:", "connection:")):
                    continue
                rebuilt.append(h)
            rebuilt.append("Connection: close")
            outbound_head = ("\r\n".join(rebuilt) + "\r\n\r\n").encode("latin1")

            up_writer.write(outbound_head)
            if leftover_body:
                up_writer.write(leftover_body)
            await up_writer.drain()

            await self._relay_bidirectional(reader, writer, up_reader, up_writer, active_tunnel)
        finally:
            if lease_tunnel is not None:
                lease_tunnel.mark_closed()
            if up_writer is not None:
                try:
                    up_writer.close()
                except Exception:
                    pass
