import asyncio
import base64
import ipaddress
from pathlib import Path

from src.config import AppSettings, Ipv4FallbackMode, StateStore
from src.net_ipv6 import Ipv6PrefixInfo
from src.pool_rotator import Ipv6PoolRotator
from src.proxy_server import DualProtocolProxyServer
from src.warp_manager import WarpManager, WarpStatus


def _loopback_v6_prefix() -> Ipv6PrefixInfo:
    return Ipv6PrefixInfo(
        if_index=1,
        if_name="Loopback",
        network_prefix=ipaddress.IPv6Network("::1/128"),
        primary_ip="::1",
        has_gateway=True,
        existing_global_ips=(),
    )


async def _make_test_rotator(tmp_path: Path, settings: AppSettings, online: bool = True) -> Ipv6PoolRotator:
    store = StateStore(path=tmp_path / "state.json")
    rotator = Ipv6PoolRotator(
        settings=settings,
        store=store,
        detect_prefix_fn=(lambda: _loopback_v6_prefix() if online else None),
        add_ip_fn=lambda idx, ip, plen=128: asyncio.sleep(0, result=True),
        remove_ips_fn=lambda idx, ips: asyncio.sleep(0),
        tick_interval_sec=0.2,
    )
    if online:
        rotator._prefix_info = _loopback_v6_prefix()
        rotator._active_ipv6 = "::1"
    else:
        await rotator.start()
    return rotator


def test_dual_protocol_http_connect_and_socks5_on_same_port_over_ipv6(tmp_path: Path):
    async def scenario():
        # Start an IPv6 echo target on [::1]:0
        async def v6_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            peer_ip = writer.get_extra_info("peername")[0]
            data = await reader.read(64)
            writer.write(f"V6({peer_ip}):".encode() + data)
            await writer.drain()
            writer.close()

        target_srv = await asyncio.start_server(v6_echo, "::1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]

        settings = AppSettings(proxy_port=10808, ipv4_mode=Ipv4FallbackMode.BLOCK)
        rotator = await _make_test_rotator(tmp_path, settings, online=True)
        warp = WarpManager(exe_path="missing-warp.exe", path_exists_fn=lambda _: False)
        proxy = DualProtocolProxyServer(settings=settings, rotator=rotator, warp_manager=warp)
        proxy_port = await proxy.start(bind_port=0)

        try:
            # 1. HTTP CONNECT over the single port
            r1, w1 = await asyncio.open_connection("127.0.0.1", proxy_port)
            w1.write(f"CONNECT [::1]:{target_port} HTTP/1.1\r\nHost: [::1]:{target_port}\r\n\r\n".encode())
            await w1.drain()
            resp_line = await r1.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in resp_line
            w1.write(b"HELLO_HTTP")
            await w1.drain()
            echoed1 = await r1.read(64)
            assert echoed1 == b"V6(::1):HELLO_HTTP"
            w1.close()

            # 2. SOCKS5 CONNECT over the EXACT SAME port
            r2, w2 = await asyncio.open_connection("127.0.0.1", proxy_port)
            w2.write(b"\x05\x01\x00")
            await w2.drain()
            assert await r2.readexactly(2) == b"\x05\x00"
            req = b"\x05\x01\x00\x04" + ipaddress.IPv6Address("::1").packed + target_port.to_bytes(2, "big")
            w2.write(req)
            await w2.drain()
            rep = await r2.readexactly(4 + 16 + 2)
            assert rep[:2] == b"\x05\x00"
            w2.write(b"HELLO_SOCKS5")
            await w2.drain()
            echoed2 = await r2.read(64)
            assert echoed2 == b"V6(::1):HELLO_SOCKS5"
            w2.close()
        finally:
            await proxy.stop()
            target_srv.close()
            await target_srv.wait_closed()

    asyncio.run(scenario())


def test_plain_http_get_rewrites_connection_close_and_checks_auth(tmp_path: Path):
    async def scenario():
        async def v6_http_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            hdr_text = raw_hdr.decode("latin1")
            assert "Connection: close" in hdr_text
            assert "Proxy-Authorization" not in hdr_text
            body = b"CLEAN_OK"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n" + body
            )
            await writer.drain()
            writer.close()

        target_srv = await asyncio.start_server(v6_http_target, "::1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]

        settings = AppSettings(proxy_auth_user="admin", proxy_auth_pass="secret123")
        rotator = await _make_test_rotator(tmp_path, settings, online=True)
        warp = WarpManager(exe_path="missing.exe", path_exists_fn=lambda _: False)
        proxy = DualProtocolProxyServer(settings=settings, rotator=rotator, warp_manager=warp)
        proxy_port = await proxy.start(bind_port=0)

        try:
            # Missing auth -> 407
            r_unauth, w_unauth = await asyncio.open_connection("127.0.0.1", proxy_port)
            w_unauth.write(f"GET http://[::1]:{target_port}/ip HTTP/1.1\r\nHost: [::1]\r\n\r\n".encode())
            await w_unauth.drain()
            unauth_resp = await r_unauth.read(256)
            assert b"407 Proxy Authentication Required" in unauth_resp
            w_unauth.close()

            # Valid auth -> 200 CLEAN_OK
            token = base64.b64encode(b"admin:secret123").decode()
            r_ok, w_ok = await asyncio.open_connection("127.0.0.1", proxy_port)
            w_ok.write(
                (
                    f"GET http://[::1]:{target_port}/ip HTTP/1.1\r\n"
                    f"Host: [::1]:{target_port}\r\n"
                    f"Connection: keep-alive\r\n"
                    f"Proxy-Authorization: Basic {token}\r\n\r\n"
                ).encode()
            )
            await w_ok.drain()
            ok_resp = await r_ok.read(512)
            assert b"200 OK" in ok_resp
            assert ok_resp.endswith(b"CLEAN_OK")
            w_ok.close()
        finally:
            await proxy.stop()
            target_srv.close()
            await target_srv.wait_closed()

    asyncio.run(scenario())


def test_ipv4_fallback_modes_block_direct_and_warp(tmp_path: Path):
    async def scenario():
        # Start an IPv4-only echo target on 127.0.0.1
        async def v4_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            data = await reader.read(32)
            writer.write(b"DIRECT_V4:" + data)
            await writer.drain()
            writer.close()

        v4_srv = await asyncio.start_server(v4_target, "127.0.0.1", 0)
        v4_port = v4_srv.sockets[0].getsockname()[1]

        # Start a fake WARP local SOCKS5 server on 127.0.0.1
        async def fake_warp_socks(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            await reader.readexactly(3)
            writer.write(b"\x05\x00")
            await writer.drain()
            hdr = await reader.readexactly(4)
            atyp = hdr[3]
            if atyp == 0x01:
                await reader.readexactly(6)
            elif atyp == 0x03:
                dlen = (await reader.readexactly(1))[0]
                await reader.readexactly(dlen + 2)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            data = await reader.read(32)
            writer.write(b"VIA_WARP:" + data)
            await writer.drain()
            writer.close()

        warp_srv = await asyncio.start_server(fake_warp_socks, "127.0.0.1", 0)
        warp_port = warp_srv.sockets[0].getsockname()[1]

        class StubReadyWarp(WarpManager):
            async def ensure_local_proxy_ready(self, port: int = 40000, wait_timeout_sec: float = 6.0) -> WarpStatus:
                return WarpStatus(True, True, True, warp_port, "Ready")

        settings = AppSettings(ipv4_mode=Ipv4FallbackMode.BLOCK, warp_port=warp_port)
        rotator = await _make_test_rotator(tmp_path, settings, online=True)
        warp = StubReadyWarp(exe_path="warp-cli.exe", path_exists_fn=lambda _: True)
        proxy = DualProtocolProxyServer(settings=settings, rotator=rotator, warp_manager=warp)
        proxy_port = await proxy.start(bind_port=0)

        try:
            # Mode 1: BLOCK -> HTTP 502
            r_blk, w_blk = await asyncio.open_connection("127.0.0.1", proxy_port)
            w_blk.write(f"CONNECT 127.0.0.1:{v4_port} HTTP/1.1\r\nHost: 127.0.0.1:{v4_port}\r\n\r\n".encode())
            await w_blk.drain()
            assert b"502" in await r_blk.read(256)
            w_blk.close()

            # Mode 2: DIRECT -> reaches v4_srv directly
            settings.ipv4_mode = Ipv4FallbackMode.DIRECT
            r_dir, w_dir = await asyncio.open_connection("127.0.0.1", proxy_port)
            w_dir.write(f"CONNECT 127.0.0.1:{v4_port} HTTP/1.1\r\nHost: 127.0.0.1:{v4_port}\r\n\r\n".encode())
            await w_dir.drain()
            assert b"200 Connection Established" in await r_dir.readuntil(b"\r\n\r\n")
            w_dir.write(b"PING")
            await w_dir.drain()
            assert await r_dir.read(32) == b"DIRECT_V4:PING"
            w_dir.close()

            # Mode 3: WARP -> routes IPv4 target via WARP SOCKS5
            settings.ipv4_mode = Ipv4FallbackMode.WARP
            r_wrp, w_wrp = await asyncio.open_connection("127.0.0.1", proxy_port)
            w_wrp.write(f"CONNECT 127.0.0.1:{v4_port} HTTP/1.1\r\nHost: 127.0.0.1:{v4_port}\r\n\r\n".encode())
            await w_wrp.drain()
            assert b"200 Connection Established" in await r_wrp.readuntil(b"\r\n\r\n")
            w_wrp.write(b"PING")
            await w_wrp.drain()
            assert await r_wrp.read(32) == b"VIA_WARP:PING"
            w_wrp.close()
        finally:
            await proxy.stop()
            v4_srv.close()
            warp_srv.close()
            await v4_srv.wait_closed()
            await warp_srv.wait_closed()

    asyncio.run(scenario())


def test_kill_switch_rejects_both_http_and_socks5(tmp_path: Path):
    async def scenario():
        settings = AppSettings(kill_switch_enabled=True)
        rotator = await _make_test_rotator(tmp_path, settings, online=False)
        warp = WarpManager(exe_path="missing.exe", path_exists_fn=lambda _: False)
        proxy = DualProtocolProxyServer(settings=settings, rotator=rotator, warp_manager=warp)
        proxy_port = await proxy.start(bind_port=0)
        try:
            # HTTP gets 503
            rh, wh = await asyncio.open_connection("127.0.0.1", proxy_port)
            wh.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            await wh.drain()
            assert b"503" in await rh.read(256)
            wh.close()

            # SOCKS5 gets failure code 0x01
            rs, ws = await asyncio.open_connection("127.0.0.1", proxy_port)
            ws.write(b"\x05\x01\x00")
            await ws.drain()
            assert await rs.readexactly(2) == b"\x05\x00"
            ws.write(b"\x05\x01\x00\x03\x0bexample.com\x01\xbb")
            await ws.drain()
            rep = await rs.readexactly(10)
            assert rep[1] != 0x00
            ws.close()
        finally:
            await proxy.stop()
            await rotator.stop_and_cleanup()

    asyncio.run(scenario())
