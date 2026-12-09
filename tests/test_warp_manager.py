import asyncio
import json

from src.warp_manager import WarpManager, WarpStatus


def test_warp_get_status_parses_json_connected_and_proxy_mode():
    async def fake_runner(args: list[str]) -> tuple[int, str]:
        if "status" in args:
            return 0, json.dumps({"status": "Connected"})
        if "settings" in args:
            return 0, "Mode: WarpProxy\nProxy port: 40000"
        return 0, ""

    mgr = WarpManager(exe_path="warp-cli.exe", runner=fake_runner, path_exists_fn=lambda _: True)
    st: WarpStatus = asyncio.run(mgr.get_status(expected_port=40000))
    assert st.installed is True
    assert st.connected is True
    assert st.proxy_mode is True
    assert st.proxy_port == 40000


def test_warp_ensure_local_proxy_ready_configures_and_connects():
    calls: list[list[str]] = []
    connected = False
    proxy_mode = False

    async def fake_runner(args: list[str]) -> tuple[int, str]:
        nonlocal connected, proxy_mode
        calls.append(args)
        if "status" in args:
            return 0, json.dumps({"status": "Connected" if connected else "Disconnected"})
        if "settings" in args:
            mode_str = "Proxy" if proxy_mode else "Warp"
            return 0, f"Mode: {mode_str}\nProxy port: 40000"
        if "mode" in args and "proxy" in args:
            proxy_mode = True
            return 0, "Success"
        if "connect" in args:
            connected = True
            return 0, "Success"
        return 0, "Success"

    mgr = WarpManager(exe_path="warp-cli.exe", runner=fake_runner, path_exists_fn=lambda _: True)
    st = asyncio.run(mgr.ensure_local_proxy_ready(port=40000))
    assert st.connected is True
    assert st.proxy_mode is True
    assert any("mode" in c and "proxy" in c for c in calls)
    assert any("port" in c and "40000" in c for c in calls)
    assert any("connect" in c for c in calls)


def test_open_socks5_via_warp_completes_rfc1928_handshake():
    async def scenario():
        received_target = {}

        async def fake_socks5_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            greeting = await reader.readexactly(3)
            assert greeting == b"\x05\x01\x00"
            writer.write(b"\x05\x00")
            await writer.drain()

            hdr = await reader.readexactly(4)
            assert hdr[:3] == b"\x05\x01\x00"
            atyp = hdr[3]
            if atyp == 0x03:
                dlen = (await reader.readexactly(1))[0]
                domain = (await reader.readexactly(dlen)).decode()
                port = int.from_bytes(await reader.readexactly(2), "big")
                received_target["host"] = domain
                received_target["port"] = port
            elif atyp == 0x01:
                raw_ip = await reader.readexactly(4)
                port = int.from_bytes(await reader.readexactly(2), "big")
                received_target["host"] = ".".join(str(b) for b in raw_ip)
                received_target["port"] = port

            # Reply success
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            payload = await reader.read(16)
            writer.write(b"ECHO:" + payload)
            await writer.drain()
            writer.close()

        srv = await asyncio.start_server(fake_socks5_server, "127.0.0.1", 0)
        socks_port = srv.sockets[0].getsockname()[1]
        try:
            mgr = WarpManager(exe_path="warp-cli.exe", path_exists_fn=lambda _: True)
            r, w = await mgr.open_socks5_via_warp("api.ipify.org", 443, proxy_port=socks_port)
            w.write(b"PING")
            await w.drain()
            resp = await r.read(16)
            assert resp == b"ECHO:PING"
            assert received_target == {"host": "api.ipify.org", "port": 443}
            w.close()
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(scenario())
