import asyncio
import base64
import ipaddress
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from src.api_ui import create_control_app
from src.config import AppSettings, Ipv4FallbackMode, ProxyRegistrySnapshot, StateStore
from src.desktop_shell import build_app_window_args
from src.net_ipv6 import Ipv6PrefixInfo, add_ipv6_and_wait_ready
from src.pool_rotator import Ipv6PoolRotator
from src.proxy_server import DualProtocolProxyServer
from src.warp_manager import WarpManager, WarpStatus
from src.win_sysproxy import InMemoryRegistryBackend, SystemProxyManager


def _fake_prefix(if_idx: int = 18, cidr: str = "2405:4802:8010:3a90::/64") -> Ipv6PrefixInfo:
    net = ipaddress.IPv6Network(cidr)
    primary = str(net.network_address + 1)
    return Ipv6PrefixInfo(
        if_index=if_idx,
        if_name="Wi-Fi",
        network_prefix=net,
        primary_ip=primary,
        has_gateway=True,
        existing_global_ips=(primary,),
    )


def test_c1_pythonw_none_streams_do_not_crash_uvicorn_logging(monkeypatch):
    import sys
    import uvicorn
    from src.desktop_shell import ensure_standard_streams

    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    ensure_standard_streams()
    assert sys.stdout is not None
    assert sys.stderr is not None
    cfg = uvicorn.Config(app=lambda scope, receive, send: None, host="127.0.0.1", port=10809, log_config=None)
    cfg.configure_logging()


def test_c2_and_i8_websocket_cswsh_secret_redaction_and_sec_fetch_site_csrf(tmp_path: Path):
    store = StateStore(path=tmp_path / "state.json")
    settings = AppSettings(proxy_auth_user="myuser", proxy_auth_pass="TopSecretPass!")
    rotator = Ipv6PoolRotator(
        settings=settings,
        store=store,
        detect_prefix_fn=_fake_prefix,
        add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
        remove_ips_fn=lambda idx, ips: asyncio.sleep(0),
    )
    sysproxy = SystemProxyManager(store=store, backend=InMemoryRegistryBackend())

    class StubWarp(WarpManager):
        async def get_status(self, expected_port: int = 40000) -> WarpStatus:
            return WarpStatus(True, True, True, expected_port, "Ready")

    app = create_control_app(
        settings=settings,
        store=store,
        rotator=rotator,
        sysproxy=sysproxy,
        warp_manager=StubWarp(exe_path="warp-cli.exe", path_exists_fn=lambda _: True),
        is_admin_fn=lambda: True,
        manage_rotator_lifecycle=True,
    )

    with TestClient(app) as client:
        # Plaintext password must NEVER leak in /api/status
        st = client.get("/api/status").json()
        assert "proxy_auth_pass" not in st["settings"]
        assert st["settings"].get("has_proxy_auth") is True

        # Cross-site GET /api/rotate from a browser (<img src=...>) sends Sec-Fetch-Site: cross-site -> 403
        cross_get = client.get("/api/rotate", headers={"Sec-Fetch-Site": "cross-site"})
        assert cross_get.status_code == 403

        # Cross-origin WebSocket connection must be rejected before streaming telemetry
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/live", headers={"Origin": "https://evil.example"}) as ws:
                ws.receive_json()


def test_c3_verify_egress_sanitizes_non_ip_html_responses_and_dashboard_escapes_html(tmp_path: Path):
    store = StateStore(path=tmp_path / "state.json")
    settings = AppSettings()
    rotator = Ipv6PoolRotator(
        settings=settings,
        store=store,
        detect_prefix_fn=_fake_prefix,
        add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
        remove_ips_fn=lambda idx, ips: asyncio.sleep(0),
    )
    sysproxy = SystemProxyManager(store=store, backend=InMemoryRegistryBackend())
    app = create_control_app(
        settings=settings,
        store=store,
        rotator=rotator,
        sysproxy=sysproxy,
        warp_manager=WarpManager(exe_path="missing.exe", path_exists_fn=lambda _: False),
        is_admin_fn=lambda: True,
    )
    with TestClient(app) as client:
        html = client.get("/").text
        assert "function escapeHtml(" in html
        assert "box.innerHTML" not in html

    from src.api_ui import sanitize_ip_response

    assert sanitize_ip_response("2405:4802:8010:3a90::1\n") == "2405:4802:8010:3a90::1"
    assert sanitize_ip_response("<script>alert(1)</script>") is None


def test_c4_lease_holds_ip_alive_across_rotation_during_slow_outbound_connect(tmp_path: Path):
    async def scenario():
        store = StateStore(path=tmp_path / "state.json")
        settings = AppSettings(rotate_interval_sec=5, pool_size=2, drain_idle_sec=0.3, drain_max_sec=2.0)
        removed: list[str] = []

        async def fake_remove(if_idx: int, ips):
            removed.extend(ips)

        rotator = Ipv6PoolRotator(
            settings=settings,
            store=store,
            detect_prefix_fn=_fake_prefix,
            add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
            remove_ips_fn=fake_remove,
            tick_interval_sec=0.04,
        )
        await rotator.start()
        try:
            leased_ip, lease_tunnel = rotator.acquire_lease()
            assert leased_ip is not None and lease_tunnel is not None

            # Rotation fires BEFORE outbound DNS/TCP finishes!
            await rotator.force_rotate()
            # Wait 3 reaper ticks while "connecting"
            await asyncio.sleep(0.16)
            assert leased_ip not in removed, "Draining reaper deleted IP mid-connect before lease closed!"

            # Once connection completes and closes, IP can drain cleanly
            lease_tunnel.mark_closed()
            await asyncio.sleep(0.15)
            assert leased_ip in removed
        finally:
            await rotator.stop_and_cleanup()

    asyncio.run(scenario())


def test_i1_sysproxy_disable_does_not_wipe_preexisting_user_proxy_when_not_dirty(tmp_path: Path):
    store = StateStore(path=tmp_path / "state.json")
    reg = InMemoryRegistryBackend(
        initial=ProxyRegistrySnapshot(
            proxy_enable=1,
            proxy_server="127.0.0.1:7890",
            proxy_override="<local>",
        )
    )
    mgr = SystemProxyManager(store=store, backend=reg)
    # User never enabled IPv6 Shield System Proxy, then exits app calling disable()
    mgr.disable()
    assert reg.current.proxy_enable == 1
    assert reg.current.proxy_server == "127.0.0.1:7890"


def test_i2_cleanup_purges_nic_ips_even_after_wifi_loss_and_dad_timeout(tmp_path: Path):
    async def scenario():
        # Part A: DAD timeout after netsh rc=0 removes the tentative address immediately
        cmds: list[list[str]] = []

        async def record_runner(cmd: list[str]) -> tuple[int, str]:
            cmds.append(cmd)
            return 0, "Ok."

        ok = await add_ipv6_and_wait_ready(
            if_index=18,
            ipv6="2405:4802:8010:3a90::dead",
            timeout_sec=0.05,
            poll_interval_sec=0.02,
            runner=record_runner,
            probe_fn=lambda _: False,
        )
        assert ok is False
        assert any("delete" in c for c in cmds), "Timed-out DAD address was not removed from NIC"

        # Part B: Wi-Fi loses IPv6 (_prefix_info becomes None), then app shuts down -> still purges NIC IPs!
        store = StateStore(path=tmp_path / "state.json")
        settings = AppSettings(pool_size=2)
        online = True
        removed_by_if: list[tuple[int, list[str]]] = []

        async def track_remove(if_idx: int, ips):
            removed_by_if.append((if_idx, list(ips)))

        rotator = Ipv6PoolRotator(
            settings=settings,
            store=store,
            detect_prefix_fn=(lambda: _fake_prefix(18) if online else None),
            add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
            remove_ips_fn=track_remove,
            tick_interval_sec=0.05,
        )
        await rotator.start()
        allocated_before_drop = set(store.state.allocated_nic_ips.keys())
        assert len(allocated_before_drop) == 3

        online = False
        await rotator.check_network_health()
        await rotator.stop_and_cleanup()

        all_removed = {ip for _, ips in removed_by_if for ip in ips}
        assert allocated_before_drop.issubset(all_removed)

    asyncio.run(scenario())


def test_i4_warp_parses_2025_json_and_text_port_format():
    async def fake_runner(args: list[str]) -> tuple[int, str]:
        if "status" in args:
            return 0, json.dumps({"status": "Connected"})
        if "settings" in args:
            if "-j" in args:
                return 0, json.dumps({"settings": {"operation_mode": "proxy", "proxy_port": 40001}})
            return 0, "(user set)\tMode: WarpProxy on port 40001"
        return 0, ""

    mgr = WarpManager(exe_path="warp-cli.exe", runner=fake_runner, path_exists_fn=lambda _: True)
    st = asyncio.run(mgr.get_status(expected_port=40000))
    assert st.proxy_mode is True
    assert st.proxy_port == 40001


def test_i5_i6_i7_i8_proxy_unicode_auth_half_close_killswitch_off_and_self_bounce(tmp_path: Path):
    async def scenario():
        # Half-close upstream server: reads until client EOF, THEN sends response!
        async def half_close_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            req = await reader.read()  # waits for client write_eof()
            writer.write(b"AFTER_EOF:" + req)
            await writer.drain()
            writer.close()

        target_srv = await asyncio.start_server(half_close_target, "127.0.0.1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]

        # Start with IPv6 OFFLINE + kill_switch_enabled=False + Vietnamese Unicode password + DIRECT IPv4 fallback
        store = StateStore(path=tmp_path / "state.json")
        settings = AppSettings(
            kill_switch_enabled=False,
            ipv4_mode=Ipv4FallbackMode.DIRECT,
            proxy_auth_user="admin",
            proxy_auth_pass="mậtkhẩu123",
            ui_port=18899,
        )
        rotator = Ipv6PoolRotator(
            settings=settings,
            store=store,
            detect_prefix_fn=lambda: None,
            add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=False),
            remove_ips_fn=lambda idx, ips: asyncio.sleep(0),
        )
        await rotator.start()
        warp = WarpManager(exe_path="missing.exe", path_exists_fn=lambda _: False)
        proxy = DualProtocolProxyServer(settings=settings, rotator=rotator, warp_manager=warp)
        proxy_port = await proxy.start(bind_port=0)
        settings.proxy_port = proxy_port

        try:
            token = base64.b64encode("admin:mậtkhẩu123".encode("utf-8")).decode("ascii")

            # 1. Kill-Switch OFF + IPv6 offline + Unicode auth + Half-Close EOF works end-to-end!
            r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
            w.write(
                (
                    f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
                    f"Proxy-Authorization: Basic {token}\r\n\r\n"
                ).encode("ascii")
            )
            await w.drain()
            est = await r.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in est
            w.write(b"PAYLOAD")
            await w.drain()
            if w.can_write_eof():
                w.write_eof()
            reply = await r.read()
            assert reply == b"AFTER_EOF:PAYLOAD"
            w.close()

            # 2. Self-connect / Control-plane UI port bounce via proxy is blocked!
            rb, wb = await asyncio.open_connection("127.0.0.1", proxy_port)
            wb.write(
                (
                    f"CONNECT 127.0.0.1:{settings.ui_port} HTTP/1.1\r\n"
                    f"Proxy-Authorization: Basic {token}\r\n\r\n"
                ).encode("ascii")
            )
            await wb.drain()
            bounce_resp = await rb.read(256)
            assert b"200 Connection Established" not in bounce_resp
            wb.close()
        finally:
            await proxy.stop()
            await rotator.stop_and_cleanup()
            target_srv.close()
            await target_srv.wait_closed()

    asyncio.run(scenario())


def test_m1_app_window_args_bypass_proxy_server():
    args = build_app_window_args("msedge.exe", "http://127.0.0.1:10809", Path("C:/temp/p"))
    assert "--no-proxy-server" in args
