import asyncio
import ipaddress
from pathlib import Path
from fastapi.testclient import TestClient

from src.config import AppSettings, Ipv4FallbackMode, ProxyRegistrySnapshot, StateStore
from src.net_ipv6 import Ipv6PrefixInfo
from src.pool_rotator import Ipv6PoolRotator
from src.warp_manager import WarpManager, WarpStatus
from src.win_sysproxy import InMemoryRegistryBackend, SystemProxyManager
from src.api_ui import create_control_app


def _fake_prefix() -> Ipv6PrefixInfo:
    return Ipv6PrefixInfo(
        if_index=18,
        if_name="Wi-Fi",
        network_prefix=ipaddress.IPv6Network("2405:4802:8010:3a90::/64"),
        primary_ip="2405:4802:8010:3a90::1",
        has_gateway=True,
        existing_global_ips=("2405:4802:8010:3a90::1",),
    )


def test_control_api_status_rotate_otplock_settings_and_dashboard_html(tmp_path: Path):
    store = StateStore(path=tmp_path / "state.json")
    settings = AppSettings(rotate_interval_sec=5, pool_size=2)
    rotator = Ipv6PoolRotator(
        settings=settings,
        store=store,
        detect_prefix_fn=_fake_prefix,
        add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
        remove_ips_fn=lambda idx, ips: asyncio.sleep(0),
        tick_interval_sec=0.2,
    )
    sysproxy = SystemProxyManager(
        store=store,
        backend=InMemoryRegistryBackend(ProxyRegistrySnapshot()),
    )

    class StubWarp(WarpManager):
        async def get_status(self, expected_port: int = 40000) -> WarpStatus:
            return WarpStatus(True, True, True, expected_port, "WARP Connected")

    warp = StubWarp(exe_path="warp-cli.exe", path_exists_fn=lambda _: True)
    app = create_control_app(
        settings=settings,
        store=store,
        rotator=rotator,
        sysproxy=sysproxy,
        warp_manager=warp,
        is_admin_fn=lambda: True,
        manage_rotator_lifecycle=True,
    )

    with TestClient(app) as client:
        # 1. Dashboard HTML renders
        html_res = client.get("/")
        assert html_res.status_code == 200
        assert "IPv6 Shield Rotator" in html_res.text

        # 2. Status JSON
        st1 = client.get("/api/status").json()
        assert st1["is_admin"] is True
        assert st1["rotator"]["active_ipv6"].startswith("2405:4802:8010:3a90:")
        first_ip = st1["rotator"]["active_ipv6"]

        # 3. GET /api/rotate works (compatible with Antidetect Browser rotation URL)
        rot_res = client.get("/api/rotate").json()
        assert rot_res["ok"] is True
        assert rot_res["new_ip"] != first_ip

        # 4. Toggle OTP Lock
        lock_res = client.post("/api/otp-lock", json={"locked": True}).json()
        assert lock_res["otp_locked"] is True

        # 5. Toggle System Proxy
        sp_res = client.post("/api/system-proxy", json={"enabled": True}).json()
        assert sp_res["system_proxy_enabled"] is True

        # 6. Update settings (interval + IPv4 mode)
        cfg_res = client.post(
            "/api/settings",
            json={"rotate_interval_sec": 10, "ipv4_mode": "direct", "kill_switch_enabled": True},
        ).json()
        assert cfg_res["settings"]["rotate_interval_sec"] == 10
        assert cfg_res["settings"]["ipv4_mode"] == Ipv4FallbackMode.DIRECT.value

        # 7. Cross-Origin CSRF protection blocks external websites from mutating local settings
        csrf_res = client.post(
            "/api/system-proxy",
            headers={"Origin": "https://malicious-site.example"},
            json={"enabled": True},
        )
        assert csrf_res.status_code == 403


def test_desktop_shell_discovers_installed_app_window_host():
    from src.desktop_shell import build_app_window_args, find_app_window_browser

    exe = find_app_window_browser()
    assert exe is not None
    args = build_app_window_args(exe, "http://127.0.0.1:10809", Path("C:/temp/ui_profile"))
    assert any(a.startswith("--app=http://127.0.0.1:10809") for a in args)

