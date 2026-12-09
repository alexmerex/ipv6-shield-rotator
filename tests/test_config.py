from pathlib import Path
import pytest

from src.config import (
    AppSettings,
    Ipv4FallbackMode,
    ProxyRegistrySnapshot,
    StateStore,
)


def test_default_app_settings():
    settings = AppSettings()
    assert settings.proxy_host == "127.0.0.1"
    assert settings.proxy_port == 10808
    assert settings.ui_port == 10809
    assert settings.warp_port == 40000
    assert settings.rotate_interval_sec == 5
    assert settings.pool_size == 3
    assert settings.drain_idle_sec == 1.2
    assert settings.drain_max_sec == 8.0
    assert settings.ipv4_mode == Ipv4FallbackMode.WARP
    assert settings.kill_switch_enabled is True
    assert settings.proxy_auth_user == ""
    assert settings.proxy_auth_pass == ""


def test_state_store_burned_ip_fifo_ring_and_persistence(tmp_path: Path):
    state_file = tmp_path / "state.json"
    store = StateStore(path=state_file, max_burned=3)

    store.record_burned_ip("2405:4802:8010:3a90::10")
    store.record_burned_ip("2405:4802:8010:3a90::11")
    store.record_burned_ip("2405:4802:8010:3a90::12")
    assert store.is_burned("2405:4802:8010:3a90::10") is True
    assert store.is_burned("2405:4802:8010:3a90::12") is True

    # Recording a 4th distinct IP evicts the oldest one (::10)
    store.record_burned_ip("2405:4802:8010:3a90::13")
    assert store.is_burned("2405:4802:8010:3a90::10") is False
    assert store.is_burned("2405:4802:8010:3a90::11") is True
    assert store.is_burned("2405:4802:8010:3a90::13") is True

    # Reload from disk and verify burned history & settings persisted
    reloaded = StateStore(path=state_file, max_burned=3)
    assert reloaded.is_burned("2405:4802:8010:3a90::11") is True
    assert reloaded.is_burned("2405:4802:8010:3a90::13") is True
    assert reloaded.is_burned("2405:4802:8010:3a90::10") is False


def test_state_store_tracks_nic_ips_and_sysproxy_backup(tmp_path: Path):
    state_file = tmp_path / "state.json"
    store = StateStore(path=state_file)

    store.track_active_nic_ip(18, "2405:4802:8010:3a90::abcd")
    store.track_active_nic_ip(18, "2405:4802:8010:3a90::ef01")
    assert store.state.allocated_nic_ips == {
        "2405:4802:8010:3a90::abcd": 18,
        "2405:4802:8010:3a90::ef01": 18,
    }

    store.untrack_active_nic_ip("2405:4802:8010:3a90::abcd")
    assert store.state.allocated_nic_ips == {"2405:4802:8010:3a90::ef01": 18}

    snap = ProxyRegistrySnapshot(proxy_enable=0, proxy_server="", proxy_override="")
    store.mark_system_proxy_dirty(snap)
    assert store.state.system_proxy_dirty is True

    reloaded = StateStore(path=state_file)
    assert reloaded.state.system_proxy_dirty is True
    assert reloaded.state.previous_proxy is not None
    assert reloaded.state.previous_proxy.proxy_enable == 0
    assert reloaded.state.allocated_nic_ips == {"2405:4802:8010:3a90::ef01": 18}

    reloaded.clear_system_proxy_dirty()
    assert reloaded.state.system_proxy_dirty is False


def test_settings_validation_bounds():
    with pytest.raises(ValueError):
        AppSettings(rotate_interval_sec=1)
    with pytest.raises(ValueError):
        AppSettings(proxy_port=80)
