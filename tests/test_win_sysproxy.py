from pathlib import Path

from src.config import ProxyRegistrySnapshot, StateStore
from src.win_sysproxy import (
    InMemoryRegistryBackend,
    SystemProxyManager,
    perform_crash_cleanup,
)


def test_enable_and_disable_preserves_original_registry_snapshot_even_if_enabled_twice(tmp_path: Path):
    store = StateStore(path=tmp_path / "state.json")
    reg = InMemoryRegistryBackend(
        initial=ProxyRegistrySnapshot(
            proxy_enable=0,
            proxy_server="corp-proxy:8080",
            proxy_override="*.corp.local",
        )
    )
    mgr = SystemProxyManager(store=store, backend=reg)

    assert mgr.is_enabled_for("127.0.0.1", 10808) is False

    mgr.enable("127.0.0.1", 10808)
    assert mgr.is_enabled_for("127.0.0.1", 10808) is True
    assert reg.current.proxy_enable == 1
    assert reg.current.proxy_server == "127.0.0.1:10808"
    assert reg.refresh_count == 1

    # Calling enable a second time MUST NOT overwrite the original corp-proxy backup!
    mgr.enable("127.0.0.1", 10999)
    assert reg.current.proxy_server == "127.0.0.1:10999"

    mgr.disable()
    assert reg.current.proxy_enable == 0
    assert reg.current.proxy_server == "corp-proxy:8080"
    assert reg.current.proxy_override == "*.corp.local"
    assert store.state.system_proxy_dirty is False


def test_watchdog_crash_cleanup_restores_proxy_and_purges_nic_ips(tmp_path: Path):
    state_path = tmp_path / "state.json"
    store = StateStore(path=state_path)
    reg = InMemoryRegistryBackend(
        initial=ProxyRegistrySnapshot(proxy_enable=0, proxy_server="", proxy_override="")
    )
    mgr = SystemProxyManager(store=store, backend=reg)
    mgr.enable("127.0.0.1", 10808)
    store.track_active_nic_ip(18, "2405:4802:8010:3a90::aaaa")
    store.track_active_nic_ip(18, "2405:4802:8010:3a90::bbbb")

    purged: list[tuple[int, list[str]]] = []

    def fake_nic_remover(if_idx: int, ips):
        purged.append((if_idx, sorted(list(ips))))

    # Simulate parent crash -> watchdog executes perform_crash_cleanup
    cleaned = perform_crash_cleanup(
        state_path=state_path,
        backend=reg,
        nic_remove_sync_fn=fake_nic_remover,
    )
    assert cleaned is True
    assert reg.current.proxy_enable == 0
    assert purged == [(18, ["2405:4802:8010:3a90::aaaa", "2405:4802:8010:3a90::bbbb"])]

    reloaded = StateStore(path=state_path)
    assert reloaded.state.system_proxy_dirty is False
    assert reloaded.state.allocated_nic_ips == {}
