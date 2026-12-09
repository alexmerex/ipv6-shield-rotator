import asyncio
import ipaddress
from pathlib import Path

import pytest

from src.config import AppSettings, StateStore
from src.net_ipv6 import Ipv6PrefixInfo
from src.pool_rotator import Ipv6PoolRotator, KillSwitchError, ManagedTunnel


def _fake_prefix() -> Ipv6PrefixInfo:
    return Ipv6PrefixInfo(
        if_index=18,
        if_name="Wi-Fi",
        network_prefix=ipaddress.IPv6Network("2405:4802:8010:3a90::/64"),
        primary_ip="2405:4802:8010:3a90::1",
        has_gateway=True,
        existing_global_ips=("2405:4802:8010:3a90::1",),
    )


def test_pool_prewarms_and_rotates_on_interval_without_reusing_burned_ips(tmp_path: Path):
    async def scenario():
        store = StateStore(path=tmp_path / "state.json")
        settings = AppSettings(rotate_interval_sec=2, pool_size=2, drain_idle_sec=0.1, drain_max_sec=0.5)
        added: list[str] = []
        removed: list[str] = []

        async def fake_add(if_idx: int, ip: str, prefix_len: int = 64) -> bool:
            added.append(ip)
            return True

        async def fake_remove(if_idx: int, ips):
            removed.extend(ips)

        rotator = Ipv6PoolRotator(
            settings=settings,
            store=store,
            detect_prefix_fn=_fake_prefix,
            add_ip_fn=fake_add,
            remove_ips_fn=fake_remove,
            tick_interval_sec=0.05,
        )
        await rotator.start()
        try:
            snap1 = rotator.snapshot()
            assert snap1.active_ipv6 is not None
            assert snap1.kill_switch_tripped is False
            assert snap1.ready_pool_count == 2
            first_ip = snap1.active_ipv6
            assert store.is_burned(first_ip) is True

            # Force rotate swaps atomically from ready pool
            second_ip = await rotator.force_rotate()
            assert second_ip is not None
            assert second_ip != first_ip
            assert store.is_burned(second_ip) is True

            # Wait briefly for reaper to remove drained first_ip (0 open tunnels)
            await asyncio.sleep(0.2)
            assert first_ip in removed
        finally:
            await rotator.stop_and_cleanup()

        assert store.state.allocated_nic_ips == {}

    asyncio.run(scenario())


def test_otp_lock_pauses_automatic_rotation(tmp_path: Path):
    async def scenario():
        store = StateStore(path=tmp_path / "state.json")
        settings = AppSettings(rotate_interval_sec=2, pool_size=2)

        rotator = Ipv6PoolRotator(
            settings=settings,
            store=store,
            detect_prefix_fn=_fake_prefix,
            add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
            remove_ips_fn=lambda idx, ips: asyncio.sleep(0),
            tick_interval_sec=0.05,
        )
        # Override internal rotation interval for fast test (0.15s)
        await rotator.start()
        rotator._interval_override_for_test = 0.15
        try:
            locked_ip = rotator.snapshot().active_ipv6
            rotator.set_otp_lock(True)
            await asyncio.sleep(0.35)
            assert rotator.snapshot().active_ipv6 == locked_ip
            assert rotator.snapshot().otp_locked is True

            # Unlocking resumes rotation
            rotator.set_otp_lock(False)
            await asyncio.sleep(0.25)
            assert rotator.snapshot().active_ipv6 != locked_ip
        finally:
            await rotator.stop_and_cleanup()

    asyncio.run(scenario())


def test_smart_drain_waits_for_active_tunnel_to_go_idle_before_removing_ip(tmp_path: Path):
    async def scenario():
        store = StateStore(path=tmp_path / "state.json")
        settings = AppSettings(rotate_interval_sec=5, pool_size=2, drain_idle_sec=0.25, drain_max_sec=1.5)
        removed: list[str] = []
        tunnel_closed = False

        async def fake_remove(if_idx: int, ips):
            removed.extend(ips)

        rotator = Ipv6PoolRotator(
            settings=settings,
            store=store,
            detect_prefix_fn=_fake_prefix,
            add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
            remove_ips_fn=fake_remove,
            tick_interval_sec=0.05,
        )
        await rotator.start()
        try:
            leased_ip, tunnel = rotator.acquire_lease()
            assert leased_ip is not None and tunnel is not None

            def on_close():
                nonlocal tunnel_closed
                tunnel_closed = True

            tunnel.close_callback = on_close

            # Rotate to new IP while tunnel is still active on leased_ip
            new_ip = await rotator.force_rotate()
            assert new_ip != leased_ip

            # Keep touching tunnel for 0.2s -> must NOT be closed or removed yet!
            for _ in range(3):
                await asyncio.sleep(0.08)
                tunnel.touch()
            assert tunnel_closed is False
            assert leased_ip not in removed

            # Now stop touching -> goes idle > 0.25s -> Smart Drain closes tunnel and deletes IP
            await asyncio.sleep(0.45)
            assert tunnel_closed is True
            assert leased_ip in removed
        finally:
            await rotator.stop_and_cleanup()

    asyncio.run(scenario())


def test_kill_switch_blocks_leases_when_ipv6_prefix_lost(tmp_path: Path):
    async def scenario():
        store = StateStore(path=tmp_path / "state.json")
        settings = AppSettings(rotate_interval_sec=5, pool_size=1, kill_switch_enabled=True)
        online = False
        alerts: list[str] = []

        def dynamic_detect():
            return _fake_prefix() if online else None

        rotator = Ipv6PoolRotator(
            settings=settings,
            store=store,
            detect_prefix_fn=dynamic_detect,
            add_ip_fn=lambda idx, ip, plen=64: asyncio.sleep(0, result=True),
            remove_ips_fn=lambda idx, ips: asyncio.sleep(0),
            on_alert_fn=lambda msg: alerts.append(msg),
            tick_interval_sec=0.05,
        )
        await rotator.start()
        try:
            assert rotator.snapshot().kill_switch_tripped is True
            with pytest.raises(KillSwitchError):
                rotator.acquire_lease()
            assert len(alerts) >= 1

            # When IPv6 prefix comes back online, health loop auto-recovers
            online = True
            await rotator.check_network_health()
            assert rotator.snapshot().kill_switch_tripped is False
            ip, _ = rotator.acquire_lease()
            assert ip.startswith("2405:4802:8010:3a90:")
        finally:
            await rotator.stop_and_cleanup()

    asyncio.run(scenario())
