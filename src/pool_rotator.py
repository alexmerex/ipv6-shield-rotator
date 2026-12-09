"""Pre-Warmed IPv6 Ring Pool, 0ms Atomic Hot-Swap, Smart Drain & Fail-Closed Kill-Switch.

Operating Principles (Nguyên lý vận hành):
1. Pre-Warmed Ring Queue (`_ready_queue`): Always maintains `pool_size` (default 3) IPv6
   addresses that have ALREADY completed Windows NDP DAD (`Preferred`). When the 5-second
   timer fires, swapping `_active_ipv6` is an O(1) memory pointer swap (0ms latency, zero
   proxy listener restarts) while background tasks asynchronously replenish the queue.
2. Lease-Before-Connect Race Prevention: `acquire_lease()` registers an active
   `ManagedTunnel` lease on `_active_ipv6` atomically *before* async DNS/TCP connect begins,
   guaranteeing the drain reaper never deletes an IP mid-handshake.
3. Smart Drain (Anti-Keep-Alive Pinning): Browsers hold `HTTPS CONNECT` HTTP/2 tunnels open
   for minutes. Once an IP rotates into `_draining`, active transfers continue uninterrupted
   (`tunnel.touch()`), while tunnels idle for >= `drain_idle_sec` (1.2s) or exceeding
   `drain_max_sec` (8.0s) are gracefully closed so the browser transparently opens a fresh
   socket on the new IPv6. Once `ref_count == 0`, the old IP is deleted from the Wi-Fi NIC.
4. OTP Lock & Fail-Closed Kill-Switch:
   - `OTP Lock` freezes the countdown during sensitive 2FA/OTP steps.
   - `Kill-Switch` monitors `/64` SLAAC & `::/0` gateway health every 3s, failing closed
     immediately on IPv6 drop so traffic never silently leaks over raw home Wi-Fi.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import time
from typing import Any, Awaitable, Callable, Iterable

from src.config import AppSettings, StateStore
from src.net_ipv6 import (
    Ipv6PrefixInfo,
    add_ipv6_and_wait_ready,
    detect_routed_ipv6_prefix,
    generate_unique_ipv6,
    remove_ipv6_addresses,
)


class KillSwitchError(RuntimeError):
    """Raised when Kill-Switch blocks proxy connections to prevent leaking real IP."""


@dataclass(eq=False)
class ManagedTunnel:
    bound_ip: str
    close_callback: Callable[[], None] = lambda: None
    opened_at: float = field(default_factory=time.monotonic)
    last_activity: float = field(default_factory=time.monotonic)
    closed: bool = False
    _on_unregister: Callable[["ManagedTunnel"], None] | None = None

    def touch(self) -> None:
        self.last_activity = time.monotonic()

    def mark_closed(self) -> None:
        if not self.closed:
            self.closed = True
            if self._on_unregister is not None:
                self._on_unregister(self)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                self.close_callback()
            except Exception:
                pass
            if self._on_unregister is not None:
                self._on_unregister(self)


@dataclass(frozen=True)
class RotatorSnapshot:
    active_ipv6: str | None
    prefix_str: str | None
    if_name: str | None
    if_index: int | None
    countdown_sec: float
    rotate_interval_sec: int
    otp_locked: bool
    kill_switch_enabled: bool
    kill_switch_tripped: bool
    kill_switch_reason: str
    ready_pool_count: int
    draining_count: int
    total_rotated: int
    active_connections: int
    recent_history: list[dict[str, Any]]


class Ipv6PoolRotator:
    """Pre-warmed IPv6 ring pool with 5s atomic swap, OTP Lock, Smart Drain, and Kill-Switch."""

    def __init__(
        self,
        settings: AppSettings,
        store: StateStore,
        detect_prefix_fn: Callable[[], Ipv6PrefixInfo | None] = detect_routed_ipv6_prefix,
        add_ip_fn: Callable[[int, str, int], Awaitable[bool]] = add_ipv6_and_wait_ready,
        remove_ips_fn: Callable[[int, Iterable[str]], Awaitable[None]] = remove_ipv6_addresses,
        on_alert_fn: Callable[[str], None] | None = None,
        tick_interval_sec: float = 0.2,
    ) -> None:
        self.settings = settings
        self.store = store
        self._detect_prefix_fn = detect_prefix_fn
        self._add_ip_fn = add_ip_fn
        self._remove_ips_fn = remove_ips_fn
        self._on_alert_fn = on_alert_fn
        self._tick_interval_sec = tick_interval_sec
        self._interval_override_for_test: float | None = None

        self._prefix_info: Ipv6PrefixInfo | None = None
        self._active_ipv6: str | None = None
        self._ready_queue: deque[str] = deque()
        self._in_flight_adding: set[str] = set()
        self._draining: dict[str, float] = {}
        self._tunnels_by_ip: dict[str, set[ManagedTunnel]] = {}

        self._otp_locked: bool = False
        self._kill_switch_tripped: bool = False
        self._kill_switch_reason: str = ""
        self._total_rotated: int = 0
        self._last_rotate_mono: float = time.monotonic()
        self._paused_remaining_sec: float | None = None
        self._recent_history: deque[dict[str, Any]] = deque(maxlen=40)

        self._swap_lock = asyncio.Lock()
        self._refill_lock = asyncio.Lock()
        self._running = False
        self._tasks: list[asyncio.Task[Any]] = []
        self._bg_refills: set[asyncio.Task[Any]] = set()

    @property
    def is_otp_locked(self) -> bool:
        return self._otp_locked

    def _effective_interval(self) -> float:
        if self._interval_override_for_test is not None:
            return self._interval_override_for_test
        return float(self.settings.rotate_interval_sec)

    def _trip_kill_switch(self, reason: str) -> None:
        was_tripped = self._kill_switch_tripped and (self._kill_switch_reason == reason)
        self._kill_switch_tripped = True
        self._kill_switch_reason = reason
        if not was_tripped and self._on_alert_fn is not None:
            try:
                self._on_alert_fn(reason)
            except Exception:
                pass

    def _clear_kill_switch(self) -> None:
        self._kill_switch_tripped = False
        self._kill_switch_reason = ""

    def _record_history(self, ip: str, trigger: str) -> None:
        now_str = datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S")
        for item in self._recent_history:
            if item.get("status") == "active":
                item["status"] = "rotated"
        self._recent_history.appendleft(
            {
                "ip": ip,
                "time": now_str,
                "trigger": trigger,
                "status": "active",
            }
        )

    def _all_excluded_ips(self) -> set[str]:
        excl: set[str] = set()
        if self._prefix_info:
            excl.update(self._prefix_info.existing_global_ips)
        if self._active_ipv6:
            excl.add(self._active_ipv6)
        excl.update(self._ready_queue)
        excl.update(self._draining.keys())
        excl.update(self._in_flight_adding)
        excl.update(self.store.state.allocated_nic_ips.keys())
        return excl

    async def _delete_tracked_ips(self, ips: Iterable[str]) -> None:
        """Delete IPs using their recorded NIC if_index from StateStore (safe across Wi-Fi drops/changes)."""
        tracked_map = self.store.state.allocated_nic_ips
        fallback_if = self._prefix_info.if_index if self._prefix_info else None
        by_if: dict[int, list[str]] = {}
        for ip in ips:
            if_idx = tracked_map.get(ip, fallback_if)
            if if_idx is not None:
                by_if.setdefault(if_idx, []).append(ip)

        for if_idx, batch in by_if.items():
            try:
                await self._remove_ips_fn(if_idx, batch)
                for ip in batch:
                    self.store.untrack_active_nic_ip(ip)
            except Exception:
                pass

    async def _purge_all_recorded_nic_ips(self) -> None:
        stale = list(self.store.state.allocated_nic_ips.keys())
        if stale:
            await self._delete_tracked_ips(stale)
        self.store.clear_active_nic_ips()

    async def _allocate_one_ip(self, info: Ipv6PrefixInfo) -> str | None:
        if not self._running:
            return None
        candidate = generate_unique_ipv6(
            prefix=info.network_prefix,
            excluded=self._all_excluded_ips(),
            is_burned_fn=self.store.is_burned,
        )
        self._in_flight_adding.add(candidate)
        try:
            self.store.track_active_nic_ip(info.if_index, candidate)
            ok = await self._add_ip_fn(info.if_index, candidate, info.network_prefix.prefixlen)
            if not ok:
                self.store.untrack_active_nic_ip(candidate)
                return None
            return candidate
        finally:
            self._in_flight_adding.discard(candidate)

    def _schedule_bg_refill(self) -> None:
        if not self._running:
            return
        task = asyncio.create_task(self._refill_pool(), name="ipv6-bg-refill")
        self._bg_refills.add(task)
        task.add_done_callback(self._bg_refills.discard)

    async def _refill_pool(self) -> None:
        if self._prefix_info is None or not self._running:
            return
        async with self._refill_lock:
            info = self._prefix_info
            if info is None or not self._running:
                return

            if self._active_ipv6 is None:
                first_ip = await self._allocate_one_ip(info)
                if first_ip is None:
                    self._trip_kill_switch(
                        "Không thể tạo IPv6 mới trên card Wi-Fi (hãy chạy ứng dụng với quyền Administrator / UAC)."
                    )
                    return
                self._active_ipv6 = first_ip
                self._total_rotated += 1
                self._last_rotate_mono = time.monotonic()
                self.store.record_burned_ip(first_ip)
                self._record_history(first_ip, "init")
                self._clear_kill_switch()

            needed = max(0, self.settings.pool_size - len(self._ready_queue))
            if needed > 0 and self._running:
                results = await asyncio.gather(
                    *(self._allocate_one_ip(info) for _ in range(needed)),
                    return_exceptions=True,
                )
                for res in results:
                    if isinstance(res, str):
                        self._ready_queue.append(res)

            if self._active_ipv6 is not None:
                self._clear_kill_switch()

    async def check_network_health(self) -> None:
        detected = await asyncio.to_thread(self._detect_prefix_fn)
        async with self._swap_lock:
            if detected is None or not detected.has_gateway:
                self._prefix_info = None
                self._trip_kill_switch(
                    "Mất kết nối IPv6 /64 trên Wi-Fi — Kill-Switch đã chặn Proxy để chống lộ IP thật."
                )
                return

            if (
                self._prefix_info is not None
                and self._prefix_info.network_prefix != detected.network_prefix
            ):
                to_flush = list(self._ready_queue)
                self._ready_queue.clear()
                if self._active_ipv6:
                    self._draining[self._active_ipv6] = time.monotonic()
                    self._active_ipv6 = None
                if to_flush:
                    await self._delete_tracked_ips(to_flush)

            self._prefix_info = detected

        await self._refill_pool()

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        await self._purge_all_recorded_nic_ips()
        await self.check_network_health()

        self._tasks = [
            asyncio.create_task(self._rotation_loop(), name="ipv6-rotation-loop"),
            asyncio.create_task(self._drain_reaper_loop(), name="ipv6-drain-reaper"),
            asyncio.create_task(self._health_monitor_loop(), name="ipv6-health-monitor"),
        ]

    async def stop_and_cleanup(self) -> None:
        self._running = False
        all_tasks = list(self._tasks) + list(self._bg_refills)
        for t in all_tasks:
            t.cancel()
        if all_tasks:
            await asyncio.gather(*all_tasks, return_exceptions=True)
        self._tasks.clear()
        self._bg_refills.clear()

        for tunnels in list(self._tunnels_by_ip.values()):
            for tun in list(tunnels):
                tun.close()
        self._tunnels_by_ip.clear()

        to_remove: set[str] = set(self.store.state.allocated_nic_ips.keys())
        if self._active_ipv6:
            to_remove.add(self._active_ipv6)
            self._active_ipv6 = None
        to_remove.update(self._ready_queue)
        self._ready_queue.clear()
        to_remove.update(self._draining.keys())
        self._draining.clear()

        if to_remove:
            await self._delete_tracked_ips(to_remove)
        self.store.clear_active_nic_ips()

    async def _perform_swap(self, trigger: str) -> str | None:
        async with self._swap_lock:
            if self._prefix_info is None:
                self._trip_kill_switch("Không có prefix IPv6 /64 khả dụng để xoay.")
                return None

            next_ip: str | None = None
            if self._ready_queue:
                next_ip = self._ready_queue.popleft()
            else:
                next_ip = await self._allocate_one_ip(self._prefix_info)

            if next_ip is None:
                self._trip_kill_switch(
                    "Không thể cấp phát IPv6 mới (kiểm tra quyền Admin hoặc kết nối IPv6 Wi-Fi)."
                )
                return None

            prev_ip = self._active_ipv6
            self._active_ipv6 = next_ip
            self._last_rotate_mono = time.monotonic()
            if self._otp_locked:
                self._paused_remaining_sec = self._effective_interval()
            self._total_rotated += 1
            self.store.record_burned_ip(next_ip)
            self._record_history(next_ip, trigger)
            self._clear_kill_switch()

            if prev_ip and prev_ip != next_ip:
                self._draining[prev_ip] = time.monotonic()

            self._schedule_bg_refill()
            return next_ip

    async def force_rotate(self) -> str | None:
        return await self._perform_swap(trigger="manual")

    def set_otp_lock(self, locked: bool) -> None:
        if locked and not self._otp_locked:
            elapsed = time.monotonic() - self._last_rotate_mono
            self._paused_remaining_sec = max(0.0, self._effective_interval() - elapsed)
            self._otp_locked = True
        elif not locked and self._otp_locked:
            interval = self._effective_interval()
            rem = min(interval, self._paused_remaining_sec if self._paused_remaining_sec is not None else interval)
            self._last_rotate_mono = time.monotonic() - (interval - rem)
            self._paused_remaining_sec = None
            self._otp_locked = False

    def update_interval(self, seconds: int) -> None:
        self.settings.rotate_interval_sec = max(2, int(seconds))
        if self._otp_locked and self._paused_remaining_sec is not None:
            self._paused_remaining_sec = min(self._paused_remaining_sec, self._effective_interval())
        self.store.update_settings(self.settings)

    def acquire_lease(self) -> tuple[str | None, ManagedTunnel | None]:
        """Atomically lease the active IPv6 and pre-register a ManagedTunnel before outbound DNS/TCP."""
        if self._kill_switch_tripped or self._active_ipv6 is None:
            if self.settings.kill_switch_enabled:
                raise KillSwitchError(
                    self._kill_switch_reason or "Chưa có địa chỉ IPv6 sẵn sàng trong Pool"
                )
            return None, None

        leased_ip = self._active_ipv6
        tunnel = ManagedTunnel(bound_ip=leased_ip)
        bucket = self._tunnels_by_ip.setdefault(leased_ip, set())
        bucket.add(tunnel)

        def _unregister(t: ManagedTunnel) -> None:
            b = self._tunnels_by_ip.get(leased_ip)
            if b is not None:
                b.discard(t)
                if not b:
                    self._tunnels_by_ip.pop(leased_ip, None)

        tunnel._on_unregister = _unregister
        return leased_ip, tunnel

    async def _rotation_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self._tick_interval_sec)
            if self._otp_locked or self._kill_switch_tripped:
                continue
            elapsed = time.monotonic() - self._last_rotate_mono
            if elapsed >= self._effective_interval():
                await self._perform_swap(trigger="timer")

    async def _drain_reaper_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self._tick_interval_sec)
            if not self._draining:
                continue
            now = time.monotonic()
            ready_to_delete: list[str] = []

            for ip, drained_at in list(self._draining.items()):
                tunnels = list(self._tunnels_by_ip.get(ip, ()))
                for tun in tunnels:
                    idle_for = now - tun.last_activity
                    drained_for = now - drained_at
                    if (
                        idle_for >= self.settings.drain_idle_sec
                        or drained_for >= self.settings.drain_max_sec
                    ):
                        tun.close()

                remaining = self._tunnels_by_ip.get(ip)
                if not remaining:
                    ready_to_delete.append(ip)
                    self._draining.pop(ip, None)

            if ready_to_delete:
                await self._delete_tracked_ips(ready_to_delete)

    async def _health_monitor_loop(self) -> None:
        while self._running:
            await asyncio.sleep(3.0)
            try:
                await self.check_network_health()
            except Exception:
                pass

    def snapshot(self) -> RotatorSnapshot:
        interval = self._effective_interval()
        if self._otp_locked:
            countdown = self._paused_remaining_sec if self._paused_remaining_sec is not None else interval
        else:
            countdown = max(0.0, interval - (time.monotonic() - self._last_rotate_mono))

        active_conns = sum(len(list(s)) for s in list(self._tunnels_by_ip.values()))
        return RotatorSnapshot(
            active_ipv6=self._active_ipv6,
            prefix_str=str(self._prefix_info.network_prefix) if self._prefix_info else None,
            if_name=self._prefix_info.if_name if self._prefix_info else None,
            if_index=self._prefix_info.if_index if self._prefix_info else None,
            countdown_sec=round(countdown, 1),
            rotate_interval_sec=self.settings.rotate_interval_sec,
            otp_locked=self._otp_locked,
            kill_switch_enabled=self.settings.kill_switch_enabled,
            kill_switch_tripped=self._kill_switch_tripped,
            kill_switch_reason=self._kill_switch_reason,
            ready_pool_count=len(self._ready_queue),
            draining_count=len(self._draining),
            total_rotated=self._total_rotated,
            active_connections=active_conns,
            recent_history=list(self._recent_history),
        )
