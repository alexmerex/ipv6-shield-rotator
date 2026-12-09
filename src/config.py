"""Configuration Models, Crash-Recovery State Store & FIFO Burned-IP Ledger.

Operating Principles (Nguyên lý vận hành):
1. Atomic Persistence: State updates serialize to a thread-unique `.tmp` file first and
   atomically swap into `%LOCALAPPDATA%\\IPv6ShieldRotator\\state.json` via `os.replace`
   (with NTFS lock retry against Windows Defender / Watchdog concurrent reads).
2. Burned-IP Anti-Reuse Ring: Tracks up to 50,000 recently used compressed IPv6 addresses
   in an `OrderedDict` FIFO ring (`O(1)` lookup & eviction) so rotated sessions never
   accidentally collide on a previously used address.
3. Crash-Recovery Ledger: Records every temporary IPv6 attached to a Windows NIC
   (`allocated_nic_ips`) plus the user's pre-existing `Internet Settings` proxy snapshot
   so an out-of-process Watchdog can restore clean OS state even after power loss.
"""

from __future__ import annotations

from collections import OrderedDict
from enum import Enum
import ipaddress
import os
from pathlib import Path
import threading
import time
from pydantic import BaseModel, Field


def default_state_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "IPv6ShieldRotator" / "state.json"


def normalize_ipv6(ip: str) -> str:
    return ipaddress.IPv6Address(ip.strip()).compressed


class Ipv4FallbackMode(str, Enum):
    WARP = "warp"
    DIRECT = "direct"
    BLOCK = "block"


class AppSettings(BaseModel):
    proxy_host: str = "127.0.0.1"
    proxy_port: int = Field(default=10808, ge=1024, le=65535)
    ui_port: int = Field(default=10809, ge=1024, le=65535)
    warp_port: int = Field(default=40000, ge=1024, le=65535)
    rotate_interval_sec: int = Field(default=5, ge=2, le=86400)
    pool_size: int = Field(default=3, ge=1, le=16)
    drain_idle_sec: float = Field(default=1.2, ge=0.1, le=60.0)
    drain_max_sec: float = Field(default=8.0, ge=0.5, le=120.0)
    ipv4_mode: Ipv4FallbackMode = Ipv4FallbackMode.WARP
    kill_switch_enabled: bool = True
    proxy_auth_user: str = ""
    proxy_auth_pass: str = ""


class ProxyRegistrySnapshot(BaseModel):
    proxy_enable: int = 0
    proxy_server: str = ""
    proxy_override: str = ""


class PersistedState(BaseModel):
    settings: AppSettings = Field(default_factory=AppSettings)
    burned_ips: list[str] = Field(default_factory=list)
    allocated_nic_ips: dict[str, int] = Field(default_factory=dict)
    system_proxy_dirty: bool = False
    previous_proxy: ProxyRegistrySnapshot | None = None


class StateStore:
    """Thread-safe atomic JSON state persistence and FIFO burned-IP ring ledger."""

    def __init__(self, path: Path | None = None, max_burned: int = 50_000) -> None:
        self.path = path or default_state_path()
        self.max_burned = max_burned
        self._lock = threading.RLock()
        self._burned_ring: OrderedDict[str, None] = OrderedDict()
        self.state = self.load()

    def load(self) -> PersistedState:
        with self._lock:
            if self.path.exists():
                try:
                    raw = self.path.read_text(encoding="utf-8")
                    loaded = PersistedState.model_validate_json(raw)
                except Exception:
                    loaded = PersistedState()
            else:
                loaded = PersistedState()

            self._burned_ring.clear()
            for ip in loaded.burned_ips[-self.max_burned :]:
                try:
                    self._burned_ring[normalize_ipv6(ip)] = None
                except ValueError:
                    continue
            loaded.burned_ips = list(self._burned_ring.keys())
            self.state = loaded
            return loaded

    def save(self, state: PersistedState | None = None) -> None:
        with self._lock:
            if state is not None:
                self.state = state
            self.state.burned_ips = list(self._burned_ring.keys())
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
            indent = 2 if len(self.state.burned_ips) <= 200 else None
            try:
                tmp_path.write_text(
                    self.state.model_dump_json(indent=indent),
                    encoding="utf-8",
                )
                for attempt in range(3):
                    try:
                        os.replace(tmp_path, self.path)
                        break
                    except PermissionError:
                        if attempt == 2:
                            raise
                        time.sleep(0.02 * (attempt + 1))
            finally:
                try:
                    if tmp_path.exists():
                        tmp_path.unlink()
                except OSError:
                    pass

    def record_burned_ip(self, ip: str) -> None:
        norm = normalize_ipv6(ip)
        with self._lock:
            if norm in self._burned_ring:
                self._burned_ring.move_to_end(norm)
            else:
                self._burned_ring[norm] = None
                while len(self._burned_ring) > self.max_burned:
                    self._burned_ring.popitem(last=False)
            self.save()

    def is_burned(self, ip: str) -> bool:
        try:
            norm = normalize_ipv6(ip)
        except ValueError:
            return False
        with self._lock:
            return norm in self._burned_ring

    def track_active_nic_ip(self, if_index: int, ip: str) -> None:
        norm = normalize_ipv6(ip)
        with self._lock:
            self.state.allocated_nic_ips[norm] = int(if_index)
            self.save()

    def untrack_active_nic_ip(self, ip: str) -> None:
        norm = normalize_ipv6(ip)
        with self._lock:
            if self.state.allocated_nic_ips.pop(norm, None) is not None:
                self.save()

    def clear_active_nic_ips(self) -> None:
        with self._lock:
            if self.state.allocated_nic_ips:
                self.state.allocated_nic_ips.clear()
                self.save()

    def mark_system_proxy_dirty(self, snapshot: ProxyRegistrySnapshot) -> None:
        with self._lock:
            self.state.previous_proxy = snapshot
            self.state.system_proxy_dirty = True
            self.save()

    def clear_system_proxy_dirty(self) -> None:
        with self._lock:
            self.state.system_proxy_dirty = False
            self.state.previous_proxy = None
            self.save()

    def update_settings(self, new_settings: AppSettings) -> None:
        with self._lock:
            self.state.settings = new_settings
            self.save()
