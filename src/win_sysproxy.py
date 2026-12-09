"""Windows WinINet System Proxy Controller & Out-of-Process Crash-Recovery Watchdog.

Operating Principles (Nguyên lý vận hành):
1. Zero-Restart Browser Notification: Writes `ProxyEnable`, `ProxyServer`, and `ProxyOverride`
   under `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings`, then invokes
   `wininet.dll!InternetSetOptionW` (`SETTINGS_CHANGED=39`, `REFRESH=37`) so Chrome, Edge,
   and Windows apps adopt the proxy immediately without restarting.
2. Non-Destructive Snapshot Guard: Snapshots pre-existing user/corporate proxy settings
   exactly once when transitioning clean -> dirty, and refuses to overwrite Registry on exit
   if the user never enabled System Proxy (`if not system_proxy_dirty: return`).
3. Out-of-Process Watchdog (`--watchdog`): Runs as a separate hidden Python process tracking
   `(parent_pid, create_time)`. If the main process crashes or is killed via Task Manager,
   the Watchdog restores Windows `Internet Settings` and batch-deletes all tracked temporary
   IPv6 addresses from the Wi-Fi NIC within ~1.5 seconds.
"""

from __future__ import annotations

import argparse
import ctypes
from pathlib import Path
import subprocess
import sys
import time
from typing import Callable, Iterable, Protocol

import psutil

from src.config import ProxyRegistrySnapshot, StateStore
from src.net_ipv6 import CREATE_NO_WINDOW, remove_ipv6_addresses_sync

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37
DEFAULT_PROXY_OVERRIDE = "localhost;127.*;10.*;172.16.*;192.168.*;[::1];<local>"


class RegistryBackend(Protocol):
    def read(self) -> ProxyRegistrySnapshot: ...
    def write(self, snapshot: ProxyRegistrySnapshot) -> None: ...
    def notify_refresh(self) -> None: ...


class InMemoryRegistryBackend:
    """In-memory RegistryBackend for deterministic unit testing without modifying host proxy."""

    def __init__(self, initial: ProxyRegistrySnapshot | None = None) -> None:
        self.current = (initial or ProxyRegistrySnapshot()).model_copy(deep=True)
        self.refresh_count = 0

    def read(self) -> ProxyRegistrySnapshot:
        return self.current.model_copy(deep=True)

    def write(self, snapshot: ProxyRegistrySnapshot) -> None:
        self.current = snapshot.model_copy(deep=True)

    def notify_refresh(self) -> None:
        self.refresh_count += 1


class WindowsRegistryBackend:
    """Win32 HKCU Internet Settings + WinINet InternetSetOptionW backend."""

    def read(self) -> ProxyRegistrySnapshot:
        if sys.platform != "win32":
            return ProxyRegistrySnapshot()
        import winreg

        proxy_enable = 0
        proxy_server = ""
        proxy_override = ""
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_READ) as key:
            try:
                val, _ = winreg.QueryValueEx(key, "ProxyEnable")
                proxy_enable = int(val)
            except FileNotFoundError:
                proxy_enable = 0
            try:
                val, _ = winreg.QueryValueEx(key, "ProxyServer")
                proxy_server = str(val)
            except FileNotFoundError:
                proxy_server = ""
            try:
                val, _ = winreg.QueryValueEx(key, "ProxyOverride")
                proxy_override = str(val)
            except FileNotFoundError:
                proxy_override = ""
        return ProxyRegistrySnapshot(
            proxy_enable=proxy_enable,
            proxy_server=proxy_server,
            proxy_override=proxy_override,
        )

    def write(self, snapshot: ProxyRegistrySnapshot) -> None:
        if sys.platform != "win32":
            return
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(snapshot.proxy_enable))
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, snapshot.proxy_server)
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, snapshot.proxy_override)

    def notify_refresh(self) -> None:
        if sys.platform != "win32":
            return
        try:
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
            wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
        except Exception:
            pass


class SystemProxyManager:
    def __init__(
        self,
        store: StateStore,
        backend: RegistryBackend | None = None,
    ) -> None:
        self.store = store
        self.backend: RegistryBackend = backend or WindowsRegistryBackend()

    def is_enabled_for(self, host: str, port: int) -> bool:
        cur = self.backend.read()
        target = f"{host}:{int(port)}"
        return bool(cur.proxy_enable == 1 and target in cur.proxy_server)

    def enable(self, host: str, port: int) -> None:
        if not self.store.state.system_proxy_dirty:
            original = self.backend.read()
            self.store.mark_system_proxy_dirty(original)

        new_snap = ProxyRegistrySnapshot(
            proxy_enable=1,
            proxy_server=f"{host}:{int(port)}",
            proxy_override=DEFAULT_PROXY_OVERRIDE,
        )
        self.backend.write(new_snap)
        self.backend.notify_refresh()

    def disable(self) -> None:
        if not self.store.state.system_proxy_dirty:
            return
        prev = self.store.state.previous_proxy or ProxyRegistrySnapshot(
            proxy_enable=0,
            proxy_server="",
            proxy_override="",
        )
        self.backend.write(prev)
        self.backend.notify_refresh()
        self.store.clear_system_proxy_dirty()

    def recover_if_dirty(self) -> bool:
        if self.store.state.system_proxy_dirty:
            self.disable()
            return True
        return False


def perform_crash_cleanup(
    state_path: Path,
    backend: RegistryBackend | None = None,
    nic_remove_sync_fn: Callable[[int, Iterable[str]], None] = remove_ipv6_addresses_sync,
) -> bool:
    store = StateStore(path=state_path)
    did_work = False

    if store.state.system_proxy_dirty:
        mgr = SystemProxyManager(store=store, backend=backend)
        mgr.disable()
        did_work = True

    stale_ips = dict(store.state.allocated_nic_ips)
    if stale_ips:
        by_if: dict[int, list[str]] = {}
        for ip, if_idx in stale_ips.items():
            by_if.setdefault(if_idx, []).append(ip)
        for if_idx, ips in by_if.items():
            try:
                nic_remove_sync_fn(if_idx, ips)
            except Exception:
                pass
        store.clear_active_nic_ips()
        did_work = True

    return did_work


def spawn_cleanup_watchdog(parent_pid: int, state_path: Path) -> subprocess.Popen:
    project_root = Path(__file__).resolve().parent.parent
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "src.win_sysproxy",
            "--watchdog",
            "--parent-pid",
            str(int(parent_pid)),
            "--state-path",
            str(state_path),
        ],
        cwd=str(project_root),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
    )


def _run_watchdog_cli(parent_pid: int, state_path: Path) -> None:
    try:
        proc = psutil.Process(parent_pid)
        expected_ctime = proc.create_time()
    except psutil.Error:
        perform_crash_cleanup(state_path=state_path)
        return

    while True:
        time.sleep(1.0)
        try:
            p = psutil.Process(parent_pid)
            if not p.is_running() or abs(p.create_time() - expected_ctime) > 0.5:
                break
        except psutil.Error:
            break

    # Give graceful shutdown 0.5s to finish writing clean state before sweeping leftovers
    time.sleep(0.5)
    perform_crash_cleanup(state_path=state_path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IPv6 Shield Crash-Safe Cleanup Watchdog")
    parser.add_argument("--watchdog", action="store_true")
    parser.add_argument("--parent-pid", type=int, required=True)
    parser.add_argument("--state-path", type=str, required=True)
    ns = parser.parse_args()
    if ns.watchdog:
        _run_watchdog_cli(parent_pid=ns.parent_pid, state_path=Path(ns.state_path))
