"""Windows Desktop Application Shell, UAC Elevation Orchestrator & Win32 System Tray.

Operating Principles (Nguyên lý vận hành):
1. `pythonw.exe` Null-Stream Safety: Windowless Python (`pythonw.exe`) sets `sys.stdout` and
   `sys.stderr` to `None`; `ensure_standard_streams()` binds them to `os.devnull` and
   disables Uvicorn TTY formatter probing (`log_config=None`).
2. Native Desktop App Window (`--app` + `--no-proxy-server`): Launches Edge/Chrome/Brave in
   standalone chromeless desktop mode with an isolated profile and `--no-proxy-server` so
   the local Control UI (`127.0.0.1:10809`) always loads instantaneously regardless of
   Kill-Switch or System Proxy state.
3. Win32 System Tray (`pywin32` `Shell_NotifyIcon`): Runs a dedicated Win32 message pump
   thread offering quick right-click actions (Open UI, Force Rotate, OTP Lock, System Proxy,
   Safe Exit) and native balloon warnings when Kill-Switch trips.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import typing
import uvicorn

from src.api_ui import create_control_app, default_is_admin
from src.config import StateStore, default_state_path
from src.net_ipv6 import CREATE_NO_WINDOW
from src.pool_rotator import Ipv6PoolRotator
from src.proxy_server import DualProtocolProxyServer
from src.warp_manager import WarpManager
from src.win_sysproxy import SystemProxyManager, spawn_cleanup_watchdog

CANDIDATE_APP_BROWSERS = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
)


def ensure_standard_streams() -> None:
    """Redirect None stdout/stderr under pythonw.exe to os.devnull so logging/uvicorn never crash."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def find_app_window_browser() -> str | None:
    for candidate in CANDIDATE_APP_BROWSERS:
        if Path(candidate).exists():
            return candidate
    return None


def build_app_window_args(browser_exe: str, url: str, profile_dir: Path) -> list[str]:
    return [
        browser_exe,
        f"--app={url}",
        "--window-size=1040,740",
        f"--user-data-dir={profile_dir}",
        "--no-proxy-server",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
    ]


def is_port_in_use(host: str, port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.4)
    try:
        return sock.connect_ex((host, int(port))) == 0
    finally:
        sock.close()


def request_uac_relaunch(
    proxy_port: int | None = None,
    ui_port: int | None = None,
    wait_port_free: bool = False,
) -> bool:
    if sys.platform != "win32":
        return False
    project_root = Path(__file__).resolve().parent.parent
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = str(pythonw if pythonw.exists() else Path(sys.executable))
    flags = ["-m", "src.desktop_shell", "--no-elevate"]
    if wait_port_free:
        flags.append("--wait-port-free")
    if proxy_port is not None:
        flags.extend(["--proxy-port", str(int(proxy_port))])
    if ui_port is not None:
        flags.extend(["--ui-port", str(int(ui_port))])
    params = " ".join(flags)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(project_root), 1)
    return int(rc) > 32


def open_desktop_window(url: str) -> subprocess.Popen | None:
    exe = find_app_window_browser()
    if exe is None:
        import webbrowser

        webbrowser.open(url)
        return None
    base_dir = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    profile_dir = base_dir / "IPv6ShieldRotator" / "desktop_ui_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)
    args = build_app_window_args(exe, url, profile_dir)
    return subprocess.Popen(
        args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
    )


class Win32SystemTray:
    """Native Windows System Tray icon & context menu using pywin32."""

    CMD_OPEN = 1001
    CMD_ROTATE = 1002
    CMD_LOCK = 1003
    CMD_SYSPROXY = 1004
    CMD_EXIT = 1005

    def __init__(
        self,
        on_open_ui: typing.Callable[[], None],
        on_rotate: typing.Callable[[], None],
        on_toggle_lock: typing.Callable[[], None],
        on_toggle_sysproxy: typing.Callable[[], None],
        on_exit: typing.Callable[[], None],
        get_state_flags: typing.Callable[[], tuple[bool, bool]],
    ) -> None:
        self._on_open_ui = on_open_ui
        self._on_rotate = on_rotate
        self._on_toggle_lock = on_toggle_lock
        self._on_toggle_sysproxy = on_toggle_sysproxy
        self._on_exit = on_exit
        self._get_state_flags = get_state_flags
        self._hwnd: int | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if sys.platform != "win32":
            return
        self._thread = threading.Thread(target=self._run_loop, name="win32-tray", daemon=True)
        self._thread.start()

    def show_balloon(self, title: str, message: str) -> None:
        if sys.platform != "win32" or not self._hwnd:
            return
        try:
            import win32gui

            nid = (
                self._hwnd,
                0,
                win32gui.NIF_INFO,
                0,
                0,
                "IPv6 Shield Rotator",
                message[:250],
                200,
                title[:60],
                win32gui.NIIF_WARNING,
            )
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, nid)
        except Exception:
            pass

    def stop(self) -> None:
        if sys.platform != "win32" or not self._hwnd:
            return
        try:
            import win32con
            import win32gui

            win32gui.PostMessage(self._hwnd, win32con.WM_CLOSE, 0, 0)
        except Exception:
            pass

    def _run_loop(self) -> None:
        try:
            import win32api
            import win32con
            import win32gui
        except ImportError:
            return

        wm_tray = win32con.WM_USER + 20

        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == wm_tray:
                if lparam == win32con.WM_LBUTTONDBLCLK:
                    self._on_open_ui()
                elif lparam == win32con.WM_RBUTTONUP:
                    self._show_menu(hwnd)
                return 0
            if msg == win32con.WM_COMMAND:
                cmd_id = win32api.LOWORD(wparam)
                if cmd_id == self.CMD_OPEN:
                    self._on_open_ui()
                elif cmd_id == self.CMD_ROTATE:
                    self._on_rotate()
                elif cmd_id == self.CMD_LOCK:
                    self._on_toggle_lock()
                elif cmd_id == self.CMD_SYSPROXY:
                    self._on_toggle_sysproxy()
                elif cmd_id == self.CMD_EXIT:
                    self._on_exit()
                return 0
            if msg == win32con.WM_CLOSE:
                try:
                    win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (hwnd, 0))
                except Exception:
                    pass
                win32gui.DestroyWindow(hwnd)
                return 0
            if msg == win32con.WM_DESTROY:
                win32gui.PostQuitMessage(0)
                return 0
            return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

        wc = win32gui.WNDCLASS()
        hinst = win32api.GetModuleHandle(None)
        wc.hInstance = hinst
        wc.lpszClassName = f"IPv6ShieldTray_{os.getpid()}"
        wc.lpfnWndProc = wnd_proc
        class_atom = win32gui.RegisterClass(wc)

        hwnd = win32gui.CreateWindow(
            class_atom,
            "IPv6 Shield Rotator Tray",
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            hinst,
            None,
        )
        self._hwnd = hwnd
        hicon = win32gui.LoadIcon(0, win32con.IDI_SHIELD)
        nid = (
            hwnd,
            0,
            win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
            wm_tray,
            hicon,
            "IPv6 Shield Rotator (127.0.0.1:10808)",
        )
        win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, nid)
        win32gui.PumpMessages()

    def _show_menu(self, hwnd: int) -> None:
        import win32con
        import win32gui

        otp_locked, sys_proxy_on = self._get_state_flags()
        menu = win32gui.CreatePopupMenu()
        try:
            win32gui.AppendMenu(menu, win32con.MF_STRING, self.CMD_OPEN, "Mở bảng điều khiển IPv6 Shield")
            win32gui.AppendMenu(menu, win32con.MF_STRING, self.CMD_ROTATE, "Xoay sang IP mới ngay")
            lock_label = "Mở khóa xoay tự động (Đang khóa OTP)" if otp_locked else "Khóa giữ IP hiện tại (Nhập OTP)"
            win32gui.AppendMenu(menu, win32con.MF_STRING, self.CMD_LOCK, lock_label)
            sp_label = "Tắt Windows System Proxy (Đang Bật)" if sys_proxy_on else "Bật Windows System Proxy toàn máy"
            win32gui.AppendMenu(menu, win32con.MF_STRING, self.CMD_SYSPROXY, sp_label)
            win32gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")
            win32gui.AppendMenu(menu, win32con.MF_STRING, self.CMD_EXIT, "Thoát an toàn & Dọn sạch IP")

            pos = win32gui.GetCursorPos()
            win32gui.SetForegroundWindow(hwnd)
            win32gui.TrackPopupMenu(
                menu,
                win32con.TPM_LEFTALIGN | win32con.TPM_BOTTOMALIGN,
                pos[0],
                pos[1],
                0,
                hwnd,
                None,
            )
            win32gui.PostMessage(hwnd, win32con.WM_NULL, 0, 0)
        finally:
            try:
                win32gui.DestroyMenu(menu)
            except Exception:
                pass


async def run_service(
    headless: bool = False,
    proxy_port_override: int | None = None,
    ui_port_override: int | None = None,
    wait_port_free: bool = False,
    state_path: Path | None = None,
) -> None:
    resolved_state_path = state_path or default_state_path()
    store = StateStore(path=resolved_state_path)
    settings = store.state.settings
    if proxy_port_override is not None:
        settings.proxy_port = proxy_port_override
    if ui_port_override is not None:
        settings.ui_port = ui_port_override

    control_host = "127.0.0.1"
    ui_url = f"http://{control_host}:{settings.ui_port}"

    if wait_port_free:
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline and is_port_in_use(control_host, settings.ui_port):
            await asyncio.sleep(0.2)

    if is_port_in_use(control_host, settings.ui_port):
        if not headless:
            open_desktop_window(ui_url)
        return

    sysproxy = SystemProxyManager(store=store)
    sysproxy.recover_if_dirty()

    watchdog_proc = spawn_cleanup_watchdog(parent_pid=os.getpid(), state_path=resolved_state_path)
    warp_manager = WarpManager()
    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()
    tray_ref: list[Win32SystemTray] = []
    window_procs: list[subprocess.Popen] = []

    def spawn_ui_window() -> None:
        proc = open_desktop_window(ui_url)
        if proc is not None:
            window_procs.append(proc)

    def on_alert(msg: str) -> None:
        if tray_ref:
            tray_ref[0].show_balloon("Cảnh báo IPv6 Shield", msg)

    rotator = Ipv6PoolRotator(
        settings=settings,
        store=store,
        on_alert_fn=on_alert,
    )
    proxy_server = DualProtocolProxyServer(
        settings=settings,
        rotator=rotator,
        warp_manager=warp_manager,
    )

    def trigger_shutdown() -> None:
        loop.call_soon_threadsafe(stop_event.set)

    def trigger_elevate() -> bool:
        ok = request_uac_relaunch(
            proxy_port=proxy_port_override,
            ui_port=ui_port_override,
            wait_port_free=True,
        )
        if ok:
            loop.call_later(0.1, stop_event.set)
        return ok

    app = create_control_app(
        settings=settings,
        store=store,
        rotator=rotator,
        sysproxy=sysproxy,
        warp_manager=warp_manager,
        on_shutdown_fn=trigger_shutdown,
        on_elevate_fn=trigger_elevate,
        manage_rotator_lifecycle=False,
    )

    uv_config = uvicorn.Config(
        app=app,
        host=control_host,
        port=settings.ui_port,
        log_level="warning",
        log_config=None,
    )
    uv_server = uvicorn.Server(uv_config)

    await rotator.start()
    await proxy_server.start()
    uv_task = asyncio.create_task(uv_server.serve(), name="uvicorn-control-plane")

    if not headless:
        tray = Win32SystemTray(
            on_open_ui=spawn_ui_window,
            on_rotate=lambda: asyncio.run_coroutine_threadsafe(rotator.force_rotate(), loop),
            on_toggle_lock=lambda: loop.call_soon_threadsafe(
                lambda: rotator.set_otp_lock(not rotator.is_otp_locked)
            ),
            on_toggle_sysproxy=lambda: loop.call_soon_threadsafe(
                lambda: sysproxy.disable()
                if sysproxy.is_enabled_for(settings.proxy_host, settings.proxy_port)
                else sysproxy.enable(settings.proxy_host, settings.proxy_port)
            ),
            on_exit=trigger_shutdown,
            get_state_flags=lambda: (
                rotator.is_otp_locked,
                sysproxy.is_enabled_for(settings.proxy_host, settings.proxy_port),
            ),
        )
        tray_ref.append(tray)
        tray.start()
        await asyncio.sleep(0.35)
        spawn_ui_window()

    try:
        await stop_event.wait()
    finally:
        uv_server.should_exit = True
        try:
            await asyncio.wait_for(uv_task, timeout=2.5)
        except Exception:
            uv_task.cancel()
        sysproxy.disable()
        await proxy_server.stop()
        await rotator.stop_and_cleanup()
        if tray_ref:
            tray_ref[0].stop()
        for proc in window_procs:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
        if watchdog_proc.poll() is None:
            try:
                watchdog_proc.terminate()
            except Exception:
                pass


def main() -> None:
    ensure_standard_streams()
    parser = argparse.ArgumentParser(description="IPv6 Shield Rotator Desktop Application")
    parser.add_argument("--headless", action="store_true", help="Run background proxy + UI server without opening desktop window/tray")
    parser.add_argument("--no-elevate", action="store_true", help="Do not auto-prompt UAC elevation on startup")
    parser.add_argument("--wait-port-free", action="store_true", help="Wait briefly for previous instance to release UI port")
    parser.add_argument("--proxy-port", type=int, default=None)
    parser.add_argument("--ui-port", type=int, default=None)
    args = parser.parse_args()

    if not args.headless and not args.no_elevate and not default_is_admin():
        if request_uac_relaunch(proxy_port=args.proxy_port, ui_port=args.ui_port):
            return

    try:
        asyncio.run(
            run_service(
                headless=args.headless,
                proxy_port_override=args.proxy_port,
                ui_port_override=args.ui_port,
                wait_port_free=args.wait_port_free,
            )
        )
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
