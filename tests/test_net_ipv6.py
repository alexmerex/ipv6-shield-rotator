import asyncio
import ipaddress

from src.net_ipv6 import (
    build_netsh_add_cmd,
    build_netsh_batch_delete_script,
    detect_routed_ipv6_prefix,
    generate_unique_ipv6,
    add_ipv6_and_wait_ready,
    remove_ipv6_addresses,
)


def test_build_netsh_add_cmd_enforces_active_and_skipassource():
    cmd = build_netsh_add_cmd(18, "2405:4802:8010:3a90::cafe", 64)
    assert cmd == [
        "netsh",
        "interface",
        "ipv6",
        "add",
        "address",
        "interface=18",
        "address=2405:4802:8010:3a90::cafe/64",
        "store=active",
        "skipassource=true",
    ]


def test_generate_unique_ipv6_stays_in_subnet_and_skips_burned_and_excluded():
    prefix = ipaddress.IPv6Network("2405:4802:8010:3a90::/64")
    burned = {"2405:4802:8010:3a90::2"}
    excluded = {"2405:4802:8010:3a90::3"}

    seen = set()
    for _ in range(50):
        candidate = generate_unique_ipv6(
            prefix=prefix,
            excluded=excluded | seen,
            is_burned_fn=lambda ip: ip in burned,
        )
        addr = ipaddress.IPv6Address(candidate)
        assert addr in prefix
        host_id = int(addr) & ((1 << 64) - 1)
        assert host_id > 1
        assert candidate not in burned
        assert candidate not in excluded
        assert candidate not in seen
        seen.add(candidate)


def test_add_ipv6_and_wait_ready_polls_until_dad_completes():
    attempts = 0

    async def fake_runner(cmd: list[str]) -> tuple[int, str]:
        assert "skipassource=true" in cmd
        return 0, "Ok."

    def fake_probe(ip: str) -> bool:
        nonlocal attempts
        attempts += 1
        # Simulate Windows DAD Tentative for first 2 probes, then Preferred on 3rd
        return attempts >= 3

    ok = asyncio.run(
        add_ipv6_and_wait_ready(
            if_index=18,
            ipv6="2405:4802:8010:3a90::beef",
            timeout_sec=2.0,
            poll_interval_sec=0.02,
            runner=fake_runner,
            probe_fn=fake_probe,
        )
    )
    assert ok is True
    assert attempts == 3


def test_add_ipv6_returns_false_when_netsh_denied():
    async def denied_runner(cmd: list[str]) -> tuple[int, str]:
        return 1, "The requested operation requires elevation."

    ok = asyncio.run(
        add_ipv6_and_wait_ready(
            if_index=18,
            ipv6="2405:4802:8010:3a90::beef",
            timeout_sec=0.2,
            runner=denied_runner,
            probe_fn=lambda _: True,
        )
    )
    assert ok is False


def test_remove_ipv6_addresses_batches_via_netsh_script():
    executed_cmds: list[list[str]] = []
    script_contents: list[str] = []

    async def fake_runner(cmd: list[str]) -> tuple[int, str]:
        executed_cmds.append(cmd)
        if "-f" in cmd:
            script_path = cmd[cmd.index("-f") + 1]
            with open(script_path, "r", encoding="utf-8") as fh:
                script_contents.append(fh.read())
        return 0, "Ok."

    ips = ["2405:4802:8010:3a90::101", "2405:4802:8010:3a90::102"]
    script_preview = build_netsh_batch_delete_script(18, ips)
    assert "interface ipv6 delete address interface=18 address=2405:4802:8010:3a90::101 store=active" in script_preview

    asyncio.run(remove_ipv6_addresses(18, ips, runner=fake_runner))
    assert len(executed_cmds) == 1
    assert executed_cmds[0][:2] == ["netsh", "-f"]
    assert "2405:4802:8010:3a90::102" in script_contents[0]


def test_live_host_detects_routed_ipv6_prefix():
    from src.net_ipv6 import _probe_default_outbound_v6

    outbound = _probe_default_outbound_v6()
    info = detect_routed_ipv6_prefix()
    if outbound is not None:
        assert info is not None, "Expected active IPv6 /64 prefix on host when outbound IPv6 works"
        assert info.if_index == 18 or info.if_index > 0
        assert info.network_prefix.prefixlen <= 64
        assert info.has_gateway is True
        assert ipaddress.IPv6Address(info.primary_ip) in info.network_prefix

