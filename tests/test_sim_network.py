"""Network commands of the simulated terminal (ipconfig, ping, arp, netstat, nslookup, ip, ss...)."""

from pathlib import Path

import pytest

from soc_lab import challenges
from soc_lab.sim import network, new_shell

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def files():
    return challenges.load_challenges().files


def run(shell, line):
    result = shell.run(line)
    return result.output, result.error


def test_saved_outputs_match_the_network_data():
    """logs/ws006_*.txt are the LON-WS-006 commands rendered from network.WS006: regenerate them if it changes."""
    for name, text in network.render_triage().items():
        assert (ROOT / "data" / "examples" / name).read_text(encoding="utf-8") == text, name


def test_infected_computer_matches_the_sysmon_story():
    sysmon = (ROOT / "data" / "examples" / "sysmon.json").read_text(encoding="utf-8")
    assert network.WS006.ip in sysmon and "LON-WS-006" in sysmon
    for address in ("198.51.100.23", "198.51.100.40"):  # the attacker's servers, in Sysmon and in netstat
        assert address in sysmon and any(c[2].startswith(address + ":") for c in network.WS006.connections)


@pytest.mark.parametrize("environment, line, expected", [
    ("cmd", "ipconfig", "Default Gateway . . . . . . . . . : 10.10.5.1"),
    ("cmd", "ipconfig /all", "DHCP Server . . . . . . . . . . . : 10.10.1.5"),
    ("cmd", "ping -n 2 lon-dc01", "Packets: Sent = 2, Received = 2, Lost = 0 (0% loss)"),
    ("cmd", "ping lon-prn-01", "Lost = 4 (100% loss)"),
    ("cmd", "arp -a", "10.10.5.1             00-1a-2b-3c-4d-05     dynamic"),
    ("cmd", "netstat -ano | find \"ESTABLISHED\"", "10.10.5.30:9997        ESTABLISHED     3120"),
    ("cmd", "nslookup files.example.org", "Address:  198.51.100.40"),
    ("cmd", "tracert 8.8.8.8", "Trace complete."),
    ("powershell", "ipconfig | Select-String Gateway", "10.10.5.1"),
    ("powershell", "nslookup cdn-update.example.net", "198.51.100.23"),
    ("powershell", "ping.exe -n 1 10.10.1.10", "Received = 1"),
    ("linux", "ip addr", "inet 10.10.5.22/24"),
    ("linux", "ip route", "default via 10.10.5.1"),
    ("linux", "ping -c 2 10.10.5.1", "2 packets transmitted, 2 received, 0% packet loss"),
    ("linux", "ss -tnp | grep splunkd", "10.10.5.30:9997"),
    ("linux", "host 10.10.1.16", "domain name pointer lon-ws-006.example.local."),
    ("linux", "dig +short files.example.org", "198.51.100.40"),
    ("linux", "nslookup lon-ws-006", "Address:  10.10.1.16"),
])
def test_live_commands(files, environment, line, expected):
    output, error = run(new_shell(environment, files(environment)), line)
    assert not error and expected in output, (output, error)


@pytest.mark.parametrize("environment, line, expected", [
    ("cmd", "nslookup nosuch.example.com", "Non-existent domain"),
    ("cmd", "ping nosuch", "could not find host nosuch"),
    ("cmd", "ping -t 8.8.8.8", "never stops"),
    ("linux", "ping nosuch", "Name or service not known"),
    ("linux", "ifconfig", "use ip addr"),
    ("powershell", "netstat -xyz", "netstat -ano"),
])
def test_network_errors_explain_themselves(files, environment, line, expected):
    _, error = run(new_shell(environment, files(environment)), line)
    assert expected in error


def test_linux_ping_says_it_stopped():
    """A real Linux ping never stops; the simulated one sends 4 and says how to do it on purpose."""
    assert "use ping -c 4" in network.linux("ping", ["8.8.8.8"])
    assert "use ping -c 4" not in network.linux("ping", ["-c", "4", "8.8.8.8"])
