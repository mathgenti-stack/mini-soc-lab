"""Network commands of the simulated terminal: ipconfig, ping, arp, netstat, nslookup, tracert (Windows) and
ip, ping, ss, nslookup, host, traceroute (Linux).

There is no real network: the commands describe a small, fixed company network (example.local), the same
one the lab's logs come from. Two machines are described:

- SOC_LAB: the analyst's own computer, what the live commands show (Windows in CMD and PowerShell, Linux in bash);
- WS006: LON-WS-006, the computer infected in the Sysmon story (logs/sysmon.json). Its network commands were
  "collected" during the investigation and are lab files (logs/ws006_*.txt), so the challenges that use them
  also work in the real Docker terminal. render_triage() writes those files from the data below.

All addresses are private (10.x) or documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .core import ShellError, Unsupported

DOMAIN = "example.local"


@dataclass(frozen=True)
class Machine:
    name: str
    ip: str
    mac: str  # Windows style, with dashes
    gateway: str
    description: str = "Intel(R) Ethernet Connection (7) I219-LM"
    mask: str = "255.255.255.0"
    dhcp: str = "10.10.1.5"
    dns: tuple[str, ...] = ("10.10.1.10", "10.10.1.11")
    ipv6: str = "fe80::5c1a:3e2f:9b40:1a06"
    lease: tuple[str, str] = ("Wednesday, October 14, 2026 7:52:10 AM", "Thursday, October 15, 2026 7:52:10 AM")
    arp: tuple[tuple[str, str], ...] = ()  # (IP, MAC) learnt dynamically
    connections: tuple[tuple[str, str, str, str, int], ...] = ()  # (proto, local, foreign, state, PID)
    processes: tuple[tuple[str, int, str, int, int], ...] = ()  # (image, PID, session, session#, memory KB)
    interface: int = 6


GATEWAY_MAC = "00-1a-2b-3c-4d-01"

WS006 = Machine(
    name="LON-WS-006", ip="10.10.1.16", mac="3C-52-82-4A-19-06", gateway="10.10.1.1",
    arp=(("10.10.1.1", GATEWAY_MAC), ("10.10.1.5", "00-15-5d-01-05-05"), ("10.10.1.10", "00-15-5d-01-0a-10"),
         ("10.10.1.11", "00-15-5d-01-0a-11"), ("10.10.1.20", "00-80-77-3a-21-9c"), ("10.10.1.23", "3c-52-82-4a-19-17"),
         ("10.10.1.31", "3c-52-82-4a-19-1f"), ("10.10.1.77", GATEWAY_MAC)),
    connections=(
        ("TCP", "0.0.0.0:135", "0.0.0.0:0", "LISTENING", 1012),
        ("TCP", "0.0.0.0:445", "0.0.0.0:0", "LISTENING", 4),
        ("TCP", "0.0.0.0:5040", "0.0.0.0:0", "LISTENING", 6876),
        ("TCP", "10.10.1.16:139", "0.0.0.0:0", "LISTENING", 4),
        ("TCP", "10.10.1.16:49702", "10.10.1.10:389", "ESTABLISHED", 812),
        ("TCP", "10.10.1.16:49733", "10.10.1.10:445", "ESTABLISHED", 4),
        ("TCP", "10.10.1.16:50112", "192.0.2.50:443", "ESTABLISHED", 6012),
        ("TCP", "10.10.1.16:50128", "192.0.2.61:443", "ESTABLISHED", 6440),
        ("TCP", "10.10.1.16:50341", "198.51.100.23:443", "CLOSE_WAIT", 7912),
        ("TCP", "10.10.1.16:50377", "192.0.2.88:443", "ESTABLISHED", 7180),
        ("TCP", "10.10.1.16:50412", "198.51.100.40:443", "ESTABLISHED", 7912),
        ("TCP", "10.10.1.16:50455", "192.0.2.90:443", "TIME_WAIT", 0),
        ("UDP", "0.0.0.0:5353", "*:*", "", 1960),
        ("UDP", "10.10.1.16:137", "*:*", "", 4),
    ),
    processes=(
        ("System Idle Process", 0, "Services", 0, 8), ("System", 4, "Services", 0, 152),
        ("lsass.exe", 812, "Services", 0, 24_116), ("svchost.exe", 1012, "Services", 0, 13_404),
        ("svchost.exe", 1960, "Services", 0, 9_872), ("explorer.exe", 5244, "Console", 1, 98_532),
        ("OUTLOOK.EXE", 6012, "Console", 1, 212_400), ("ms-teams.exe", 6440, "Console", 1, 254_116),
        ("svchost.exe", 6876, "Console", 1, 7_220), ("chrome.exe", 7016, "Console", 1, 187_940),
        ("OneDrive.exe", 7180, "Console", 1, 61_388), ("rundll32.exe", 7912, "Console", 1, 14_772),
        ("cmd.exe", 9034, "Console", 1, 4_512), ("tasklist.exe", 9120, "Console", 1, 9_040),
    ),
)

SOC_LAB = Machine(
    name="SOC-LAB", ip="10.10.5.21", mac="52-54-00-5A-10-21", gateway="10.10.5.1", ipv6="fe80::9a3c:41ff:fe5a:1021",
    lease=("Tuesday, December 8, 2026 8:02:41 AM", "Wednesday, December 9, 2026 8:02:41 AM"), interface=4,
    arp=(("10.10.5.1", "00-1a-2b-3c-4d-05"), ("10.10.5.30", "52-54-00-5a-10-30")),
    connections=(
        ("TCP", "0.0.0.0:135", "0.0.0.0:0", "LISTENING", 988),
        ("TCP", "0.0.0.0:445", "0.0.0.0:0", "LISTENING", 4),
        ("TCP", "10.10.5.21:139", "0.0.0.0:0", "LISTENING", 4),
        ("TCP", "10.10.5.21:51022", "10.10.1.10:389", "ESTABLISHED", 744),
        ("TCP", "10.10.5.21:51040", "10.10.5.30:9997", "ESTABLISHED", 3120),
        ("TCP", "10.10.5.21:51066", "192.0.2.90:443", "ESTABLISHED", 4410),
    ),
)
LINUX_LAB = {"name": "soc-lab", "ip": "10.10.5.22", "mac": "52:54:00:5a:10:22", "gateway": "10.10.5.1",
             "ipv6": "fe80::5054:ff:fe5a:1022"}

# name -> address; the company DNS server (10.10.1.10) answers for example.local and forwards the rest.
DNS = {
    "lon-dc01.example.local": "10.10.1.10", "lon-dc02.example.local": "10.10.1.11",
    "lon-dhcp01.example.local": "10.10.1.5", "lon-ws-006.example.local": "10.10.1.16",
    "lon-prn-01.example.local": "10.10.1.20", "lon-ws-023.example.local": "10.10.1.23", "lon-bkp-01.example.local": "10.10.5.20",
    "soc-lab.example.local": "10.10.5.21", "splunk.example.local": "10.10.5.30",
    "outlook.office365.com": "192.0.2.50", "teams.microsoft.com": "192.0.2.61", "www.bbc.co.uk": "192.0.2.77",
    "example-my.sharepoint.com": "192.0.2.88", "www.google.com": "192.0.2.90", "dns.google": "8.8.8.8",
    "cdn-update.example.net": "198.51.100.23", "files.example.org": "198.51.100.40",
}
# Hosts that answer ping: address -> (TTL, round-trip times in ms). Others time out (firewall or offline).
PING = {
    "10.10.1.1": (255, (1, 1, 2, 1)), "10.10.5.1": (255, (1, 1, 1, 1)), "10.10.1.5": (128, (1, 2, 1, 1)),
    "10.10.1.10": (128, (1, 1, 1, 2)), "10.10.1.11": (128, (2, 1, 1, 1)), "10.10.1.16": (128, (1, 2, 2, 1)),
    "10.10.1.23": (128, (1, 1, 1, 1)), "10.10.5.30": (64, (1, 1, 1, 1)), "10.10.5.21": (128, (0, 0, 0, 0)),
    "10.10.5.22": (64, (0, 0, 0, 0)), "10.10.5.20": (64, (1, 1, 1, 1)), "127.0.0.1": (128, (0, 0, 0, 0)),
    "8.8.8.8": (117, (12, 11, 12, 13)), "192.0.2.90": (117, (14, 13, 15, 14)), "192.0.2.50": (113, (18, 17, 18, 19)),
    "192.0.2.77": (52, (9, 10, 9, 9)), "198.51.100.23": (48, (88, 91, 87, 90)),
}
ROUTE = ("10.10.5.1", "10.10.0.1", "192.0.2.1", "192.0.2.14", "192.0.2.33")  # first hops to the internet


def _resolve(name: str) -> tuple[str, str] | None:
    """(full name, address) or None; short names get the company domain, like Windows' suffix search."""
    name = name.lower().rstrip(".")
    if _is_ip(name):
        return next(((n, ip) for n, ip in DNS.items() if ip == name), (name, name))
    if name in DNS:
        return name, DNS[name]
    if f"{name}.{DOMAIN}" in DNS:
        return f"{name}.{DOMAIN}", DNS[f"{name}.{DOMAIN}"]
    return None


def _is_ip(text: str) -> bool:
    parts = text.split(".")
    return len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts)


def _internal(ip: str) -> bool:
    return ip.startswith("10.") or ip.startswith("127.")


# ------------------------------------------------------------------------------------------- Windows output
def ipconfig(m: Machine, full: bool = False) -> str:
    def dotted(label: str, value: str) -> str:
        return f"   {_dots(label)}: {value}\n"

    out = "\nWindows IP Configuration\n\n"
    if full:
        out += (dotted("Host Name", m.name) + dotted("Primary Dns Suffix", DOMAIN) + dotted("Node Type", "Hybrid")
                + dotted("IP Routing Enabled", "No") + dotted("WINS Proxy Enabled", "No")
                + dotted("DNS Suffix Search List", DOMAIN) + "\n")
    else:
        out += "\n"
    out += "Ethernet adapter Ethernet:\n\n"
    out += dotted("Connection-specific DNS Suffix", DOMAIN)
    if full:
        out += (dotted("Description", m.description) + dotted("Physical Address", m.mac)
                + dotted("DHCP Enabled", "Yes") + dotted("Autoconfiguration Enabled", "Yes"))
    pref = "(Preferred)" if full else ""
    out += dotted("Link-local IPv6 Address", f"{m.ipv6}%{m.interface}{pref}")
    out += dotted("IPv4 Address", m.ip + pref) + dotted("Subnet Mask", m.mask)
    if full:
        out += dotted("Lease Obtained", m.lease[0]) + dotted("Lease Expires", m.lease[1])
    out += dotted("Default Gateway", m.gateway)
    if full:
        out += dotted("DHCP Server", m.dhcp)
        out += dotted("DNS Servers", m.dns[0]) + "".join(" " * 39 + f"{d}\n" for d in m.dns[1:])
        out += dotted("NetBIOS over Tcpip", "Enabled")
    return out


def _dots(label: str) -> str:
    """'IPv4 Address. . . . . . . . . . . ' like ipconfig: dots on even columns, 34 characters in all."""
    text = label + (" " if len(label) % 2 else "")
    while len(text) < 33:
        text += ". "
    return text[:33] + " "


def arp(m: Machine) -> str:
    out = f"\nInterface: {m.ip} --- 0x{m.interface:x}\n  Internet Address      Physical Address      Type\n"
    net = m.ip.rsplit(".", 1)[0]
    rows = [(ip, mac.lower(), "dynamic") for ip, mac in m.arp]
    rows += [(f"{net}.255", "ff-ff-ff-ff-ff-ff", "static"), ("224.0.0.22", "01-00-5e-00-00-16", "static"),
             ("224.0.0.251", "01-00-5e-00-00-fb", "static"), ("255.255.255.255", "ff-ff-ff-ff-ff-ff", "static")]
    return out + "".join(f"  {ip:<22}{mac:<22}{kind:<11}\n".rstrip() + "\n" for ip, mac, kind in rows)


def netstat(m: Machine, pid: bool = True, listening: bool = True) -> str:
    out = "\nActive Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n"
    if not pid:
        out = "\nActive Connections\n\n  Proto  Local Address          Foreign Address        State\n"
    for proto, local, foreign, state, number in m.connections:
        if not listening and state in ("LISTENING", ""):
            continue
        line = f"  {proto:<7}{local:<23}{foreign:<23}{state:<16}"
        out += (line + (str(number) if pid else "")).rstrip() + "\n"
    return out


def tasklist(m: Machine) -> str:
    out = ("\nImage Name                     PID Session Name        Session#    Mem Usage\n"
           "========================= ======== ================ =========== ============\n")
    for image, number, session, session_no, memory in m.processes:
        out += f"{image:<25} {number:>8} {session:<16} {session_no:>11} {f'{memory:,} K':>12}\n"
    return out


def nslookup(target: str) -> str:
    server = "Server:  lon-dc01.example.local\nAddress:  10.10.1.10\n\n"
    found = _resolve(target)
    if found is None or (found[0] == found[1] and _is_ip(target)):
        raise ShellError(server + f"*** lon-dc01.example.local can't find {target}: Non-existent domain")
    name, ip = found
    note = "" if name.endswith(DOMAIN) else "Non-authoritative answer:\n"
    return f"{server}{note}Name:    {name}\nAddress:  {ip}\n\n"


def ping_windows(target: str, count: int = 4) -> str:
    found = _resolve(target)
    if found is None:
        raise ShellError(f"Ping request could not find host {target}. Please check the name and try again.")
    name, ip = found
    title = f"{name} [{ip}]" if not _is_ip(target) else ip
    out = f"\nPinging {title} with 32 bytes of data:\n"
    reply = PING.get(ip)
    times = [reply[1][i % 4] for i in range(count)] if reply else []
    for i in range(count):
        out += (f"Reply from {ip}: bytes=32 time{'<1' if times[i] == 0 else '=' + str(times[i])}ms TTL={reply[0]}\n"
                if reply else "Request timed out.\n")
    got = count if reply else 0
    out += (f"\nPing statistics for {ip}:\n    Packets: Sent = {count}, Received = {got}, Lost = {count - got} "
            f"({(count - got) * 100 // count}% loss),\n")
    if reply:
        out += ("Approximate round trip times in milli-seconds:\n"
                f"    Minimum = {min(times)}ms, Maximum = {max(times)}ms, Average = {round(sum(times) / count)}ms\n")
    return out


def _hops(ip: str) -> list[str]:
    if _internal(ip):
        return [ip] if ip.startswith("10.10.5.") else ["10.10.5.1", ip]
    return [*ROUTE, ip]


def tracert(target: str) -> str:
    found = _resolve(target)
    if found is None:
        raise ShellError(f"Unable to resolve target system name {target}.")
    name, ip = found
    title = f"{name} [{ip}]" if name != ip else ip
    out = f"\nTracing route to {title}\nover a maximum of 30 hops:\n\n"
    for n, hop in enumerate(_hops(ip), 1):
        ms = PING.get(hop, (0, (n * 2 + 1,) * 4))[1][0] if hop == ip else n * 2 - 1
        cell = "<1 ms" if ms == 0 else f"{ms} ms"
        out += f"{n:>3}{cell:>9}{cell:>9}{cell:>9}  {hop}\n"
    return out + "\nTrace complete.\n"


# --------------------------------------------------------------------------------------------- Linux output
def ip_addr() -> str:
    m = LINUX_LAB
    return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
            f"    link/ether {m['mac']} brd ff:ff:ff:ff:ff:ff\n"
            f"    inet {m['ip']}/24 brd 10.10.5.255 scope global dynamic eth0\n"
            "       valid_lft 85841sec preferred_lft 85841sec\n"
            f"    inet6 {m['ipv6']}/64 scope link\n       valid_lft forever preferred_lft forever\n")


def ip_route() -> str:
    m = LINUX_LAB
    return (f"default via {m['gateway']} dev eth0 proto dhcp src {m['ip']} metric 100\n"
            f"10.10.5.0/24 dev eth0 proto kernel scope link src {m['ip']} metric 100\n")


def ip_neigh() -> str:
    return "10.10.5.1 dev eth0 lladdr 00:1a:2b:3c:4d:05 REACHABLE\n10.10.5.30 dev eth0 lladdr 52:54:00:5a:10:30 STALE\n"


def ss(listening: bool, processes: bool) -> str:
    rows = [("LISTEN", "0.0.0.0:22", "0.0.0.0:*", 'users:(("sshd",pid=712,fd=3))')] if listening else [
        ("ESTAB", "10.10.5.22:42118", "10.10.5.30:9997", 'users:(("splunkd",pid=1408,fd=61))'),
        ("ESTAB", "10.10.5.22:22", "10.10.5.21:51231", 'users:(("sshd",pid=2290,fd=4))')]
    out = "State   Recv-Q Send-Q Local Address:Port    Peer Address:Port" + (" Process" if processes else "") + "\n"
    for state, local, peer, proc in rows:
        out += f"{state:<8}0      0      {local:<22}{peer:<18}" + (f" {proc}" if processes else "") + "\n"
    return out.replace("Port \n", "Port\n")


def ping_linux(target: str, count: int | None) -> str:
    found = _resolve(target)
    if found is None:
        raise ShellError(f"ping: {target}: Name or service not known")
    name, ip = found
    n = count or 4
    reply = PING.get(ip)
    out = f"PING {name if not _is_ip(target) else ip} ({ip}) 56(84) bytes of data.\n"
    times = []
    for i in range(n):
        if reply:
            ms = reply[1][i % 4] + 0.21 + i * 0.07
            times.append(ms)
            out += f"64 bytes from {ip}: icmp_seq={i + 1} ttl={min(reply[0], 64)} time={ms:.2f} ms\n"
    got = len(times)
    out += (f"\n--- {name if not _is_ip(target) else ip} ping statistics ---\n"
            f"{n} packets transmitted, {got} received, {(n - got) * 100 // n}% packet loss, time {(n - 1) * 1001}ms\n")
    if times:
        avg = sum(times) / got
        out += f"rtt min/avg/max/mdev = {min(times):.3f}/{avg:.3f}/{max(times):.3f}/0.081 ms\n"
    if count is None:
        out += "(simulated terminal: stopped after 4 packets. A real Linux ping runs until Ctrl+C; use ping -c 4.)\n"
    return out


def host(target: str) -> str:
    found = _resolve(target)
    if found is None or (found[0] == found[1] and _is_ip(target)):
        raise ShellError(f"Host {target} not found: 3(NXDOMAIN)")
    name, ip = found
    if _is_ip(target):
        return f"{'.'.join(reversed(ip.split('.')))}.in-addr.arpa domain name pointer {name}.\n"
    return f"{name} has address {ip}\n"


def traceroute(target: str) -> str:
    found = _resolve(target)
    if found is None:
        raise ShellError(f"{target}: Name or service not known")
    name, ip = found
    out = f"traceroute to {name} ({ip}), 30 hops max, 60 byte packets\n"
    for n, hop in enumerate(_hops(ip), 1):
        ms = n * 2 - 1 + 0.4
        out += f"{n:>2}  {hop} ({hop})  {ms:.3f} ms  {ms + 0.1:.3f} ms  {ms + 0.2:.3f} ms\n"
    return out


# -------------------------------------------------------------------------------------------- command lines
WINDOWS_COMMANDS = ("ipconfig", "ping", "arp", "netstat", "nslookup", "tracert")
LINUX_COMMANDS = ("ip", "ping", "ss", "netstat", "nslookup", "host", "dig", "traceroute", "ifconfig", "arp")


def _operands(args: list[str]) -> list[str]:
    return [a for a in args if not a.startswith(("-", "/", "+"))]


def windows(name: str, args: list[str]) -> str:
    """Output of a Windows network command on SOC-LAB (CMD and PowerShell)."""
    name = name.lower().removesuffix(".exe")
    flags = {a.lower() for a in args}
    if name == "ipconfig":
        if flags - {"/all", "-all"}:
            raise Unsupported("ipconfig: only 'ipconfig' and 'ipconfig /all' work in the simulated terminal.")
        return ipconfig(SOC_LAB, full=bool(flags))
    if name == "arp":
        if not flags & {"-a", "/a", "-g", "/g"}:
            raise Unsupported("arp: use 'arp -a' to show the ARP cache (changing it is not supported).")
        return arp(SOC_LAB)
    if name == "netstat":
        letters = "".join(a.lstrip("-/") for a in flags)
        if set(letters) - set("ano"):
            raise Unsupported("netstat: the simulated terminal knows -a, -n and -o (for example netstat -ano).")
        return netstat(SOC_LAB, pid="o" in letters, listening="a" in letters)
    if name in ("nslookup", "ping", "tracert"):
        targets = _operands(args)
        if name == "ping":
            count = 4
            lowered = [a.lower() for a in args]
            for i, a in enumerate(lowered):
                if a in ("-n", "/n") and i + 1 < len(args) and args[i + 1].isdigit():
                    count = max(1, min(int(args[i + 1]), 20))
                    targets = [t for t in targets if t != args[i + 1]]
                elif a in ("-t", "/t"):
                    raise Unsupported("ping -t never stops; the simulated terminal sends a fixed number (-n).")
            if not targets:
                raise ShellError("Usage: ping [-n count] target_name")
            return ping_windows(targets[0], count)
        if not targets:
            raise Unsupported(f"{name}: give a name or address, for example {name} lon-dc01")
        return nslookup(targets[0]) if name == "nslookup" else tracert(targets[0])
    raise ShellError(f"'{name}' is not recognized as an internal or external command.")


def linux(name: str, args: list[str]) -> str:
    """Output of a Linux network command on soc-lab (bash)."""
    operands = _operands(args)
    if name == "ip":
        obj = (operands or ["help"])[0]
        if "addr".startswith(obj) or obj == "address":
            return ip_addr()
        if "route".startswith(obj):
            return ip_route()
        if "neighbour".startswith(obj) or obj == "neighbor":
            return ip_neigh()
        raise Unsupported("ip: the simulated terminal knows ip addr, ip route and ip neigh.")
    if name == "ifconfig":
        raise Unsupported("ifconfig is old and missing on many systems: use ip addr.")
    if name == "arp":
        raise Unsupported("arp is old on Linux: use ip neigh.")
    if name in ("ss", "netstat"):
        letters = "".join(a.lstrip("-") for a in args if a.startswith("-"))
        if set(letters) - set("tunlpa"):
            raise Unsupported(f"{name}: the simulated terminal knows -t -u -n -l -p -a (for example {name} -tnp).")
        return ss(listening="l" in letters, processes="p" in letters)
    if name == "ping":
        count = None
        rest = []
        i = 0
        while i < len(args):
            if args[i] == "-c" and i + 1 < len(args) and args[i + 1].isdigit():
                count = max(1, min(int(args[i + 1]), 20))
                i += 2
                continue
            if args[i].startswith("-c") and args[i][2:].isdigit():
                count = max(1, min(int(args[i][2:]), 20))
            elif not args[i].startswith("-"):
                rest.append(args[i])
            i += 1
        if not rest:
            raise ShellError("ping: usage error: Destination address required")
        return ping_linux(rest[0], count)
    if not operands:
        raise ShellError(f"{name}: give a name or address, for example {name} lon-dc01.example.local")
    if name == "nslookup":
        return nslookup(operands[0]).replace("Server:  lon-dc01.example.local\nAddress:  10.10.1.10\n",
                                             "Server:\t\t10.10.1.10\nAddress:\t10.10.1.10#53\n")
    if name == "dig":
        found = _resolve(operands[0])
        return f"{found[1]}\n" if found and "+short" in args else (
            host(operands[0]) + "(simulated terminal: dig shows the short answer; try dig +short NAME.)\n")
    if name == "host":
        return host(operands[0])
    return traceroute(operands[0])


def render_triage() -> dict[str, str]:
    """The LON-WS-006 command outputs saved during the investigation: lab file name -> text."""
    return {
        "ws006_ipconfig_all.txt": ipconfig(WS006, full=True),
        "ws006_arp.txt": arp(WS006),
        "ws006_netstat.txt": netstat(WS006),
        "ws006_tasklist.txt": tasklist(WS006),
    }
