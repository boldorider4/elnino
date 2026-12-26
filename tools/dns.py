#!/usr/bin/env python3
"""Fake DNS server for PS5 exploit hosting. Python stdlib only.

    sudo python3 tools/dns.py [options]

The allowed exploit-host domains (manuals.playstation.net,
manuals.playstation.sony.com) are answered with this machine's LAN IP, where
host.js serves the exploit page over HTTPS. PlayStation/Sony domains are
NXDOMAINed by default to stop updates and PSN traffic. Whitelisted hosts bypass
the blocklist and are always forwarded upstream, and everything else is
forwarded to an upstream resolver so the console keeps normal connectivity.

Options:
  --ip <addr>        answer and bind with this address (default: auto-detect)
  --port <n>         UDP port to bind              (default: 53, needs root)
  --upstream <addr>  resolver to forward to        (default: 8.8.8.8)
  --no-block-psn     answer PlayStation/Sony domains with the host IP instead
                     of NXDOMAIN
  --help
"""

import argparse
import asyncio
import errno
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass
from urllib.parse import urlparse

# Explicitly whitelisted hosts bypass BLOCK_PATTERNS and are forwarded upstream.
WHITELIST_HOSTS = []
# Domains always resolved to this machine (the PS5 User's Guide manual hosts).
ALLOWED_HOSTS = {"manuals.playstation.net", "manuals.playstation.sony.com"}
# Label-aware block patterns for Sony/PlayStation domains.
BLOCK_PATTERNS = ["playstation", "sonyentertainmentnetwork", "sony.com", "scea"]

UPSTREAM_TIMEOUT = 3.0
UPSTREAM_PORT = 53
DEFAULT_TTL = 300

DEFAULT_UPSTREAM = "8.8.8.8"
PORT = 53
IP = None
BLOCK = True
UPSTREAM = DEFAULT_UPSTREAM


@dataclass
class Question:
    name: str
    type: int


@dataclass
class Query:
    id: int
    flags: int
    questions: list
    end: int


def read_u16(buf, off):
    return (buf[off] << 8) | buf[off + 1]


def normalize_host(entry):
    entry = entry.strip()
    if not entry:
        return ""
    try:
        if "://" not in entry:
            parsed = urlparse("//" + entry)
        else:
            parsed = urlparse(entry)
        return (parsed.hostname or entry).rstrip(".").lower()
    except ValueError:
        return entry.rstrip(".").lower()


WHITELIST_SET = {normalize_host(entry) for entry in WHITELIST_HOSTS if normalize_host(entry)}
ALLOWED_SET = {normalize_host(entry) for entry in ALLOWED_HOSTS if normalize_host(entry)}


def host_matches(name, host):
    """True when name is host itself or one of its subdomains."""
    return name == host or name.endswith("." + host)


def matches_pattern(name, pattern):
    """Label-aware match, so sony.com does not match notsony.com."""
    labels = name.split(".")
    pat = pattern.split(".")
    if len(pat) > len(labels):
        return False
    for i in range(len(labels) - len(pat) + 1):
        if all(labels[i + j] == pat[j] for j in range(len(pat))):
            return True
    return False


def _is_private_ipv4(ip):
    try:
        first, second = (int(part) for part in ip.split(".")[:2])
    except ValueError:
        return False
    return (
        first == 10
        or (first == 172 and 16 <= second <= 31)
        or (first == 192 and second == 168)
    )


_TUNNEL_PREFIXES = (
    "tun", "tap", "utun", "wg", "ppp", "ipsec", "tailscale", "zt", "nebula",
    "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "lxc", "cni",
    "flannel",
)
_LAN_PREFIXES = ("en", "eth", "wl", "wlan", "wlp", "enp", "ens", "eno", "em")


def _interface_score(name, ip, point_to_point):
    if ip.startswith(("127.", "169.254.")):
        return None
    if point_to_point or name.startswith(_TUNNEL_PREFIXES):
        return None
    score = 0
    if name.startswith(_LAN_PREFIXES):
        score += 2
    if _is_private_ipv4(ip):
        score += 1
    return score


def _parse_linux_interfaces(text):
    rows = []
    for line in text.splitlines():
        fields = line.split()
        if "inet" not in fields:
            continue
        name = fields[1].rstrip(":")
        ip = fields[fields.index("inet") + 1].split("/", 1)[0]
        rows.append((name, ip, "peer" in fields))
    return rows


def _parse_bsd_interfaces(text):
    rows, name, p2p = [], "", False
    for line in text.splitlines():
        if line and not line[0].isspace() and ":" in line:
            name = line.split(":", 1)[0]
            p2p = "POINTOPOINT" in line
            continue
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "inet":
            rows.append((name, fields[1], p2p or "-->" in line))
    return rows


def _lan_candidates():
    rows = []
    try:
        result = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            rows = _parse_linux_interfaces(result.stdout)
    except (OSError, subprocess.SubprocessError):
        rows = []
    if not rows:
        try:
            result = subprocess.run(
                ["ifconfig"], capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0:
                rows = _parse_bsd_interfaces(result.stdout)
        except (OSError, subprocess.SubprocessError):
            rows = []
    scored = []
    for name, ip, point_to_point in rows:
        score = _interface_score(name, ip, point_to_point)
        if score is not None:
            scored.append((score, name, ip))
    scored.sort(key=lambda row: (-row[0], row[1]))
    return [ip for _score, _name, ip in scored]


def detect_ip():
    candidates = _lan_candidates()
    if candidates:
        return candidates[0]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def parse_name(buf, off, depth=0):
    if depth > 64:
        return None
    parts = []
    while True:
        if off >= len(buf):
            return None
        length = buf[off]
        off += 1
        if length == 0:
            return ".".join(parts), off
        if length > 63:
            if (length & 0xC0) != 0xC0 or off >= len(buf):
                return None
            tail = parse_name(buf, ((length & 0x3F) << 8) | buf[off], depth + 1)
            if tail is None:
                return None
            if tail[0]:
                parts.append(tail[0])
            return ".".join(parts), off + 1
        if off + length > len(buf):
            return None
        try:
            parts.append(buf[off:off + length].decode("ascii").lower())
        except UnicodeDecodeError:
            return None
        off += length


def parse_query(msg):
    if len(msg) < 12 or (read_u16(msg, 2) & 0x8000):
        return None
    qd = read_u16(msg, 4)
    if qd < 1:
        return None
    off = 12
    questions = []
    for _ in range(qd):
        parsed = parse_name(msg, off)
        if parsed is None or parsed[1] + 4 > len(msg):
            return None
        name, end = parsed
        cls = read_u16(msg, end + 2)
        if cls != 1:
            return None
        questions.append(Question(name, read_u16(msg, end)))
        off = end + 4
    return Query(read_u16(msg, 0), read_u16(msg, 2), questions, off)


def enc_name(name):
    out = bytearray()
    for label in name.split("."):
        if label:
            out.append(len(label))
            out.extend(label.encode("latin-1"))
    out.append(0)
    return bytes(out)


def soa_record(name):
    mname = enc_name("ns." + name)
    rname = enc_name("root." + name)
    rdata = mname + rname + struct.pack("!IIIII", 1, 600, 600, 86400, 60)
    return enc_name(name) + struct.pack("!HHIH", 6, 1, 60, len(rdata)) + rdata


def build_response(q, question_bytes, ip=None, rcode=0, soa_name=None):
    flags = 0x8000 | (q.flags & 0x7900) | 0x0080 | (rcode & 0xF)
    answer = b""
    authority = b""
    ancount = 0
    nscount = 0
    if ip is not None and rcode == 0:
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, DEFAULT_TTL, 4)
            + socket.inet_aton(ip)
        )
        ancount = 1
    if soa_name:
        authority = soa_record(soa_name)
        nscount = 1
    header = struct.pack(
        "!HHHHHH", q.id, flags, len(q.questions), ancount, nscount, 0
    )
    return header + question_bytes + answer + authority


class DNSServer(asyncio.DatagramProtocol):
    def __init__(self):
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def send(self, data, addr, name, qtype, verdict):
        self.transport.sendto(data, addr)
        print(f"[dns] {addr[0]} {name} type={qtype} -> {verdict}", flush=True)

    def datagram_received(self, data, addr):
        q = parse_query(data)
        if q is None:
            return
        first = q.questions[0]
        name = first.name
        qbytes = data[12:q.end]

        if name in ALLOWED_SET:
            if first.type == 1:
                response = build_response(q, qbytes, ip=IP)
                verdict = IP
            else:
                response = build_response(q, qbytes)
                verdict = "NODATA"
            self.send(response, addr, name, first.type, verdict)
            return

        if any(host_matches(name, host) for host in WHITELIST_SET):
            asyncio.create_task(self.forward_query(q, data, addr, qbytes))
            return

        if any(matches_pattern(name, pattern) for pattern in BLOCK_PATTERNS):
            if BLOCK:
                response = build_response(
                    q, qbytes, rcode=3, soa_name=name
                )
                verdict = "NXDOMAIN"
            else:
                response = build_response(
                    q, qbytes, ip=IP if first.type == 1 else None
                )
                verdict = IP if first.type == 1 else "NODATA"
            self.send(response, addr, name, first.type, verdict)
            return

        asyncio.create_task(self.forward_query(q, data, addr, qbytes))

    async def forward_query(self, q, req, addr, qbytes):
        first = q.questions[0]
        loop = asyncio.get_running_loop()
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.setblocking(False)
        try:
            up.connect((UPSTREAM, UPSTREAM_PORT))
            await loop.sock_sendall(up, req)
            res = await asyncio.wait_for(
                loop.sock_recv(up, 65535), timeout=UPSTREAM_TIMEOUT
            )
            self.send(res, addr, first.name, first.type, f"forwarded via {UPSTREAM}")
        except asyncio.TimeoutError:
            self.send(
                build_response(q, qbytes, rcode=2),
                addr, first.name, first.type, f"TIMEOUT({UPSTREAM})",
            )
        except OSError:
            self.send(
                build_response(q, qbytes, rcode=2),
                addr, first.name, first.type, f"ERROR({UPSTREAM})",
            )
        finally:
            up.close()


def parse_args(argv):
    p = argparse.ArgumentParser(
        description="Fake DNS server for PS5 exploit hosting.",
    )
    p.add_argument("--ip", default=None,
                   help="address to answer and bind with (default: auto-detect LAN IP)")
    p.add_argument("--port", type=int, default=53,
                   help="UDP port to bind (default: 53, needs root)")
    p.add_argument("--upstream", default=DEFAULT_UPSTREAM,
                   help=f"resolver to forward to (default: {DEFAULT_UPSTREAM})")
    p.add_argument("--no-block-psn", action="store_true",
                   help="answer PlayStation/Sony domains with the host IP instead of NXDOMAIN")
    return p.parse_args(argv)


def validate_ip(value):
    try:
        socket.inet_aton(value)
    except OSError:
        raise argparse.ArgumentTypeError(f"invalid IPv4 address: {value}")
    return value


async def async_main():
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((IP, PORT))
    except OSError as e:
        sock.close()
        if e.errno == errno.EACCES:
            print(
                f"cannot bind {IP}:udp/{PORT} - retry with: "
                f"sudo python3 {sys.argv[0]}",
                file=sys.stderr,
            )
        elif e.errno == errno.EADDRINUSE:
            print(f"{IP}:udp/{PORT} already in use", file=sys.stderr)
        else:
            print(e, file=sys.stderr)
        raise SystemExit(1)

    await loop.create_datagram_endpoint(DNSServer, sock=sock)
    print(
        f"[dns] udp/{PORT} on {IP}: spoof {', '.join(sorted(ALLOWED_SET))} -> {IP}, "
        f"sony blocked {'on' if BLOCK else 'off'}, forwarding to {UPSTREAM}",
        flush=True,
    )
    await asyncio.Future()


def main(argv=None):
    global PORT, IP, BLOCK, UPSTREAM
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.ip is not None:
        args.ip = validate_ip(args.ip)
    PORT = args.port
    BLOCK = not args.no_block_psn
    UPSTREAM = args.upstream
    IP = args.ip or detect_ip()

    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
