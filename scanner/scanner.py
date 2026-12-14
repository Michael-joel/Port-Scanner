import errno
import random
import socket

from scapy.all import IP, TCP, UDP, ICMP, sr1, send
from rich.progress import Progress


def _random_port():
    return random.randint(49152, 65535)


def _send_tcp(target, port, flags, timeout):
    """Send one TCP probe with the given flags, return (reply, source_port)."""
    sport = _random_port()
    packet = IP(dst=target) / TCP(sport=sport, dport=port, flags=flags)
    return sr1(packet, timeout=timeout, verbose=0), sport



# probe_syn sends a SYN packet and waits for a response. If it receives a SYN-ACK, the port is open. 
# If it receives a RST, the port is closed. If it receives no response, the port is filtered.
def probe_syn(target, port, timeout):
    response, sport = _send_tcp(target, port, "S", timeout)

    if response is not None and response.haslayer(TCP):
        flags = int(response[TCP].flags)
        if (flags & 0x12) == 0x12:                      # SYN-ACK
            send(IP(dst=target) / TCP(sport=sport, dport=port,
                 flags="R", seq=response.ack), verbose=0)
            return "Open"
        if flags & 0x04:                                # RST
            return "Closed"
    return "Filtered"                                   # silence or ICMP unreachable


# probe_ack sends an ACK packet and if the port is unfiltered, it will respond with a RST packet. If the port is filtered, it will not respond.
# often used to determine the firewall rules rather than open or close ports
def probe_ack(target, port, timeout):
    response, _ = _send_tcp(target, port, "A", timeout)

    if response is not None and response.haslayer(TCP) and int(response[TCP].flags) & 0x04:
        return "Unfiltered"                             # RST: packet got through the firewall
    return "Filtered"                                   # silence or ICMP unreachable


# probe_fin sends a FIN packet and if the port is closed, it will respond with a RST packet. If the port is open, it will ignore the packet and not respond.
def probe_fin(target, port, timeout):
    response, _ = _send_tcp(target, port, "F", timeout)

    if response is None:
        return "Open|Filtered"                      # open ports ignore these packets
    if response.haslayer(TCP) and int(response[TCP].flags) & 0x04:
        return "Closed"                             # closed ports answer with RST
    return "Filtered"                               # e.g. ICMP unreachable



# probe_udp uses scapy to send a UDP packet and waits for a response. If it receives an ICMP port unreachable message, the port is closed. 
# If it receives a UDP packet, the port is open. If it receives no response, the port is open|filtered.
def probe_udp(target, port, timeout):
    response = sr1(IP(dst=target) / UDP(sport=_random_port(), dport=port),
                   timeout=timeout, verbose=0)

    if response is None:
        return "Open|Filtered"                          # no reply: open or dropped
    if response.haslayer(UDP):
        return "Open"                                   # the service answered
    if response.haslayer(ICMP) and response[ICMP].type == 3:
        return "Closed" if response[ICMP].code == 3 else "Filtered"
    return "Filtered"


# the normal tcp handshake method that completes the tcp handshake, we use the os sockets here to make a connection
def probe_connect(target, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            code = s.connect_ex((target, port))
    except OSError:                                     
        return "Filtered"

    if code == 0:
        return "Open"
    if code in (errno.ECONNREFUSED, 10061):             # 10061 = Windows "refused"
        return "Closed"
    return "Filtered"                                   # timeout or unreachable


# ---------- registry: key -> (label, protocol, probe) ----------

SCAN_TYPES = {
    "connect": ("TCP Connect scan",            "TCP", probe_connect),
    "syn":     ("SYN scan (stealth)",          "TCP", probe_syn),
    "ack":     ("ACK scan (firewall mapping)", "TCP", probe_ack),
    "fin":     ("FIN scan",                    "TCP", probe_fin),
    "udp":     ("UDP scan",                    "UDP", probe_udp),
}


# ---------- the one shared scanner ----------

def scan_ports(targets, ports, scan_type, timeout=2, console=None):
    if scan_type not in SCAN_TYPES:
        raise ValueError(f"Unknown scan type: {scan_type}")

    _, protocol, probe = SCAN_TYPES[scan_type]
    resultsPerTarget = []

    with Progress(console=console) as progress:
        task = progress.add_task("Scanning...", total=len(targets) * len(ports))

        for target in targets:
            results = []

            for port in ports:
                progress.update(task, description=f"Scanning {target}:{port}")

                results.append({
                    "port": port,
                    "protocol": protocol,
                    "state": probe(target, port, timeout),
                })
                progress.advance(task)

            resultsPerTarget.append({"target": target, "results": results})

    return resultsPerTarget