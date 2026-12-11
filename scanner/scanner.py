
from scapy.all import IP, TCP, ICMP, sr1, send
from rich.progress import Progress

import random


def syn_scan_ports(targets, ports, timeout=2,console=None):

    resultsPerTarget = []

    with Progress(console=console) as progress:
        task = progress.add_task("Scanning...", total=len(targets) * len(ports))

    for target in targets:

        results = []

        for port in ports:
            progress.update(task, description=f"Scanning {target}:{port}")

            source_port = random.randint(49152, 65535)

            # Create TCP SYN packet
            packet = (
                IP(dst=target) /
                TCP(sport=source_port, dport=port, flags="S")
            )

            # Send packet and wait for response
            response = sr1(
                packet,
                timeout=timeout,
                verbose=0
            )

            state = "Filtered"

            if response is None:
                state = "Filtered"

            elif response.haslayer(TCP):

                flags = int(response[TCP].flags)

                # SYN-ACK indicates an open port
                if (flags & 0x12) == 0x12:

                    state = "Open"

                    # Send RST to terminate the half-open connection
                    reset_packet = (
                        IP(dst=target) /
                        TCP(
                            sport=source_port,
                            dport=port,
                            flags="R",
                            seq=response.ack
                        )
                    )

                    send(reset_packet, verbose=0)

                # RST indicates a closed port
                elif flags & 0x04:

                    state = "Closed"

            elif response.haslayer(ICMP):

                # ICMP destination unreachable
                if response[ICMP].type == 3:
                    state = "Filtered"

            results.append({
                "port": port,
                "protocol": "TCP",
                "state": state
            })
            progress.advance(task)
            
        resultsPerTarget.append({
            "target": target,
            "results": results
        })

    return resultsPerTarget


def udp_scan_ports(targets, ports, timeout=2,console=None):

    #make a dummy result and append it inside resultsPerTarget to avoid errors in display_results function
    resultsPerTarget = []
    results = [{"port": 53, "protocol": "UDP", "state": "Filtered"}]
    resultsPerTarget.append({"target": "127.0.0.1", "results": results})
    return resultsPerTarget


def ack_scan_ports(targets, ports, timeout=2,console=None):
    #make a dummy result and append it inside resultsPerTarget to avoid errors in display_results function
    resultsPerTarget = []
    results = [{"port": 80, "protocol": "ACK", "state": "Filtered"}]
    resultsPerTarget.append({"target": "127.0.0.1", "results": results})
    return resultsPerTarget


def fin_scan_ports(targets, ports, timeout=2,console=None):
    #make a dummy result and append it inside resultsPerTarget to avoid errors in display_results function
    resultsPerTarget = []
    results = [{"port": 80, "protocol": "FIN", "state": "Filtered"}]
    resultsPerTarget.append({"target": "127.0.0.1", "results": results})
    return resultsPerTarget


def tcp_scan_ports(targets, ports, timeout=2,console=None):
    #make a dummy result and append it inside resultsPerTarget to avoid errors in display_results function
    resultsPerTarget = []
    results = [{"port": 80, "protocol": "tcp", "state": "Filtered"}]
    resultsPerTarget.append({"target": "127.0.0.1", "results": results})
    return resultsPerTarget
