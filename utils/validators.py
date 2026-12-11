import ipaddress
import socket

# to validate the ports and return and ordered list of ports
# takes in a list of ports seperated by commas which can include a hyphen seperated range of ports too as part of the list. e.g. 22,80,443,1000-2000
def parse_ports(port_input):

    ports = set()

    try:
        parts = port_input.split(",")

        for part in parts:

            part = part.strip()

            if "-" in part:

                start, end = map(int, part.split("-", 1))

                if not (1 <= start <= 65535 and 1 <= end <= 65535):
                    raise ValueError("Ports must be between 1 and 65535.")

                if start > end:
                    raise ValueError("Starting port cannot exceed ending port.")

                ports.update(range(start, end + 1))

            else:

                port = int(part)

                if not 1 <= port <= 65535:
                    raise ValueError("Ports must be between 1 and 65535.")

                ports.add(port)

        if not ports:
            raise ValueError("At least one port must be provided.")

        return sorted(ports)

    except ValueError as error:
        raise ValueError(f"Invalid port input: {error}")


# method to return a list of IP addr (targets) to scan
# the argument can be a single IP addr (192.168.1.1), a range of IP addr (192.168.1.1-192.168.1.100), or a CIDR notation (192.168.1.0/24)
def parse_targets(target_input):

    targets = set()

    try:
        parts = target_input.split(",")

        for part in parts:

            part = part.strip()

            if "-" in part:

                start_ip, end_ip = part.split("-", 1)

                start_ip = ipaddress.ip_address(start_ip.strip())
                end_ip = ipaddress.ip_address(end_ip.strip())

                if start_ip > end_ip:
                    raise ValueError("Starting IP cannot exceed ending IP.")

                for ip in range(int(start_ip), int(end_ip) + 1):
                    targets.add(str(ipaddress.ip_address(ip)))

            elif "/" in part:

                network = ipaddress.ip_network(part.strip(), strict=False)

                for ip in network.hosts():
                    targets.add(str(ip))

            else:

                ip = ipaddress.ip_address(part.strip())
                targets.add(str(ip))

        if not targets:
            raise ValueError("At least one target must be provided.")

        return sorted(targets)

    except ValueError as error:
        raise ValueError(f"Invalid target input: {error}")

    

# to validate the ip addr or the hostname
# def validate_target(target):

#     # First, check whether the target is an IP address
#     try:
#         ip = ipaddress.ip_address(target)
#         return str(ip)

#     except ValueError:
#         pass

#     # If it isn't an IP, validate it as a hostname
#     hostname = target.rstrip(".")

#     if not hostname or len(hostname) > 253:
#         raise ValueError("Invalid IP address or hostname.")

#     labels = hostname.split(".")

#     for label in labels:

#         if (
#             not label
#             or len(label) > 63
#             or label.startswith("-")
#             or label.endswith("-")
#             or not all(c.isalnum() or c == "-" for c in label)
#         ):
#             raise ValueError("Invalid hostname format.")

#     # Check whether the hostname resolves through DNS
#     try:
#         ip = socket.getaddrinfo(
#             hostname,
#             None,
#             type=socket.SOCK_STREAM
#         )

#         if not ip:
#             raise ValueError("Hostname could not be resolved.")

#         return ip[0][4][0]

#     except socket.gaierror:
#         raise ValueError("Hostname could not be resolved.")

