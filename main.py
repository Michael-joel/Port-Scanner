
import argparse
from rich.console import Console
from rich.table import Table
from rich.prompt import Prompt


from scanner.scanner import *

from utils.validators import parse_ports, parse_targets

console = Console()

STATE_STYLES = {
    "Open": "bold green",
    "Closed": "red",
    "Filtered": "yellow",
}

# menu key -> (label, scan function)
SCAN_MODES = {
    "1": ("TCP scan", tcp_scan_ports),
    "2": ("SYN scan (stealth)", syn_scan_ports),
    "3": ("ACK scan (firewall mapping)", ack_scan_ports),
    "4": ("UDP scan", udp_scan_ports),
    "5": ("FIN scan", fin_scan_ports),
}

def parse_arguments():

    parser = argparse.ArgumentParser(
        description="Python Port Scanner"
    )

    parser.add_argument(
        "-t", "--target",
        required=True,
        help="Target host (IP address, range, or CIDR notation)"
    )

    parser.add_argument(
        "-p", "--ports",
        required=True,
        help="Target ports (e.g. 80,443 or 20-100)"
    )

    return parser.parse_args()

def choose_scan_mode():
    menu = Table(title="Select scan mode")
    menu.add_column("Option", justify="center", style="cyan")
    menu.add_column("Scan type")

    for key, (label, _) in SCAN_MODES.items():
        menu.add_row(key, label)

    menu.add_row("q", "Quit")          

    console.print(menu)

    choice = Prompt.ask(
        "Choose a scan mode",
        choices=list(SCAN_MODES.keys())+["q"],
        default="1",
        console=console,
    )

    if choice == "q":
        return None  
    
    return SCAN_MODES[choice]


def display_results(resultsPerTarget):

    for entry in resultsPerTarget:
        target = entry["target"]
        results = entry["results"]

        table = Table(title=f"Scan results for {target}")
        table.add_column("Port", justify="right", style="cyan")
        table.add_column("Protocol")
        table.add_column("State")

        for r in results:
            style = STATE_STYLES.get(r["state"], "white")
            table.add_row(
                str(r["port"]),
                r["protocol"],
                f"[{style}]{r['state']}[/{style}]",
            )

        console.print(table)
        console.print()  # blank line between targets

def main():

    args = parse_arguments()

    try:
        ports = parse_ports(args.ports)
        targets = parse_targets(args.target)

        selection = choose_scan_mode()

        if selection is None:
            console.print("[yellow]Exiting.[/yellow]")
            return

        label, scan_function = selection

       

        console.print(f"[yellow]Starting {label}...[/yellow]\n")

        resultsPerTarget = scan_function(targets, ports, console=console)

        display_results(resultsPerTarget)

        console.print("\n[green]Scan completed![/green]")

    except ValueError as error:
        console.print(f"[red]Error: {error}[/red]")
        # return
    
    except PermissionError:

        console.print(
            "[red]Permission denied. Run CMD as Administrator.[/red]"
        )
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted. Exiting.[/yellow]")



if __name__ == "__main__":
    main()
