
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

    options = {str(i): key for i, key in enumerate(SCAN_TYPES, start=1)}

    menu = Table(title="Select scan mode")
    menu.add_column("Option", justify="center", style="cyan")
    menu.add_column("Scan type")

    for number, key in options.items():
        menu.add_row(number, SCAN_TYPES[key][0])   # [0] is the label
    menu.add_row("q", "Quit")

    console.print(menu)

    choice = Prompt.ask(
        "Choose a scan mode",
        choices=list(options) + ["q"],
        default="1",
        console=console,
    )

    return None if choice == "q" else options[choice]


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

        scan_type  = choose_scan_mode()

        if scan_type is None:
            console.print("[yellow]Exiting.[/yellow]")
            return

        label = SCAN_TYPES[scan_type][0]        
        console.print(f"[yellow]Starting {label}...[/yellow]\n")

        results = scan_ports(targets, ports, scan_type, console=console)
        display_results(results)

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
