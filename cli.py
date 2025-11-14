#!/usr/bin/env python3
"""
Network Scanner CLI Interface
Command-line interface for the network scanner
"""

import argparse
import sys
from scanner import NetworkScanner
from datetime import datetime


def print_banner():
    """Print application banner"""
    banner = """
╔═══════════════════════════════════════════════════════╗
║         Python Network Scanner - Nmap Alternative      ║
║                     CLI Mode                          ║
╚═══════════════════════════════════════════════════════╝
    """
    print(banner)


def progress_callback(current, total, message):
    """Simple progress callback for CLI"""
    percentage = (current / total * 100) if total > 0 else 0
    bar_length = 40
    filled = int(bar_length * current / total) if total > 0 else 0
    bar = '█' * filled + '░' * (bar_length - filled)
    print(f'\r[{bar}] {percentage:.1f}% - {message}', end='', flush=True)


def print_results(results):
    """Print scan results in a formatted table"""
    print("\n\n" + "="*80)
    print("SCAN RESULTS")
    print("="*80)

    print(f"\nScan Duration: {results['duration']:.2f} seconds")
    print(f"Hosts Scanned: {results['total_hosts']}")
    print(f"Open Ports Found: {results['open_ports']}")

    if results['alive_hosts']:
        print(f"\nAlive Hosts: {', '.join(results['alive_hosts'])}")

    if results['results']:
        print("\n" + "-"*80)
        print(f"{'Host':<20} {'Port':<8} {'Protocol':<10} {'State':<12} {'Service':<15} {'Banner':<20}")
        print("-"*80)

        for result in results['results']:
            print(f"{result['host']:<20} "
                  f"{result['port']:<8} "
                  f"{result['protocol']:<10} "
                  f"{result['state']:<12} "
                  f"{result['service']:<15} "
                  f"{result['banner'][:20]:<20}")

        print("-"*80)
    else:
        print("\nNo open ports found.")

    print()


def main():
    """Main CLI function"""
    parser = argparse.ArgumentParser(
        description='Python Network Scanner - Nmap Alternative',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -t 192.168.1.1 -p 80,443
  %(prog)s -t 192.168.1.0/24 -p 1-1000
  %(prog)s -t scanme.nmap.org -p 22,80,443 --tcp
  %(prog)s -t 10.0.0.0/24 --udp -p 53,161
        """
    )

    parser.add_argument('-t', '--target', required=True,
                       help='Target IP, hostname, or CIDR notation')
    parser.add_argument('-p', '--ports', default='',
                       help='Port specification (e.g., 80,443 or 1-1000). Leave empty for common ports')
    parser.add_argument('--tcp', action='store_true', default=True,
                       help='Perform TCP scan (default)')
    parser.add_argument('--udp', action='store_true',
                       help='Perform UDP scan')
    parser.add_argument('--no-discovery', action='store_true',
                       help='Skip host discovery phase')
    parser.add_argument('--timeout', type=float, default=1.0,
                       help='Connection timeout in seconds (default: 1.0)')
    parser.add_argument('--threads', type=int, default=100,
                       help='Number of concurrent threads (default: 100)')
    parser.add_argument('-o', '--output', type=str,
                       help='Output file (JSON format)')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')

    args = parser.parse_args()

    # Print banner
    print_banner()

    # Determine scan type
    scan_type = 'UDP' if args.udp else 'TCP'

    # Create scanner instance
    scanner = NetworkScanner(timeout=args.timeout, max_workers=args.threads)

    # Display scan configuration
    print(f"Target: {args.target}")
    print(f"Ports: {args.ports if args.ports else 'Common ports'}")
    print(f"Scan Type: {scan_type}")
    print(f"Host Discovery: {'No' if args.no_discovery else 'Yes'}")
    print(f"Threads: {args.threads}")
    print(f"Timeout: {args.timeout}s")
    print()

    try:
        # Perform scan
        print("Starting scan...")
        results = scanner.full_scan(
            target=args.target,
            port_spec=args.ports,
            scan_type=scan_type,
            host_discovery=not args.no_discovery,
            progress_callback=progress_callback if args.verbose else None
        )

        # Print results
        print_results(results)

        # Save to file if requested
        if args.output:
            import json
            export_data = {
                'scan_info': {
                    'target': args.target,
                    'scan_type': scan_type,
                    'start_time': results['start_time'].isoformat(),
                    'end_time': results['end_time'].isoformat(),
                    'duration': results['duration'],
                    'total_hosts': results['total_hosts'],
                    'open_ports': results['open_ports']
                },
                'alive_hosts': results['alive_hosts'],
                'results': results['results']
            }

            with open(args.output, 'w') as f:
                json.dump(export_data, f, indent=2)

            print(f"Results saved to {args.output}")

    except KeyboardInterrupt:
        print("\n\nScan interrupted by user.")
        scanner.stop()
        sys.exit(1)
    except Exception as e:
        print(f"\n\nError: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
