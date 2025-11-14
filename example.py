#!/usr/bin/env python3
"""
Example usage of the Network Scanner module
"""

from scanner import NetworkScanner


def example_simple_scan():
    """Simple port scan example"""
    print("Example 1: Simple Port Scan")
    print("-" * 50)

    scanner = NetworkScanner(timeout=1.0, max_workers=50)

    # Scan localhost on common web ports
    results = scanner.full_scan(
        target='127.0.0.1',
        port_spec='80,443,8080,8443',
        scan_type='TCP',
        host_discovery=False
    )

    print(f"Duration: {results['duration']:.2f}s")
    print(f"Open ports: {results['open_ports']}")

    for result in results['results']:
        print(f"  {result['host']}:{result['port']} - {result['state']} - {result['service']}")

    print()


def example_network_scan():
    """Network range scan example"""
    print("Example 2: Network Range Scan")
    print("-" * 50)

    scanner = NetworkScanner(timeout=0.5, max_workers=100)

    # Define progress callback
    def progress(current, total, msg):
        print(f"Progress: {current}/{total} - {msg}")

    # Scan a small network range
    results = scanner.full_scan(
        target='192.168.1.0/29',  # Small range: .0 to .7
        port_spec='22,80,443',
        scan_type='TCP',
        host_discovery=True,
        progress_callback=progress
    )

    print(f"\nDuration: {results['duration']:.2f}s")
    print(f"Alive hosts: {len(results['alive_hosts'])}")
    print(f"Open ports: {results['open_ports']}")

    if results['results']:
        print("\nOpen ports found:")
        for result in results['results']:
            print(f"  {result['host']}:{result['port']} - {result['service']}")

    print()


def example_custom_scan():
    """Custom scan with port parsing"""
    print("Example 3: Custom Scan Configuration")
    print("-" * 50)

    scanner = NetworkScanner(timeout=1.0, max_workers=200)

    # Parse targets and ports
    hosts = scanner.parse_target('192.168.1.1')
    ports = scanner.parse_ports('1-100,443,8080')

    print(f"Targets: {hosts}")
    print(f"Ports to scan: {len(ports)} ports")
    print(f"Port range: {min(ports)}-{max(ports)}")

    # Perform the scan
    results = scanner.port_scan(hosts, ports[:10], scan_type='TCP')  # First 10 ports only

    print(f"\nScanned {len(hosts)} host(s) on {len(ports[:10])} port(s)")
    print(f"Open ports found: {len(results)}")

    print()


def example_service_detection():
    """Service detection example"""
    print("Example 4: Service Detection")
    print("-" * 50)

    scanner = NetworkScanner(timeout=2.0, max_workers=50)

    # Scan common service ports
    results = scanner.full_scan(
        target='127.0.0.1',
        port_spec='21,22,23,25,53,80,110,143,443,445,3306,3389,5432,8080',
        scan_type='TCP',
        host_discovery=False
    )

    print("Common Services Scanned:")
    for result in results['results']:
        banner_info = f" - {result['banner']}" if result['banner'] else ""
        print(f"  Port {result['port']:>5} ({result['service']:<12}) : {result['state']}{banner_info}")

    print()


def main():
    """Run all examples"""
    print("\n" + "="*60)
    print("Network Scanner - Python Examples")
    print("="*60 + "\n")

    try:
        example_simple_scan()
        # Uncomment to run other examples
        # example_network_scan()
        # example_custom_scan()
        # example_service_detection()

    except KeyboardInterrupt:
        print("\nExamples interrupted by user.")
    except Exception as e:
        print(f"\nError: {e}")


if __name__ == '__main__':
    main()
