#!/usr/bin/env python3
"""
Network Scanner Core Module
Provides network scanning functionality similar to nmap
"""

import socket
import threading
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Tuple, Callable, Optional
import time
from datetime import datetime


class NetworkScanner:
    """Main network scanner class with various scanning capabilities"""

    # Common ports and their services
    COMMON_PORTS = {
        20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
        445: 'SMB', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
        5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt',
        27017: 'MongoDB', 1433: 'MSSQL', 139: 'NetBIOS', 161: 'SNMP',
        389: 'LDAP', 636: 'LDAPS', 1521: 'Oracle', 2049: 'NFS',
        3268: 'LDAP-GC', 5985: 'WinRM-HTTP', 5986: 'WinRM-HTTPS'
    }

    def __init__(self, timeout: float = 1.0, max_workers: int = 100):
        """
        Initialize the network scanner

        Args:
            timeout: Connection timeout in seconds
            max_workers: Maximum number of concurrent threads
        """
        self.timeout = timeout
        self.max_workers = max_workers
        self.results = []
        self.lock = threading.Lock()
        self.stop_scan = False

    def reset(self):
        """Reset scanner state"""
        self.results = []
        self.stop_scan = False

    def parse_target(self, target: str) -> List[str]:
        """
        Parse target specification into list of IP addresses

        Args:
            target: IP address, CIDR notation, or IP range

        Returns:
            List of IP addresses
        """
        hosts = []

        try:
            # Try to parse as CIDR notation
            network = ipaddress.ip_network(target, strict=False)
            hosts = [str(ip) for ip in network.hosts()]
            # For single host networks, include the network address
            if not hosts:
                hosts = [str(network.network_address)]
        except ValueError:
            # Try as single IP or hostname
            hosts = [target]

        return hosts

    def parse_ports(self, port_spec: str) -> List[int]:
        """
        Parse port specification into list of ports

        Args:
            port_spec: Port specification (e.g., "80", "1-100", "80,443,8080")

        Returns:
            List of port numbers
        """
        ports = []

        if not port_spec:
            return list(self.COMMON_PORTS.keys())

        # Handle comma-separated ports
        for part in port_spec.split(','):
            part = part.strip()
            if '-' in part:
                # Handle port ranges
                try:
                    start, end = map(int, part.split('-'))
                    ports.extend(range(start, end + 1))
                except ValueError:
                    continue
            else:
                # Handle single port
                try:
                    ports.append(int(part))
                except ValueError:
                    continue

        return sorted(set(ports))

    def ping_host(self, host: str) -> bool:
        """
        Check if a host is alive using TCP connect to common ports

        Args:
            host: IP address or hostname

        Returns:
            True if host is alive, False otherwise
        """
        # Try to connect to common ports
        test_ports = [80, 443, 22, 21, 23, 25, 135, 139, 445]

        for port in test_ports:
            if self.stop_scan:
                return False
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((host, port))
                sock.close()
                if result == 0:
                    return True
            except (socket.error, socket.gaierror):
                continue

        return False

    def scan_tcp_port(self, host: str, port: int) -> Dict:
        """
        Scan a single TCP port

        Args:
            host: Target IP address or hostname
            port: Port number to scan

        Returns:
            Dictionary with scan results
        """
        result = {
            'host': host,
            'port': port,
            'protocol': 'TCP',
            'state': 'closed',
            'service': self.COMMON_PORTS.get(port, 'unknown'),
            'banner': ''
        }

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)

            connection_result = sock.connect_ex((host, port))

            if connection_result == 0:
                result['state'] = 'open'

                # Try to grab banner
                try:
                    sock.send(b'\r\n')
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    if banner:
                        result['banner'] = banner[:100]  # Limit banner length
                except:
                    pass

            sock.close()

        except socket.timeout:
            result['state'] = 'filtered'
        except socket.gaierror:
            result['state'] = 'error'
        except socket.error:
            result['state'] = 'closed'
        except Exception as e:
            result['state'] = 'error'

        return result

    def scan_udp_port(self, host: str, port: int) -> Dict:
        """
        Scan a single UDP port

        Args:
            host: Target IP address or hostname
            port: Port number to scan

        Returns:
            Dictionary with scan results
        """
        result = {
            'host': host,
            'port': port,
            'protocol': 'UDP',
            'state': 'open|filtered',
            'service': self.COMMON_PORTS.get(port, 'unknown'),
            'banner': ''
        }

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)

            # Send empty packet
            sock.sendto(b'\x00', (host, port))

            try:
                data, _ = sock.recvfrom(1024)
                result['state'] = 'open'
                result['banner'] = data.decode('utf-8', errors='ignore').strip()[:100]
            except socket.timeout:
                # No response - port is likely open or filtered
                result['state'] = 'open|filtered'

            sock.close()

        except socket.error:
            result['state'] = 'closed'
        except Exception as e:
            result['state'] = 'error'

        return result

    def host_discovery(self, targets: List[str],
                      progress_callback: Optional[Callable] = None) -> List[str]:
        """
        Discover alive hosts from target list

        Args:
            targets: List of IP addresses to check
            progress_callback: Optional callback for progress updates

        Returns:
            List of alive hosts
        """
        alive_hosts = []
        total = len(targets)

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_host = {executor.submit(self.ping_host, host): host
                            for host in targets}

            completed = 0
            for future in as_completed(future_to_host):
                if self.stop_scan:
                    executor.shutdown(wait=False, cancel_futures=True)
                    break

                host = future_to_host[future]
                try:
                    if future.result():
                        alive_hosts.append(host)
                except Exception:
                    pass

                completed += 1
                if progress_callback:
                    progress_callback(completed, total, f"Checking {host}")

        return alive_hosts

    def port_scan(self, hosts: List[str], ports: List[int],
                 scan_type: str = 'TCP',
                 progress_callback: Optional[Callable] = None) -> List[Dict]:
        """
        Scan ports on target hosts

        Args:
            hosts: List of target hosts
            ports: List of ports to scan
            scan_type: 'TCP' or 'UDP'
            progress_callback: Optional callback for progress updates

        Returns:
            List of scan results
        """
        results = []
        total_scans = len(hosts) * len(ports)
        completed_scans = 0

        scan_func = self.scan_tcp_port if scan_type == 'TCP' else self.scan_udp_port

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = []
            for host in hosts:
                for port in ports:
                    if self.stop_scan:
                        break
                    future = executor.submit(scan_func, host, port)
                    futures.append((future, host, port))

            for future, host, port in futures:
                if self.stop_scan:
                    executor.shutdown(wait=False, cancel_futures=True)
                    break

                try:
                    result = future.result()
                    # Only store open or filtered ports
                    if result['state'] in ['open', 'filtered', 'open|filtered']:
                        with self.lock:
                            results.append(result)
                except Exception:
                    pass

                completed_scans += 1
                if progress_callback:
                    progress_callback(completed_scans, total_scans,
                                    f"Scanning {host}:{port}")

        return results

    def full_scan(self, target: str, port_spec: str = '',
                 scan_type: str = 'TCP',
                 host_discovery: bool = True,
                 progress_callback: Optional[Callable] = None) -> Dict:
        """
        Perform a full network scan

        Args:
            target: Target specification (IP, CIDR, etc.)
            port_spec: Port specification
            scan_type: 'TCP' or 'UDP'
            host_discovery: Whether to perform host discovery first
            progress_callback: Optional callback for progress updates

        Returns:
            Dictionary with scan results
        """
        self.reset()
        start_time = datetime.now()

        # Parse targets and ports
        all_hosts = self.parse_target(target)
        ports = self.parse_ports(port_spec)

        if progress_callback:
            progress_callback(0, 100, f"Parsed {len(all_hosts)} hosts, {len(ports)} ports")

        # Host discovery
        if host_discovery and len(all_hosts) > 1:
            if progress_callback:
                progress_callback(0, 100, "Performing host discovery...")
            alive_hosts = self.host_discovery(all_hosts, progress_callback)
        else:
            alive_hosts = all_hosts

        if self.stop_scan:
            return self._build_result(start_time, [], [])

        # Port scanning
        if progress_callback:
            progress_callback(0, 100, f"Scanning {len(alive_hosts)} hosts...")

        scan_results = self.port_scan(alive_hosts, ports, scan_type, progress_callback)

        end_time = datetime.now()

        return self._build_result(start_time, alive_hosts, scan_results, end_time)

    def _build_result(self, start_time: datetime, alive_hosts: List[str],
                     scan_results: List[Dict],
                     end_time: Optional[datetime] = None) -> Dict:
        """Build final result dictionary"""
        if end_time is None:
            end_time = datetime.now()

        return {
            'start_time': start_time,
            'end_time': end_time,
            'duration': (end_time - start_time).total_seconds(),
            'alive_hosts': alive_hosts,
            'total_hosts': len(alive_hosts),
            'open_ports': len([r for r in scan_results if r['state'] == 'open']),
            'results': scan_results
        }

    def stop(self):
        """Stop the current scan"""
        self.stop_scan = True
