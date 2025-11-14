# Python Network Scanner

A powerful, nmap-like network scanner with both GUI and CLI interfaces, built entirely in Python using only standard library modules.

## Features

### 🔍 Scanning Capabilities
- **TCP Connect Scanning** - Full TCP connection scan
- **UDP Scanning** - UDP port scanning
- **Host Discovery** - Automatic alive host detection
- **Service Detection** - Identify common services on open ports
- **Banner Grabbing** - Capture service banners for fingerprinting
- **Port Ranges** - Flexible port specification (single, ranges, comma-separated)
- **CIDR Notation** - Scan entire networks using CIDR notation
- **Multi-threading** - Concurrent scanning for improved performance

### 🖥️ User Interfaces
- **Modern GUI** - Intuitive tkinter-based graphical interface
- **CLI Mode** - Command-line interface for automation and scripting
- **Real-time Progress** - Live progress updates during scanning
- **Results Export** - Export to JSON or CSV formats

### 🎨 GUI Features
- Clean, modern dark-themed interface
- Real-time progress tracking
- Sortable results table
- Color-coded port states
- Export functionality (JSON/CSV)
- Configurable thread count
- Start/Stop scan controls

## Installation

### Prerequisites
- Python 3.7 or higher
- tkinter (usually pre-installed with Python)

### Setup
```bash
# Clone the repository
git clone <repository-url>
cd network-scanner

# No additional dependencies required!
# All modules are part of Python's standard library
```

### Optional: Enhanced GUI
For a more modern GUI appearance, you can optionally install:
```bash
pip install customtkinter pillow
```

## Usage

### GUI Mode
Launch the graphical interface:
```bash
python gui.py
```

**GUI Interface:**
1. Enter target (IP address, hostname, or CIDR notation)
2. Specify ports (e.g., "80,443" or "1-1000" or leave empty for common ports)
3. Select scan type (TCP or UDP)
4. Choose options (host discovery, thread count)
5. Click "Start Scan"
6. View results in the table
7. Export results if needed

### CLI Mode
Use the command-line interface:

```bash
# Basic scan
python cli.py -t 192.168.1.1 -p 80,443

# Scan a network range
python cli.py -t 192.168.1.0/24 -p 1-1000

# Scan common ports on a hostname
python cli.py -t scanme.nmap.org

# UDP scan
python cli.py -t 192.168.1.1 -p 53,161 --udp

# Scan with verbose output and save results
python cli.py -t 192.168.1.0/24 -p 1-1000 -v -o results.json

# Fast scan with more threads
python cli.py -t 10.0.0.0/24 -p 1-65535 --threads 500
```

### CLI Options
```
-t, --target         Target IP, hostname, or CIDR notation (required)
-p, --ports          Port specification (e.g., 80,443 or 1-1000)
--tcp                Perform TCP scan (default)
--udp                Perform UDP scan
--no-discovery       Skip host discovery phase
--timeout            Connection timeout in seconds (default: 1.0)
--threads            Number of concurrent threads (default: 100)
-o, --output         Output file (JSON format)
-v, --verbose        Verbose output with progress bar
```

## Programming Interface

You can also use the scanner as a Python module:

```python
from scanner import NetworkScanner

# Create scanner instance
scanner = NetworkScanner(timeout=1.0, max_workers=100)

# Perform a scan
results = scanner.full_scan(
    target='192.168.1.0/24',
    port_spec='1-1000',
    scan_type='TCP',
    host_discovery=True
)

# Access results
print(f"Found {results['open_ports']} open ports")
for result in results['results']:
    if result['state'] == 'open':
        print(f"{result['host']}:{result['port']} - {result['service']}")
```

## Examples

### Example 1: Scan Local Network
```bash
python cli.py -t 192.168.1.0/24 -p 1-1000 -v
```

### Example 2: Quick Web Server Check
```bash
python cli.py -t example.com -p 80,443,8080,8443
```

### Example 3: Full Port Scan
```bash
python cli.py -t 192.168.1.100 -p 1-65535 --threads 500 -v
```

### Example 4: UDP Service Discovery
```bash
python cli.py -t 192.168.1.1 -p 53,67,68,161,162,500 --udp
```

## Technical Details

### Scan Types

#### TCP Connect Scan
- Completes full TCP three-way handshake
- Most reliable but more detectable
- Works without special privileges
- Default scan type

#### UDP Scan
- Sends UDP packets to target ports
- Results show "open|filtered" for unresponsive ports
- Less reliable due to UDP's connectionless nature
- Useful for DNS, SNMP, DHCP services

### Host Discovery
- Attempts connections to common ports (80, 443, 22, etc.)
- Identifies alive hosts before port scanning
- Can be disabled with `--no-discovery`
- Improves efficiency on large networks

### Service Detection
- Built-in database of common port/service mappings
- Banner grabbing for service fingerprinting
- Supports 30+ common services

### Performance
- Multi-threaded scanning (configurable)
- Default: 100 concurrent threads
- Can be increased for faster scanning
- Timeout configurable per connection

## Output Formats

### JSON Export
```json
{
  "scan_info": {
    "start_time": "2025-11-14T10:30:00",
    "end_time": "2025-11-14T10:32:15",
    "duration": 135.5,
    "total_hosts": 5,
    "open_ports": 12
  },
  "alive_hosts": ["192.168.1.1", "192.168.1.100"],
  "results": [
    {
      "host": "192.168.1.1",
      "port": 80,
      "protocol": "TCP",
      "state": "open",
      "service": "HTTP",
      "banner": "Apache/2.4.41"
    }
  ]
}
```

### CSV Export
```csv
Host,Port,Protocol,State,Service,Banner
192.168.1.1,80,TCP,open,HTTP,Apache/2.4.41
192.168.1.1,443,TCP,open,HTTPS,
192.168.1.100,22,TCP,open,SSH,OpenSSH_8.2
```

## Security & Legal

### Important Notes
- **Always obtain proper authorization** before scanning networks
- Unauthorized network scanning may be illegal in your jurisdiction
- This tool is intended for:
  - Network administration
  - Security auditing (with permission)
  - Educational purposes
  - Personal network management

### Ethical Use
- Only scan networks you own or have explicit permission to test
- Be aware of your organization's security policies
- Consider rate limiting for production networks
- Respect network resources and bandwidth

## Common Services Detected

| Port  | Service      | Port  | Service      |
|-------|-------------|-------|-------------|
| 21    | FTP         | 443   | HTTPS       |
| 22    | SSH         | 445   | SMB         |
| 23    | Telnet      | 3306  | MySQL       |
| 25    | SMTP        | 3389  | RDP         |
| 53    | DNS         | 5432  | PostgreSQL  |
| 80    | HTTP        | 5900  | VNC         |
| 110   | POP3        | 6379  | Redis       |
| 143   | IMAP        | 8080  | HTTP-Proxy  |

## Troubleshooting

### GUI doesn't launch
- Ensure tkinter is installed: `python -m tkinter`
- On Linux: `sudo apt-get install python3-tk`
- On macOS: Included with Python
- On Windows: Included with Python

### Scans are slow
- Increase thread count: `--threads 200`
- Reduce timeout: `--timeout 0.5`
- Skip host discovery for single hosts: `--no-discovery`

### Permission errors
- Some scan types may require elevated privileges
- UDP scans may need admin/root access on some systems
- Run with `sudo` if necessary (use with caution)

### Firewall blocking
- Your firewall may block outgoing connections
- Target firewall may filter scanning attempts
- Some ISPs may rate-limit port scanning

## Architecture

```
network-scanner/
├── scanner.py       # Core scanning engine
├── gui.py          # Tkinter GUI application
├── cli.py          # Command-line interface
├── requirements.txt # Dependencies (optional)
└── README.md       # Documentation
```

### Module: scanner.py
- `NetworkScanner` class - Main scanner engine
- Port parsing and target parsing
- TCP/UDP scanning functions
- Host discovery
- Multi-threaded execution
- Banner grabbing

### Module: gui.py
- `NetworkScannerGUI` class - GUI application
- Input validation
- Progress tracking
- Results display
- Export functionality

### Module: cli.py
- Command-line argument parsing
- Progress display
- Result formatting
- File output

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## License

This project is provided as-is for educational and authorized security testing purposes.

## Disclaimer

This tool is for authorized use only. The authors are not responsible for misuse or damage caused by this program. Always ensure you have permission before scanning networks.

## Future Enhancements

Potential features for future versions:
- [ ] OS detection
- [ ] Stealth/SYN scanning (requires raw sockets)
- [ ] Save/load scan profiles
- [ ] Scan scheduling
- [ ] Network mapping/topology
- [ ] Vulnerability detection
- [ ] Integration with CVE databases
- [ ] Custom scan scripts
- [ ] Comparison of scan results over time

## Credits

Developed as a Python-based alternative to nmap for educational purposes and authorized network security testing.
