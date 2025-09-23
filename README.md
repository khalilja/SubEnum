# SubEnum - Advanced Multi-Source Subdomain Enumeration Tool

SubEnum is a high-performance subdomain enumeration tool that combines passive reconnaissance (Certificate Transparency logs) with active DNS brute-forcing. It performs lookups for A, CNAME, MX records, detects and filters wildcard responses, and exports results to CSV, TXT, or JSON formats.

## 🚀 Features

- Passive enumeration using Certificate Transparency logs
- Active DNS brute-forcing with custom wordlists
- Multi-record lookups: A, CNAME, MX
- Wildcard detection and false-positive filtering
- High concurrency with adjustable threads
- Export formats: CSV, TXT (custom), JSON
- Silent mode for piping into other tools

## ⚙️ Requirements

- Git
- Go 1.19+
- Unix-like shell (Bash examples)

## 📥 Installation

### 1. Clone the repository
```bash
git clone https://github.com/khalilja/SubEnum.git
```

### 2. Enter the project folder
```bash
cd SubEnum
```

### 3. Run the installer
```bash
./install.sh
```
**Press 'y' to install globally**

## 🛠 Usage

```bash
subenum -d <domain> [options]
```

### Options

| Option | Description |
|--------|-------------|
| `-d, --domain` | **(required)** Target domain to enumerate |
| `-w, --wordlist` | Path to custom wordlist |
| `-t, --threads` | Number of concurrent threads (default: 100) |
| `-o, --output` | Output filename (default: domain_DD_MM_YYYY) |
| `--timeout` | DNS resolution timeout in seconds (default: 5) |
| `-s, --silent` | Silent mode (only subdomains) |
| `--no-color` | Disable colored output |
| `--json` | JSON output format |
| `--ot` | TXT output format (Subdomain,IPv4,CNAME) |

### Example Usage

```bash
# Basic enumeration
subenum -d example.com

# With custom wordlist and threads
subenum -d example.com -w /path/to/wordlist.txt -t 200

# Silent mode with JSON output
subenum -d example.com --silent --json -o results.json

# Custom timeout and TXT output
subenum -d example.com --timeout 10 --ot -o results.txt
```

## ⚠️ Disclaimer

This tool is intended only for legitimate, authorized security testing and research. The user is solely responsible for ensuring usage complies with applicable laws and policies.
