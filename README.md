# reconnassins — Authorized Linux EASM Automation

Modular Python 3 CLI for **authorized** External Attack Surface Management. It
combines passive OSINT (`subfinder`), resolution (`dnspython`), two-stage active
scanning (`masscan` -> `nmap`), HTTP fingerprinting (`httpx`), and normalized
SQLite history with Markdown diff reports.

> **Legal & operational notice:** Use only against assets you own or have
> explicit, written authorization to test. Keep `masscan --rate` conservative
> (default **500 packets/sec**). The tool refuses to start without an explicit
> `scope.txt` allowlist and re-validates every target before every active probe.

## Directory Tree

```
reconnassins/
├── main.py                  # CLI entry point, preflight checks, phase orchestration
├── config.yaml              # Rate limits, timeouts, binary paths, DB/report paths
├── requirements.txt         # PyYAML, dnspython
├── scope.txt.example        # Template: copy to scope.txt and edit
├── exclude.txt.example      # Template: copy to exclude.txt and edit
├── README.md
├── modules/
│   ├── __init__.py
│   ├── scope.py             # Strict allowlist/blocklist validation (ipaddress + DNS suffix)
│   ├── recon.py             # subfinder -silent -oJ + dnspython A/AAAA resolution
│   ├── scanner.py           # masscan -> nmap -sV -Pn -T3 -oX - -> httpx
│   ├── database.py          # SQLite schema, upserts, historical diffing
│   └── reporter.py          # Markdown diff reports, raw artifacts, JSONL audit log
└── tests/
    ├── test_scope.py
    └── test_database_reporter.py
```

Generated at runtime (git-ignored):

```
easm_history.db              # SQLite history (WAL mode)
reports/run_<id>/diff.md     # Markdown diff report
reports/run_<id>/<tool>.txt  # Raw subfinder/masscan/nmap/httpx output (0600)
logs/easm.log                # Structured JSON application log
logs/audit.jsonl             # Append-only JSONL audit trail (scope drops, commands)
```

## Linux Installation

### 1. Python dependencies

```bash
cd reconnassins
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Go-based binaries (`subfinder`, `httpx`)

Requires Go 1.22+ (`https://go.dev/dl/`):

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
export PATH="$PATH:$(go env GOPATH)/bin"
subfinder -version
httpx -version
```

Alternatively download the Linux amd64 release archives from the
[subfinder](https://github.com/projectdiscovery/subfinder/releases) and
[httpx](https://github.com/projectdiscovery/httpx/releases) GitHub release
pages, verify `checksums.txt`, and install into `/usr/local/bin`.

### 3. `nmap` and `masscan`

Debian / Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y nmap masscan
```

RHEL / Fedora:

```bash
sudo dnf install -y nmap
# masscan: build from source if not packaged
sudo dnf install -y gcc make git
git clone --depth 1 https://github.com/robertdavidgraham/masscan.git /tmp/masscan
make -C /tmp/masscan -j"$(nproc)"
sudo install -m 0755 /tmp/masscan/bin/masscan /usr/local/bin/masscan
```

`masscan` needs raw-socket capability. Prefer granting only that capability
instead of running the whole Python tool as root:

```bash
sudo setcap cap_net_raw+ep "$(command -v masscan)"
```

Verify all four binaries:

```bash
python3 main.py --check-binaries
```

## Authorization Setup

`scope.txt` is mandatory. Each non-comment line is either an authorized **root
domain** (covering that domain and all subdomains via strict DNS-suffix
matching) or an **IP/CIDR** block (parsed with `ipaddress`):

```bash
cp scope.txt.example scope.txt
cp exclude.txt.example exclude.txt   # optional blocklist
$EDITOR scope.txt
```

Example `scope.txt`:

```
# Authorized root domains
example.com
example.org

# Authorized IP ranges
198.51.100.0/24
203.0.113.10
2001:db8::/48
```

Example `exclude.txt`:

```
# Decommissioned / third-party / out-of-scope assets
legacy.example.com
198.51.100.128/25
```

Validation rules:
* `example.com` matches `api.example.com` but **never** `notexample.com`.
* `exclude.txt` always wins over `scope.txt`.
* Malformed entries, wildcards, URLs, host:port strings, and out-of-scope or
  third-party resolved IPs are dropped and recorded in `logs/audit.jsonl`.
* When `scope.txt` lists IP/CIDR blocks, `safety.require_ip_in_scope_for_domains: true`
  additionally requires every resolved IP of a discovered subdomain to fall
  inside those ranges, preventing accidental probing of CDN/hosting IPs. Set
  it to `false` only if you intentionally authorize all IPs behind your domains.

## Usage

```bash
# 1. Offline validation: print exact commands without executing any probe
python3 main.py --dry-run

# 2. Standard authorized run (conservative 500 pps default from config.yaml)
python3 main.py

# 3. Slower, targeted run with explicit scope/blocklist and port subset
python3 main.py --scope /etc/easm/scope.txt --exclude /etc/easm/exclude.txt \
                --rate 200 --ports 80,443,8080,8443

# 4. CIDR-only engagement: skip passive OSINT, scan authorized networks only
python3 main.py --skip-passive --rate 250

# 5. Passive-only inventory run (no masscan/nmap/httpx)
python3 main.py --skip-active

# 6. Limit subfinder to specific authorized root domains
python3 main.py --domains example.com example.org
```

### Pipeline Details

| Phase | Tool | Command shape |
| --- | --- | --- |
| 1 | `subfinder` | `subfinder -silent -oJ -d <authorized-root-domain>` |
| 1 | `dnspython` | A/AAAA resolution; every hostname and IP validated against scope |
| 2A | `masscan` | `masscan -p <ports> --rate 500 -oJ - [--exclude <blocklist>] <in-scope-ips>` |
| 2B | `nmap` | `nmap -sV -Pn -T3 -oX - -p <masscan-open-ports> <ip>` (no NSE scripts) |
| 2C | `httpx` | `httpx -silent -json -title -tech-detect -status-code -timeout 10 -c 20` with `host:port` targets piped via stdin |
| 3 | SQLite | Upsert hosts/ports/services/HTTP with `first_seen`/`last_seen`, diff vs previous run |

All external calls use `subprocess.run(..., timeout=...)` with hard timeouts
from `config.yaml`; tool failures and timeouts are logged to `logs/easm.log`
and `logs/audit.jsonl` without aborting unrelated targets.

### Diff Report

`reports/run_<id>/diff.md` flags:
* new / removed hosts
* newly opened / closed ports
* new / removed services and **changed service versions**
* **new or changed HTTP status codes** and removed HTTP findings

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
