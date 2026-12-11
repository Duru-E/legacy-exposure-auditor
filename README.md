# Legacy Exposure Auditor

A read-only security check for legacy and modern Linux and Windows computers hosted through an Ansible control node.

## The Challenge
Many providers rely on legacy computers that do not have enough resources to run security agents or be rebooted without risking service uptime. Across the energy and utilities sector, system intrusions and exposed operational assets remain major risks (Verizon 2026 Data Breach Investigations Report; Claroty), making it hard to keep track of what is running on older systems without touching them.

## What It Does
- Finds computers on an authorized network and flags older Windows, Linux, and unmonitored devices.
- Uses Ansible to run 6 read-only system checks (hostname, operating system, uptime, remote login settings, open network ports, and installed software) with **zero software or Python installed** on the target computers.
- Matches installed software against the Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) catalog, filters Linux findings by whether a distro update is actually pending, checks for end-of-life (EOL) operating systems, and spots configuration changes against a saved baseline.
- Outputs a single static HTML report (`report.html`) and an optional spreadsheet export (`findings.csv`) with no web server needed.

## How to Run It (on a host with Python 3.8+ and Ansible)

**View end results using sample data (no lab required)**
```bash
python3 kev_matcher.py --collected-dir sample_collected --output sample_report.html
```

**Running against your own hosts**

1. Discover hosts on an authorized subnet into `inventory.discovered.ini`, then copy `inventory.example.ini` to `inventory.ini` and add your authorized hosts and login credentials:
   ```bash
   python3 discover_hosts.py <IPv4_network>/<CIDR> --all-devices
   ```
2. Collect read-only host data and deposit it into `collected/`:
   ```bash
   ansible-playbook -i inventory.ini audit_legacy.yml
   ```
3. Generate the HTML report, CSV export, and save a baseline:
   ```bash
   python3 kev_matcher.py --collected-dir collected --output report.html --csv findings.csv --update-baseline
   ```
4. Check future runs for configuration or vulnerability drift:
   ```bash
   python3 kev_matcher.py --collected-dir collected --output report.html --baseline baseline.json
   ```

---

## How Each Script Works

### 1. `discover_hosts.py` — Subnet & Shadow-IT Discovery
- Uses pure Python sockets (no `nmap` needed) to scan an authorized IPv4 subnet for remote-access and legacy ports: Secure Shell (SSH, port `22`), Windows Remote Management (WinRM, ports `5985` and `5986`), Remote Desktop Protocol (RDP, port `3389`), File Transfer Protocol (FTP, port `21`), and Telnet (port `23`).
- Adding `--all-devices` also checks common web/management ports (`80, 443, 445, 8006, 9090`) and reads the local Address Resolution Protocol (ARP) table (`/proc/net/arp`) to spot devices on the network that block port scans.
- Saves the results to `inventory.discovered.ini` sorted into `[linux_hosts]` and `[windows_hosts]` so you can review them and copy authorized hosts into `inventory.ini`.

### 2. `audit_legacy.yml` — Read-Only Ansible Collector
- Connects to the hosts listed in `inventory.ini` and saves one text file per host into `collected/`.
- Runs Ansible `raw` mode on Linux (so **zero Python** is required on old targets) and `win_shell` over WinRM on Windows.
- Collects 6 read-only sections:
  1. `HOSTNAME` (falls back to the inventory name if a host reports `localhost.localdomain`)
  2. `OS` (kernel version and Linux distro or Windows build)
  3. `UPTIME` (last boot time)
  4. `SSH_CONFIG` (`PermitRootLogin` and `PasswordAuthentication` settings on Linux, or `SMBV1` status on Windows)
  5. `LISTENING_PORTS` (open TCP ports)
  6. `PACKAGES` (installed packages via `dpkg-query`/`rpm` on Linux or Registry uninstall keys on Windows)
- On Linux, it also runs a read-only `PENDING_UPDATES` check (`dnf -q check-update` or `apt-get -s upgrade`) to see which packages actually have a newer version waiting in the distro repositories.

### 3. `offline_collect.sh` & `offline_collect.ps1` — Air-Gapped Collectors
- Standalone Bash (Linux) and PowerShell (Windows) versions of the same read-only checks.
- Used on isolated machines where SSH or WinRM is disabled. You run the script locally on the machine and copy the `.txt` output file into `collected/` on the control computer.

### 4. `kev_matcher.py` — Exposure, EOL & Drift Analyzer
- Reads every `.txt` file in `collected/` (or `sample_collected/`) and caches two public feeds locally: the CISA KEV JSON catalog (`kev_cache.json`) and Linux kernel release data from `kernel.org` (`kernel_cache.json`).
- **CISA KEV matching with repo filtering:** Matches installed packages by product name (filtering out generic words and non-Linux/mobile entries) and groups CVEs by product with National Vulnerability Database (NVD) links. When `PENDING_UPDATES` data is present, packages with an available distro update stay `HIGH` while packages with no pending update downgrade to `INFO`.
- **System posture checks:** Flags expired or nearing-EOL operating systems, outdated Linux kernel branches, 90+ day uptimes (missed reboots), weak SSH settings (`PermitRootLogin yes`), and risky ports like Telnet (`23`) or FTP (`21`).
- **Baseline drift (`--baseline baseline.json`):** Compares the current scan against a saved snapshot and flags new hosts, new listening ports, kernel changes, SSH config changes, new KEV CVEs, and added or removed packages.
- **Outputs:** Builds a standalone, searchable `report.html` (with a Host Overview card, port service names, 4-category Key Software table, and grouped findings) plus an optional `--csv` export.

### 5. `inventory.example.ini` & `sample_collected/` — Safe Templates
- `inventory.example.ini` shows how to format `[linux_hosts]` and `[windows_hosts]` without exposing real IP addresses or credentials.
- `sample_collected/sample_legacy_linux.txt` holds synthetic host data so anyone cloning the repository can test `kev_matcher.py` without a lab.

## What Is Not Built Yet (Limitations & Scope)
- **Full distro advisory (OVAL/errata) parsing:** Because CISA's KEV catalog does not list distro-specific backported version strings, `kev_matcher.py` relies on name-based matching plus the local `PENDING_UPDATES` repo check rather than parsing full Red Hat/Rocky/Ubuntu Open Vulnerability and Assessment Language (OVAL) feeds. Air-gapped or Windows hosts without `PENDING_UPDATES` still require manual patch verification.
- **Automated patching:** The tool only reports findings and upgrade commands; it never installs updates or reboots hosts.
- **Scheduled continuous scanning & live web server:** Scans run on demand and output a static HTML file.

## Requirements
- **Control Computer:** Python 3.8+ & Ansible (`ansible-core`)
- **Linux Targets:** Secure Shell (SSH) access (no Python or agent needed)
- **Windows Targets:** Windows Remote Management (WinRM) enabled for remote scripts & PowerShell for offline scripts
