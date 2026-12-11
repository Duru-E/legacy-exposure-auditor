#!/usr/bin/env python3
"""
Legacy Exposure & CISA KEV Matcher
Reads collected/*.txt outputs from audit_legacy.yml (or offline collectors),
checks OS End-of-Life (EOL), Linux kernel currency (vs. kernel.org),
SSH hardening, 90+ day uptime, port/service associations, grouped CISA KEV
product triage, baseline drift detection (--baseline), and categorized
key software into a standalone report.html.
"""

import argparse
import csv
import html
import json
import re
import urllib.request
from datetime import datetime
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KERNEL_URL = "https://www.kernel.org/releases.json"

PORT_ASSOCIATIONS = {
    20: "FTP Data",
    21: "FTP (Unencrypted)",
    22: "SSH",
    23: "Telnet (Unencrypted)",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    80: "HTTP (Unencrypted)",
    110: "POP3",
    123: "NTP",
    135: "MS-RPC",
    139: "NetBIOS / SMB",
    143: "IMAP",
    161: "SNMP",
    323: "Chrony (NTP)",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB / CIFS",
    514: "Syslog",
    631: "CUPS (Printing)",
    993: "IMAPS",
    995: "POP3S",
    1433: "MS SQL Server",
    3306: "MySQL / MariaDB",
    3389: "RDP",
    5353: "mDNS / Avahi",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
    6379: "Redis",
    8080: "HTTP Alt / Proxy",
    8443: "HTTPS Alt",
    9090: "Cockpit Web Console",
}

RISKY_PORTS = {
    21: ("FTP (Unencrypted)", "HIGH", "Disable FTP or replace with SFTP/SCP."),
    23: ("Telnet (Unencrypted)", "HIGH", "Disable Telnet immediately and use SSH."),
    80: ("HTTP (Unencrypted)", "MEDIUM", "Redirect HTTP to HTTPS or restrict to internal management VLAN."),
    445: ("SMB", "MEDIUM", "Verify SMBv1 is disabled and restrict port 445 via firewall."),
    3389: ("RDP", "MEDIUM", "Ensure Network Level Authentication (NLA) is enabled and restrict by IP."),
    5985: ("WinRM (HTTP)", "MEDIUM", "Switch WinRM to HTTPS (5986) and restrict by control-node IP."),
}

OS_EOL_DATES = {
    "centos linux 7": "2024-06-30",
    "centos 7": "2024-06-30",
    "centos linux 8": "2021-12-31",
    "ubuntu 18.04": "2023-05-31",
    "ubuntu 20.04": "2025-05-31",
    "ubuntu 22.04": "2027-04-01",
    "ubuntu 24.04": "2029-05-31",
    "debian gnu/linux 10": "2024-06-30",
    "debian gnu/linux 11": "2026-06-30",
    "debian gnu/linux 12": "2028-06-30",
    "rocky linux 8": "2029-05-31",
    "rocky linux 9": "2032-05-31",
    "rocky linux 10": "2035-05-31",
    "windows nt 6.1": "2020-01-14",
    "windows nt 6.3": "2023-10-10",
}

FALLBACK_KERNELS = {
    "latest_stable": "6.18.0",
    "lts_branches": {"6.12": "6.12.60", "6.6": "6.6.115", "6.1": "6.1.155", "5.15": "5.15.195", "5.10": "5.10.245"},
}

KEY_SOFTWARE_CATEGORIES = {
    "Remote Access & Security": {"openssh-server", "openssh", "openssl", "sudo", "firewalld", "ufw", "polkit", "fail2ban"},
    "Web, Network & Services": {"nginx", "httpd", "apache2", "cockpit", "cups", "avahi", "chrony", "bind", "dnsmasq", "samba", "vsftpd"},
    "Runtimes & Containers": {"python3", "python", "perl", "php", "nodejs", "podman", "docker", "docker-ce"},
    "Admin & User Tools": {"git", "curl", "vim-enhanced", "vim", "nano", "firefox", "google-chrome-stable", "7-zip"},
}

GENERIC_KEV_PRODUCTS = {
    "core", "server", "client", "system", "cloud", "manager", "agent",
    "router", "switch", "gateway", "enterprise", "portal", "platform",
    "framework", "linux", "windows", "office", "studio", "express",
    "connect", "access", "security", "network", "storage", "backup",
    "update", "installer", "viewer", "reader", "player", "mail", "web",
    "desktop",
}

NON_LINUX_KEV_MARKERS = ("android", "macos", "ios", "iphone", "ipad", "apple", "teamviewer", "microsoft windows")


def load_kev_catalog(cache_path: Path, offline_kev: Path | None) -> list[dict]:
    if offline_kev:
        return json.loads(offline_kev.read_text(encoding="utf-8")).get("vulnerabilities", [])
    if cache_path.exists():
        return json.loads(cache_path.read_text(encoding="utf-8")).get("vulnerabilities", [])
    print(f"Downloading CISA KEV catalog from {KEV_URL}...")
    with urllib.request.urlopen(KEV_URL, timeout=15) as resp:
        raw = resp.read().decode("utf-8")
    cache_path.write_text(raw, encoding="utf-8")
    return json.loads(raw).get("vulnerabilities", [])


def load_kernel_releases(cache_path: Path) -> dict:
    try:
        if cache_path.exists():
            data = json.loads(cache_path.read_text(encoding="utf-8"))
        else:
            with urllib.request.urlopen(KERNEL_URL, timeout=10) as resp:
                raw = resp.read().decode("utf-8")
            cache_path.write_text(raw, encoding="utf-8")
            data = json.loads(raw)
        latest_stable = data.get("latest_stable", {}).get("version", FALLBACK_KERNELS["latest_stable"])
        lts_branches = {}
        for rel in data.get("releases", []):
            if rel.get("moniker") in ("longterm", "stable"):
                ver = rel.get("version", "")
                m = re.match(r"^(\d+\.\d+)", ver)
                if m and m.group(1) not in lts_branches:
                    lts_branches[m.group(1)] = ver
        return {"latest_stable": latest_stable, "lts_branches": lts_branches or FALLBACK_KERNELS["lts_branches"]}
    except Exception:
        return FALLBACK_KERNELS


def parse_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        m = re.match(r"^===\s+(\w+)\s+===$", line.strip())
        if m:
            current = m.group(1)
            sections[current] = []
        elif current and line.strip():
            sections[current].append(line.strip())
    return sections


def parse_os_and_kernel(os_lines: list[str]) -> tuple[str, str]:
    os_name = "Unknown OS"
    kernel = "Unknown"
    for line in os_lines:
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("NAME=") and os_name == "Unknown OS":
            os_name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("Linux "):
            parts = line.split()
            if len(parts) >= 3:
                kernel = parts[2]
        elif "Windows" in line or "Microsoft" in line:
            os_name = line
            kernel = line
    return os_name, kernel


def compare_kernel(kernel: str, kernel_info: dict, is_windows: bool) -> tuple[str, dict | None]:
    if is_windows or kernel == "Unknown":
        return "N/A (Windows)" if is_windows else "Unknown", None

    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", kernel)
    if not m:
        return kernel, None

    major, minor, _ = int(m.group(1)), int(m.group(2)), int(m.group(3))
    branch = f"{major}.{minor}"
    latest_stable = kernel_info.get("latest_stable", "Unknown")
    lts_branches = kernel_info.get("lts_branches", {})

    if branch in lts_branches:
        upstream = lts_branches[branch]
        return f"LTS Branch {branch} (Upstream: {upstream}; Latest Stable: {latest_stable})", None

    if (major, minor) < (5, 15):
        return f"Outdated Branch {branch} (Latest Stable: {latest_stable})", {
            "severity": "HIGH",
            "sev_rank": 1,
            "category": "Legacy Kernel",
            "detail": f"Running legacy kernel {kernel} (branch {branch}), behind supported LTS branches and latest stable {latest_stable}.",
            "action_text": f"Upgrade kernel/OS to a supported LTS branch (latest stable {latest_stable}).",
            "action_html": f"Upgrade kernel/OS to a supported LTS branch (latest stable: <code>{html.escape(latest_stable)}</code>).",
            "is_kev": False,
        }

    return f"Branch {branch} (Latest Stable: {latest_stable})", None


def check_os_eol(os_name: str) -> tuple[str, dict | None]:
    lower = os_name.lower()
    today = datetime.now().date()
    for prefix, eol_str in OS_EOL_DATES.items():
        if prefix in lower:
            eol_date = datetime.strptime(eol_str, "%Y-%m-%d").date()
            if today > eol_date:
                return f"EOL Expired ({eol_str})", {
                    "severity": "HIGH",
                    "sev_rank": 1,
                    "category": "OS End-of-Life",
                    "detail": f"Operating system '{os_name}' reached End-of-Life on {eol_str} and no longer receives standard security patches.",
                    "action_text": "Plan OS upgrade or isolate host on a restricted VLAN with compensating controls.",
                    "action_html": "Plan OS upgrade or isolate host on a restricted VLAN with compensating controls.",
                    "is_kev": False,
                }
            days_left = (eol_date - today).days
            if days_left <= 180:
                return f"Nearing EOL ({eol_str})", {
                    "severity": "MEDIUM",
                    "sev_rank": 2,
                    "category": "OS End-of-Life",
                    "detail": f"Operating system '{os_name}' reaches End-of-Life in {days_left} days ({eol_str}).",
                    "action_text": f"Schedule OS migration before {eol_str}.",
                    "action_html": f"Schedule OS migration before {eol_str}.",
                    "is_kev": False,
                }
            return f"Supported (until {eol_str})", None
    return "Unknown Support Date", None


def check_uptime(uptime_lines: list[str]) -> tuple[str, dict | None]:
    if not uptime_lines or uptime_lines[0] == "UNKNOWN":
        return "Unknown", None
    raw = uptime_lines[0].strip()
    try:
        boot_dt = datetime.strptime(raw[:19], "%Y-%m-%d %H:%M:%S")
        days = (datetime.now() - boot_dt).days
        label = f"{days} day(s) (booted {boot_dt.strftime('%Y-%m-%d')})"
        if days >= 90:
            return label, {
                "severity": "MEDIUM",
                "sev_rank": 2,
                "category": "Pending Reboot / Uptime",
                "detail": f"Host has been up for {days} days without a reboot (last boot {boot_dt.strftime('%Y-%m-%d')}).",
                "action_text": "Schedule a maintenance reboot so pending kernel security patches take effect.",
                "action_html": "Schedule a maintenance reboot so pending kernel security patches take effect.",
                "is_kev": False,
            }
        return label, None
    except ValueError:
        return raw, None


def normalize_ssh_lines(ssh_lines: list[str]) -> list[str]:
    if not ssh_lines or ssh_lines[0] == "NO_READ_ACCESS":
        return []
    return sorted(line.strip() for line in ssh_lines if line.strip() and not line.strip().startswith("#"))


def check_ssh_config(ssh_lines: list[str]) -> list[dict]:
    alerts = []
    for clean in normalize_ssh_lines(ssh_lines):
        parts = clean.split()
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].lower()
        if key == "permitrootlogin" and val == "yes":
            alerts.append({
                "severity": "HIGH",
                "sev_rank": 1,
                "category": "SSH Hardening",
                "detail": "SSH allows direct root login (PermitRootLogin yes).",
                "action_text": "Set PermitRootLogin no in /etc/ssh/sshd_config and reload sshd.",
                "action_html": "Set <code>PermitRootLogin no</code> in <code>/etc/ssh/sshd_config</code> and reload <code>sshd</code>.",
                "is_kev": False,
            })
        elif key == "passwordauthentication" and val == "yes":
            alerts.append({
                "severity": "MEDIUM",
                "sev_rank": 2,
                "category": "SSH Hardening",
                "detail": "SSH allows password authentication (PasswordAuthentication yes).",
                "action_text": "Enforce SSH keys and set PasswordAuthentication no in /etc/ssh/sshd_config.",
                "action_html": "Enforce SSH keys and set <code>PasswordAuthentication no</code> in <code>/etc/ssh/sshd_config</code>.",
                "is_kev": False,
            })
    return alerts


def extract_ports(port_lines: list[str]) -> list[tuple[int, str]]:
    ports: set[int] = set()
    for line in port_lines:
        if line.isdigit():
            ports.add(int(line))
            continue
        for match in re.findall(r":(\d+)\b", line):
            ports.add(int(match))
    return [(p, PORT_ASSOCIATIONS.get(p, "Custom / Ephemeral")) for p in sorted(ports)]


def categorize_key_software(pkg_lines: list[str], is_windows: bool) -> dict[str, list[str]]:
    categorized: dict[str, list[str]] = {cat: [] for cat in KEY_SOFTWARE_CATEGORIES}
    seen = set()
    for line in pkg_lines:
        parts = line.split()
        if not parts:
            continue
        base_name = parts[0].lower()
        for cat, exact_names in KEY_SOFTWARE_CATEGORIES.items():
            matched = (base_name in exact_names) or (is_windows and any(n in line.lower() for n in exact_names))
            if matched and base_name not in seen:
                seen.add(base_name)
                categorized[cat].append(line)
    return {k: v for k, v in categorized.items() if v}


def match_packages_grouped_kev(pkg_lines: list[str], kev_vulns: list[dict], is_windows: bool) -> list[dict]:
    kev_index: list[tuple[str, dict]] = []
    for v in kev_vulns:
        prod = (v.get("product") or "").strip().lower()
        if len(prod) < 4 or prod in GENERIC_KEV_PRODUCTS:
            continue
        vuln_text = f"{v.get('vendorProject', '')} {v.get('vulnerabilityName', '')}".lower()
        if not is_windows and any(m in vuln_text for m in NON_LINUX_KEV_MARKERS):
            continue
        kev_index.append((prod, v))

    grouped: dict[str, dict] = {}
    for line in pkg_lines:
        pkg_name = line.split()[0].lower() if line.split() else ""
        if not pkg_name:
            continue
        for prod, v in kev_index:
            if pkg_name == prod or pkg_name.startswith(f"{prod}-") or pkg_name.startswith(f"{prod}_"):
                prod_label = v.get("product", prod)
                entry = grouped.setdefault(prod_label, {"packages": set(), "cves": {}})
                entry["packages"].add(line)
                cve_id = v.get("cveID", "UNKNOWN")
                entry["cves"][cve_id] = {
                    "cve": cve_id,
                    "name": v.get("vulnerabilityName", "Known Exploited Vulnerability"),
                    "due": v.get("dueDate", "N/A"),
                }

    results = []
    for prod_label, data in sorted(grouped.items()):
        cves_sorted = sorted(data["cves"].values(), key=lambda x: x["cve"], reverse=True)
        pkgs_sorted = sorted(data["packages"])
        results.append({
            "product": prod_label,
            "primary_pkg": pkgs_sorted[0].split()[0],
            "packages": pkgs_sorted,
            "cves": cves_sorted,
        })
    return results


def apply_baseline_drift(hosts: list[dict], baseline_path: Path, update_baseline: bool) -> None:
    current_snapshot = {
        h["hostname"]: {
            "os": h["os"],
            "kernel": h["kernel"],
            "ports": [p for p, _ in h["ports"]],
            "packages": h["packages"],
            "kev_cves": h["kev_cves"],
            "ssh_config": h["ssh_config"],
        }
        for h in hosts
    }

    if not baseline_path.exists() or update_baseline:
        baseline_path.write_text(json.dumps(current_snapshot, indent=2), encoding="utf-8")
        print(f"Saved baseline snapshot -> {baseline_path}")
        return

    old_snapshot = json.loads(baseline_path.read_text(encoding="utf-8"))
    for h in hosts:
        name = h["hostname"]
        if name not in old_snapshot:
            h["alerts"].append({
                "host": name,
                "severity": "MEDIUM",
                "sev_rank": 2,
                "category": "Baseline Drift",
                "detail": "New host detected that was not present in baseline.json.",
                "action_text": "Verify host is authorized and run with --update-baseline if approved.",
                "action_html": "Verify host is authorized and run with <code>--update-baseline</code> if approved.",
                "is_kev": False,
            })
            continue

        prev = old_snapshot[name]
        old_ports = set(prev.get("ports", []))
        cur_ports = {p for p, _ in h["ports"]}
        new_ports = sorted(cur_ports - old_ports)
        if new_ports:
            port_desc = ", ".join(f"{p} ({PORT_ASSOCIATIONS.get(p, 'Unknown')})" for p in new_ports)
            sev = "HIGH" if any(p in RISKY_PORTS for p in new_ports) else "MEDIUM"
            h["alerts"].append({
                "host": name,
                "severity": sev,
                "sev_rank": 1 if sev == "HIGH" else 2,
                "category": "Baseline Drift (Ports)",
                "detail": f"New listening port(s) opened since baseline: {port_desc}.",
                "action_text": "Confirm change ticket exists or stop the newly exposed service.",
                "action_html": "Confirm change ticket exists or stop the newly exposed service.",
                "is_kev": False,
            })

        if prev.get("kernel") != h["kernel"]:
            h["alerts"].append({
                "host": name,
                "severity": "MEDIUM",
                "sev_rank": 2,
                "category": "Baseline Drift (Kernel)",
                "detail": f"Kernel changed from '{prev.get('kernel')}' to '{h['kernel']}'.",
                "action_text": "Verify planned kernel update.",
                "action_html": "Verify planned kernel update.",
                "is_kev": False,
            })

        old_kevs = set(prev.get("kev_cves", []))
        cur_kevs = set(h["kev_cves"])
        new_kevs = sorted(cur_kevs - old_kevs)
        if new_kevs:
            preview = ", ".join(new_kevs[:5]) + (f" (+{len(new_kevs) - 5} more)" if len(new_kevs) > 5 else "")
            h["alerts"].append({
                "host": name,
                "severity": "HIGH",
                "sev_rank": 1,
                "category": "Baseline Drift (New KEV)",
                "detail": f"{len(new_kevs)} new CISA KEV CVE(s) now affect this host since baseline: {preview}.",
                "action_text": "Review newly flagged CVEs and run --update-baseline after patching.",
                "action_html": "Review newly flagged CVEs and run <code>--update-baseline</code> after patching.",
                "is_kev": False,
            })

        old_ssh = prev.get("ssh_config", [])
        if old_ssh and h["ssh_config"] and old_ssh != h["ssh_config"]:
            h["alerts"].append({
                "host": name,
                "severity": "HIGH",
                "sev_rank": 1,
                "category": "Baseline Drift (SSH Config)",
                "detail": "SSH daemon configuration changed since baseline.",
                "action_text": "Audit /etc/ssh/sshd_config for unauthorized changes.",
                "action_html": "Audit <code>/etc/ssh/sshd_config</code> for unauthorized changes.",
                "is_kev": False,
            })

        old_pkgs = set(prev.get("packages", []))
        cur_pkgs = set(h["packages"])
        added_pkgs = sorted(cur_pkgs - old_pkgs)
        if added_pkgs:
            preview = ", ".join(added_pkgs[:5]) + (f" (+{len(added_pkgs) - 5} more)" if len(added_pkgs) > 5 else "")
            h["alerts"].append({
                "host": name,
                "severity": "MEDIUM",
                "sev_rank": 2,
                "category": "Baseline Drift (Software)",
                "detail": f"{len(added_pkgs)} package(s) added/updated since baseline: {preview}.",
                "action_text": "Verify authorized software change and run --update-baseline once approved.",
                "action_html": "Verify authorized software change and run <code>--update-baseline</code> once approved.",
                "is_kev": False,
            })

        removed_pkgs = sorted(old_pkgs - cur_pkgs)
        if removed_pkgs:
            preview = ", ".join(removed_pkgs[:5]) + (f" (+{len(removed_pkgs) - 5} more)" if len(removed_pkgs) > 5 else "")
            h["alerts"].append({
                "host": name,
                "severity": "MEDIUM",
                "sev_rank": 2,
                "category": "Baseline Drift (Removed)",
                "detail": f"{len(removed_pkgs)} package(s) removed since baseline: {preview}.",
                "action_text": "Confirm removal was intentional and run --update-baseline.",
                "action_html": "Confirm removal was intentional and run <code>--update-baseline</code>.",
                "is_kev": False,
            })


def analyze_host(file_path: Path, kev_vulns: list[dict], kernel_info: dict) -> dict:
    sections = parse_sections(file_path.read_text(encoding="utf-8", errors="replace"))
    raw_hostname = sections.get("HOSTNAME", [""])[0].strip()
    fallback_name = re.sub(r"_(linux|windows)$", "", file_path.stem)
    hostname = fallback_name if raw_hostname in ("", "localhost", "localhost.localdomain") else raw_hostname

    os_name, kernel = parse_os_and_kernel(sections.get("OS", []))
    is_windows = "windows" in file_path.stem.lower() or "windows" in os_name.lower()
    port_list = extract_ports(sections.get("LISTENING_PORTS", []))
    packages = [p for p in sections.get("PACKAGES", []) if p != "NO_PKG_TOOL"]
    key_software = categorize_key_software(packages, is_windows)
    ssh_norm = normalize_ssh_lines(sections.get("SSH_CONFIG", []))

    alerts = []

    eol_status, eol_alert = check_os_eol(os_name)
    if eol_alert:
        eol_alert["host"] = hostname
        alerts.append(eol_alert)

    kernel_status, kernel_alert = compare_kernel(kernel, kernel_info, is_windows)
    if kernel_alert:
        kernel_alert["host"] = hostname
        alerts.append(kernel_alert)

    uptime_label, uptime_alert = check_uptime(sections.get("UPTIME", []))
    if uptime_alert:
        uptime_alert["host"] = hostname
        alerts.append(uptime_alert)

    for ssh_alert in check_ssh_config(sections.get("SSH_CONFIG", [])):
        ssh_alert["host"] = hostname
        alerts.append(ssh_alert)

    for port, _ in port_list:
        if port in RISKY_PORTS:
            name, sev, fix = RISKY_PORTS[port]
            alerts.append({
                "host": hostname,
                "severity": sev,
                "sev_rank": 1 if sev == "HIGH" else 2,
                "category": "Legacy Port",
                "detail": f"Port {port} ({name}) is listening.",
                "action_text": fix,
                "action_html": html.escape(fix),
                "is_kev": False,
            })

    for line in sections.get("SMBV1", []):
        if "EnableSMB1Protocol=True" in line:
            alerts.append({
                "host": hostname,
                "severity": "HIGH",
                "sev_rank": 1,
                "category": "Legacy Protocol",
                "detail": "SMBv1 is enabled on this Windows host.",
                "action_text": "Disable SMBv1 via Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol.",
                "action_html": "Disable SMBv1 via <code>Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol</code>.",
                "is_kev": False,
            })

    has_update_section = "PENDING_UPDATES" in sections and not is_windows
    pending_raw = sections.get("PENDING_UPDATES", [])
    update_check_ok = has_update_section and "NO_UPDATE_CHECK" not in pending_raw
    pending_pkgs = {line.strip().lower() for line in pending_raw if line.strip()} if update_check_ok else set()

    kev_groups = match_packages_grouped_kev(packages, kev_vulns, is_windows)
    kev_cves = sorted({c["cve"] for grp in kev_groups for c in grp["cves"]})
    for grp in kev_groups:
        cve_count = len(grp["cves"])
        latest_cve = grp["cves"][0]
        cve_list_html = "".join(
            f"<li><a href='https://nvd.nist.gov/vuln/detail/{html.escape(c['cve'])}' target='_blank' rel='noopener'>{html.escape(c['cve'])}</a> — {html.escape(c['name'])} (Due: {html.escape(c['due'])})</li>"
            for c in grp["cves"]
        )
        grp_pkg_names = {pkg.split()[0].lower() for pkg in grp["packages"]}
        matched_pending = sorted(grp_pkg_names & pending_pkgs)

        if is_windows:
            sev, sev_rank = "HIGH", 1
            status_note = ""
            detail_suffix = "."
            cmd_html = f"Verify {html.escape(grp['product'])} is updated to the latest vendor release."
            cmd_text = f"Verify {grp['product']} is updated to the latest vendor release."
        elif update_check_ok and not matched_pending:
            sev, sev_rank = "INFO", 3
            status_note = " — <em>no update pending in distro repo</em>"
            detail_suffix = " (no update pending in distro repo)."
            cmd_html = "Up to date with distro repo (likely backported; full OVAL/errata check not in scope)."
            cmd_text = "Up to date with distro repo (likely backported; full OVAL/errata check not in scope)."
        elif update_check_ok and matched_pending:
            sev, sev_rank = "HIGH", 1
            upd_pkg = matched_pending[0]
            status_note = " — <strong>update available in distro repo</strong>"
            detail_suffix = " (update available in distro repo)."
            cmd_html = f"Update available: <code>sudo dnf upgrade {html.escape(upd_pkg)}</code> or <code>sudo apt upgrade {html.escape(upd_pkg)}</code>"
            cmd_text = f"Update available: sudo dnf upgrade {upd_pkg} or sudo apt upgrade {upd_pkg}"
        else:
            sev, sev_rank = "HIGH", 1
            status_note = ""
            detail_suffix = "."
            cmd_html = f"Verify distro patch: <code>dnf check-update {html.escape(grp['primary_pkg'])}</code> or <code>apt list --upgradable</code>"
            cmd_text = f"Verify distro patch: dnf check-update {grp['primary_pkg']} or apt list --upgradable"

        detail_html = (
            f"<strong>{html.escape(grp['product'])}</strong> ({len(grp['packages'])} package(s), e.g. <code>{html.escape(grp['packages'][0])}</code>) "
            f"has <strong>{cve_count}</strong> CISA KEV entry/entries (latest: {html.escape(latest_cve['cve'])}){status_note}."
        )
        action_html = (
            f"{cmd_html}"
            f"<details class='cve-details'><summary>View {cve_count} CISA KEV CVE(s)</summary><ul>{cve_list_html}</ul></details>"
        )
        alerts.append({
            "host": hostname,
            "severity": sev,
            "sev_rank": sev_rank,
            "category": f"CISA KEV ({grp['product']})",
            "detail": f"{grp['product']} ({grp['packages'][0]}) matches {cve_count} CISA KEV entries (latest: {latest_cve['cve']}){detail_suffix}",
            "detail_html": detail_html,
            "action_text": f"{cmd_text} | CVEs: {', '.join(c['cve'] for c in grp['cves'][:5])}",
            "action_html": action_html,
            "is_kev": sev == "HIGH",
        })

    return {
        "hostname": hostname,
        "os": os_name,
        "eol_status": eol_status,
        "kernel": kernel,
        "kernel_status": kernel_status,
        "uptime": uptime_label,
        "ports": port_list,
        "packages": packages,
        "key_software": key_software,
        "kev_cves": kev_cves,
        "ssh_config": ssh_norm,
        "alerts": alerts,
    }


def export_csv(hosts: list[dict], csv_path: Path) -> None:
    all_alerts = sorted(
        (a for h in hosts for a in h["alerts"]),
        key=lambda x: (x["sev_rank"], x["host"], x["category"]),
    )
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Severity", "Host", "Category", "Finding", "Recommended Action"])
        for a in all_alerts:
            writer.writerow([a["severity"], a["host"], a["category"], a["detail"], a["action_text"]])
    print(f"CSV export saved -> {csv_path}")


def render_html(hosts: list[dict], output_path: Path) -> None:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    all_alerts = [a for h in hosts for a in h["alerts"]]
    all_alerts.sort(key=lambda x: (x["sev_rank"], x["host"], x["category"]))

    high_count = sum(1 for a in all_alerts if a["severity"] == "HIGH")
    med_count = sum(1 for a in all_alerts if a["severity"] == "MEDIUM")
    kev_count = sum(1 for a in all_alerts if a["is_kev"])

    inventory_cards = []
    for h in hosts:
        port_badges = "".join(
            f"<span class='port-pill'><strong>{p}</strong> &middot; {html.escape(svc)}</span>"
            for p, svc in h["ports"]
        ) or "<span class='muted'>None detected</span>"

        sw_rows = ""
        for cat, items in h["key_software"].items():
            pills = "".join(f"<span class='pill'>{html.escape(i)}</span>" for i in items)
            sw_rows += f"<tr><td class='cat-col'>{html.escape(cat)}</td><td><div class='pills'>{pills}</div></td></tr>"
        if not sw_rows:
            sw_rows = "<tr><td colspan='2' class='muted'>No core software matched</td></tr>"

        pkg_items = "".join(f"<li>{html.escape(p)}</li>" for p in h["packages"]) or "<li>No packages collected</li>"
        inventory_cards.append(f"""
        <div class="card">
          <div class="host-header">
            <h3>{html.escape(h['hostname'])}</h3>
            <span class="muted">{len(h['packages'])} total packages</span>
          </div>
          <div class="meta-grid">
            <div><strong>OS:</strong> {html.escape(h['os'])}</div>
            <div><strong>Support Status:</strong> {html.escape(h['eol_status'])}</div>
            <div><strong>Running Kernel:</strong> <code>{html.escape(h['kernel'])}</code></div>
            <div><strong>Kernel Currency:</strong> {html.escape(h['kernel_status'])}</div>
            <div><strong>Uptime:</strong> {html.escape(h['uptime'])}</div>
          </div>
          <div class="sub-block">
            <strong>Listening Ports &amp; Service Associations:</strong>
            <div class="pills">{port_badges}</div>
          </div>
          <div class="sub-block">
            <strong>Key Software by Category:</strong>
            <table class="sw-table"><tbody>{sw_rows}</tbody></table>
          </div>
          <details>
            <summary>Search all {len(h['packages'])} installed packages</summary>
            <input type="text" class="pkg-filter" placeholder="Filter packages on {html.escape(h['hostname'])}..." oninput="filterPackages(this)">
            <ul class="pkg-list">{pkg_items}</ul>
          </details>
        </div>""")

    finding_rows = ""
    for a in all_alerts:
        sev_cls = a["severity"].lower()
        detail_cell = a.get("detail_html") or html.escape(a["detail"])
        finding_rows += (
            f"<tr data-severity='{html.escape(a['severity'])}' data-host='{html.escape(a['host'])}'>"
            f"<td data-sort='{a['sev_rank']}'><span class='badge {sev_cls}'>{html.escape(a['severity'])}</span></td>"
            f"<td><strong>{html.escape(a['host'])}</strong></td>"
            f"<td>{html.escape(a['category'])}</td>"
            f"<td>{detail_cell}</td>"
            f"<td>{a['action_html']}</td>"
            f"</tr>"
        )
    if not finding_rows:
        finding_rows = "<tr><td colspan='5'>No legacy exposures or CISA KEV matches detected.</td></tr>"

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Legacy Exposure &amp; CISA KEV Audit Report</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --text:#0f172a; --muted:#475569; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1140px; background: var(--bg); color: var(--text); padding: 0 1rem; }}
  h1 {{ margin: 0 0 0.25rem; }}
  h2 {{ margin: 1.75rem 0 0.75rem; font-size: 1.15rem; }}
  h3 {{ margin: 0; font-size: 1.05rem; }}
  .sub {{ color: var(--muted); margin: 0 0 1.25rem; font-size: 0.9rem; }}
  .kpi-row {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 0.75rem; margin-bottom: 1.5rem; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 0.9rem 1rem; }}
  .kpi .num {{ font-size: 1.6rem; font-weight: 700; }}
  .kpi .lbl {{ font-size: 0.82rem; color: var(--muted); }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 0.6rem; margin-bottom: 0.75rem; }}
  input[type="text"], select {{ padding: 0.5rem 0.7rem; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 0.9rem; background: #fff; }}
  input[type="text"] {{ flex: 1; min-width: 220px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1.1rem 1.25rem; margin-bottom: 1rem; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 0.65rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: #f1f5f9; cursor: pointer; user-select: none; white-space: nowrap; }}
  th:hover {{ background: #e2e8f0; }}
  .sw-table {{ margin-top: 0.4rem; border-radius: 6px; }}
  .sw-table td {{ padding: 0.45rem 0.6rem; }}
  .cat-col {{ width: 190px; font-weight: 600; color: #334155; background: #f8fafc; }}
  .badge {{ padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: 600; font-size: 0.78rem; }}
  .high {{ background: #fee2e2; color: #991b1b; }}
  .medium {{ background: #fef3c7; color: #92400e; }}
  .info {{ background: #e0f2fe; color: #075985; }}
  .host-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.7rem; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 0.5rem; font-size: 0.88rem; margin-bottom: 0.9rem; }}
  .sub-block {{ margin-bottom: 0.85rem; font-size: 0.88rem; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 0.4rem; margin-top: 0.35rem; }}
  .pill {{ background: #e0f2fe; color: #075985; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.79rem; font-family: monospace; }}
  .port-pill {{ background: #f1f5f9; color: #1e293b; border: 1px solid #cbd5e1; padding: 0.2rem 0.55rem; border-radius: 6px; font-size: 0.8rem; }}
  .muted {{ color: var(--muted); font-size: 0.84rem; }}
  details summary {{ cursor: pointer; font-weight: 600; font-size: 0.85rem; color: #0369a1; margin-top: 0.3rem; }}
  .cve-details ul {{ margin: 0.4rem 0 0; padding-left: 1.1rem; font-size: 0.82rem; }}
  .pkg-filter {{ margin: 0.6rem 0; width: 100%; box-sizing: border-box; }}
  .pkg-list {{ max-height: 240px; overflow-y: auto; margin: 0; padding-left: 1.2rem; font-family: monospace; font-size: 0.82rem; columns: 2; }}
  code {{ background: #f1f5f9; padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.84rem; }}
  a {{ color: #0369a1; }}
</style>
</head>
<body>
  <h1>Legacy Exposure &amp; CISA KEV Audit Report</h1>
  <p class="sub">Generated {timestamp} | Static standalone report</p>

  <div class="kpi-row">
    <div class="kpi"><div class="num">{len(hosts)}</div><div class="lbl">Hosts Audited</div></div>
    <div class="kpi"><div class="num" style="color:#991b1b;">{high_count}</div><div class="lbl">High Findings</div></div>
    <div class="kpi"><div class="num" style="color:#92400e;">{med_count}</div><div class="lbl">Medium Findings</div></div>
    <div class="kpi"><div class="num" style="color:#0369a1;">{kev_count}</div><div class="lbl">KEV Products Flagged</div></div>
  </div>

  <h2>Host System, Kernel &amp; Software Overview</h2>
  {''.join(inventory_cards)}

  <h2>Security Findings (Click Headers to Sort)</h2>
  <div class="controls">
    <input type="text" id="findingSearch" placeholder="Search findings, hosts, ports, or CVE..." oninput="filterFindings()">
    <select id="sevFilter" onchange="filterFindings()">
      <option value="ALL">All Severities</option>
      <option value="HIGH">High Only</option>
      <option value="MEDIUM">Medium Only</option>
      <option value="INFO">Info Only</option>
    </select>
  </div>
  <table id="findingsTable">
    <thead>
      <tr>
        <th onclick="sortTable(0)">Severity &#x2195;</th>
        <th onclick="sortTable(1)">Host &#x2195;</th>
        <th onclick="sortTable(2)">Category &#x2195;</th>
        <th onclick="sortTable(3)">Finding &#x2195;</th>
        <th onclick="sortTable(4)">Recommended Action &#x2195;</th>
      </tr>
    </thead>
    <tbody>{finding_rows}</tbody>
  </table>

<script>
function filterFindings() {{
  const q = document.getElementById('findingSearch').value.toLowerCase();
  const sev = document.getElementById('sevFilter').value;
  document.querySelectorAll('#findingsTable tbody tr').forEach(row => {{
    const text = row.innerText.toLowerCase();
    const rowSev = row.getAttribute('data-severity') || '';
    const matchText = text.includes(q);
    const matchSev = (sev === 'ALL' || rowSev === sev);
    row.style.display = (matchText && matchSev) ? '' : 'none';
  }});
}}

let sortDir = {{}};
function sortTable(colIdx) {{
  const tbody = document.querySelector('#findingsTable tbody');
  const rows = Array.from(tbody.querySelectorAll('tr'));
  const asc = !sortDir[colIdx];
  sortDir[colIdx] = asc;
  rows.sort((a, b) => {{
    const aCell = a.children[colIdx];
    const bCell = b.children[colIdx];
    const aVal = (aCell.getAttribute('data-sort') || aCell.innerText).toLowerCase();
    const bVal = (bCell.getAttribute('data-sort') || bCell.innerText).toLowerCase();
    return asc ? aVal.localeCompare(bVal) : bVal.localeCompare(aVal);
  }});
  rows.forEach(r => tbody.appendChild(r));
}}

function filterPackages(input) {{
  const q = input.value.toLowerCase();
  const list = input.nextElementSibling;
  list.querySelectorAll('li').forEach(li => {{
    li.style.display = li.innerText.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""
    output_path.write_text(page, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Match collected legacy host inventories against CISA KEV.")
    parser.add_argument("--collected-dir", type=Path, default=Path("collected"), help="Directory of collected *.txt files")
    parser.add_argument("--offline-kev", type=Path, default=None, help="Optional local CISA KEV JSON file")
    parser.add_argument("--output", type=Path, default=Path("report.html"), help="Output HTML report path")
    parser.add_argument("--csv", type=Path, default=None, help="Optional ticket-ready CSV export path (e.g. findings.csv)")
    parser.add_argument("--baseline", type=Path, default=None, help="Optional baseline JSON path for drift detection")
    parser.add_argument("--update-baseline", action="store_true", help="Overwrite baseline JSON with current audit state")
    args = parser.parse_args()

    files = sorted(args.collected_dir.glob("*.txt"))
    if not files:
        raise SystemExit(f"No .txt audit files found in {args.collected_dir}/")

    kev_vulns = load_kev_catalog(Path("kev_cache.json"), args.offline_kev)
    kernel_info = load_kernel_releases(Path("kernel_cache.json"))
    hosts = [analyze_host(f, kev_vulns, kernel_info) for f in files]

    if args.baseline:
        apply_baseline_drift(hosts, args.baseline, args.update_baseline)

    render_html(hosts, args.output)
    if args.csv:
        export_csv(hosts, args.csv)
    print(f"Audit complete: {len(hosts)} host(s) analyzed -> {args.output}")


if __name__ == "__main__":
    main()
