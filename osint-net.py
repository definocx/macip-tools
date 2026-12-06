#!/usr/bin/env python3
"""
OSINT Network Tool for Linux Ubuntu
- MAC Address lookup (vendor, device type hint)
- LAN IP scan (show IP, MAC, vendor)
"""

import subprocess
import sys
import re
import json
import argparse
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
import sqlite3
import tempfile
import os

# ===== OUI DATABASE (local cache) =====
OUI_DB_URL = "https://standards-oui.ieee.org/oui/oui.txt"
LOCAL_OUI_DB = Path.home() / ".cache" / "osint-net" / "oui.db"
LOCAL_OUI_DB.parent.mkdir(parents=True, exist_ok=True)

# Device type hints based on vendor patterns
DEVICE_TYPE_HINTS = {
    # Mobile/Phone vendors
    "apple": "iPhone/iPad/Mac",
    "samsung": "Phone/Tablet/Watch",
    "xiaomi": "Phone/IoT",
    "huawei": "Phone/Router/IoT",
    "oppo": "Phone",
    "vivo": "Phone",
    "oneplus": "Phone",
    "realme": "Phone",
    "motorola": "Phone",
    "google": "Pixel Phone/Nest",
    "sony": "Phone/TV/Camera",
    "lg": "Phone/TV/Appliance",
    "nokia": "Phone/IoT",
    "asus": "Phone/Laptop/Router",
    "lenovo": "Laptop/Phone",
    "dell": "Laptop/Desktop",
    "hp": "Laptop/Desktop/Printer",
    "acer": "Laptop",
    "msi": "Laptop/Motherboard",
    "gigabyte": "Motherboard/Laptop",
    "intel": "NIC/Motherboard/CPU",
    "amd": "CPU/GPU",
    "nvidia": "GPU",
    "realtek": "NIC/Audio/Chipset",
    "broadcom": "NIC/WiFi/BT Chipset",
    "qualcomm": "Mobile SoC/WiFi/BT",
    "mediatek": "Mobile SoC/WiFi/BT",
    "azurewave": "WiFi/BT Module (Laptop/IoT)",
    "murata": "WiFi/BT Module",
    "liteon": "WiFi/BT Module/Optical",
    "foxconn": "OEM Manufacturing (various)",
    "pegatron": "OEM Manufacturing",
    "quanta": "OEM Laptop/Server",
    "compal": "OEM Laptop",
    "wistron": "OEM Laptop/Server",
    "inventec": "OEM Laptop/Server",
    "tp-link": "Router/AP/Switch/IoT",
    "tenda": "Router/AP",
    "d-link": "Router/AP/Switch",
    "netgear": "Router/AP/Switch/NAS",
    "asus": "Router/Laptop/Phone",
    "linksys": "Router/AP",
    "ubiquiti": "AP/Router/Switch",
    "mikrotik": "Router/Switch",
    "cisco": "Enterprise Router/Switch/AP",
    "juniper": "Enterprise Router/Switch",
    "aruba": "Enterprise AP/Switch",
    "ruckus": "Enterprise AP",
    "raspberry pi": "Raspberry Pi SBC",
    "arduino": "Arduino MCU",
    "espressif": "ESP32/ESP8266 IoT",
    "tuya": "IoT Smart Device",
    "shelly": "IoT Relay/Sensor",
    "sonoff": "IoT Switch/Sensor",
}

def download_oui_database():
    """Download and parse IEEE OUI database to local SQLite"""
    print(f"[*] Downloading OUI database from IEEE...")
    try:
        req = Request(OUI_DB_URL, headers={'User-Agent': 'OSINT-Net/1.0'})
        with urlopen(req, timeout=30) as resp:
            content = resp.read().decode('utf-8', errors='ignore')
    except (URLError, HTTPError, TimeoutError) as e:
        print(f"[!] Download failed: {e}")
        return False

    conn = sqlite3.connect(LOCAL_OUI_DB)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS oui (
        prefix TEXT PRIMARY KEY,
        vendor TEXT NOT NULL
    )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_vendor ON oui(vendor)")

    count = 0
    # IEEE OUI.txt format: "<6-digit-hex>   <hex|base 16>   <vendor name>"
    for line in content.split('\n'):
        # Match lines with format: 00-00-00   (hex)   Company
        match = re.match(r'^([0-9A-Fa-f]{2}[-][0-9A-Fa-f]{2}[-][0-9A-Fa-f]{2})\s+\((?:hex|base\s+16)\)\s+(.+)$', line)
        if not match:
            # Try alternative format: 000000 (base 16)   Company
            match = re.match(r'^([0-9A-Fa-f]{6})\s+\(base\s+16\)\s+(.+)$', line)
        if match:
            prefix = match.group(1).replace('-', '').upper()
            vendor = match.group(2)
            c.execute("INSERT OR REPLACE INTO oui (prefix, vendor) VALUES (?, ?)", (prefix, vendor))
            count += 1

    conn.commit()
    conn.close()
    print(f"[+] OUI database updated: {count} entries")
    return True

def load_oui_db():
    """Load OUI database, download if missing"""
    if not LOCAL_OUI_DB.exists():
        download_oui_database()
    conn = sqlite3.connect(LOCAL_OUI_DB)
    return conn

def lookup_mac(mac):
    """Lookup vendor for MAC address"""
    # Normalize MAC
    mac_clean = re.sub(r'[^0-9a-fA-F]', '', mac).upper()
    if len(mac_clean) != 12:
        return None, "Invalid MAC format"

    # Try OUI (first 6 chars = 3 bytes)
    oui_prefix = mac_clean[:6]

    conn = load_oui_db()
    c = conn.cursor()
    c.execute("SELECT vendor FROM oui WHERE prefix = ?", (oui_prefix,))
    row = c.fetchone()
    conn.close()

    vendor = row[0] if row else "Unknown Vendor"

    # Guess device type
    vendor_lower = vendor.lower()
    device_type = "Unknown"
    for keyword, dtype in DEVICE_TYPE_HINTS.items():
        if keyword in vendor_lower:
            device_type = dtype
            break

    return vendor, device_type

def scan_lan(interface=None):
    """Scan local network for IP-MAC pairs"""
    results = []

    # Method 1: arp-scan (needs sudo)
    try:
        cmd = ["arp-scan", "--localnet"]
        if interface:
            cmd.extend(["-I", interface])
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if out.returncode == 0:
            for line in out.stdout.split('\n'):
                match = re.match(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]{17})\s+(.+)', line, re.I)
                if match:
                    ip, mac, vendor = match.groups()
                    results.append({"ip": ip, "mac": mac.upper(), "vendor": vendor.strip(), "source": "arp-scan"})
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Method 2: nmap ping scan (needs sudo for MAC)
    try:
        # Get local network CIDR
        ip_out = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show"], capture_output=True, text=True)
        networks = []
        for line in ip_out.stdout.split('\n'):
            m = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/(\d+)', line)
            if m and not m.group(1).startswith('127.'):
                networks.append(f"{m.group(1)}/{m.group(2)}")

        for net in networks:
            cmd = ["nmap", "-sn", "-n", net]
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if out.returncode == 0:
                current_ip = None
                for line in out.stdout.split('\n'):
                    m = re.search(r'Nmap scan report for (\d+\.\d+\.\d+\.\d+)', line)
                    if m:
                        current_ip = m.group(1)
                    m = re.search(r'MAC Address: ([0-9A-F:]{17}) \((.+)\)', line, re.I)
                    if m and current_ip:
                        mac, vendor = m.groups()
                        results.append({"ip": current_ip, "mac": mac.upper(), "vendor": vendor.strip(), "source": "nmap"})
                        current_ip = None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Method 3: ARP table (no sudo, local only)
    try:
        out = subprocess.run(["ip", "neigh"], capture_output=True, text=True)
        for line in out.stdout.split('\n'):
            m = re.match(r'(\d+\.\d+\.\d+\.\d+)\s+dev\s+\w+\s+lladdr\s+([0-9a-f:]{17})', line, re.I)
            if m:
                ip, mac = m.groups()
                vendor, dtype = lookup_mac(mac)
                results.append({"ip": ip, "mac": mac.upper(), "vendor": vendor, "device_type": dtype, "source": "arp-table"})
    except FileNotFoundError:
        pass

    # Deduplicate by IP
    seen = set()
    unique = []
    for r in results:
        if r["ip"] not in seen:
            seen.add(r["ip"])
            unique.append(r)
    return unique

def get_interfaces():
    """Get network interfaces"""
    try:
        out = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True)
        interfaces = []
        for line in out.stdout.split('\n'):
            m = re.match(r'\d+:\s+(\w+):\s+<(.+?)>', line)
            if m and 'LOOPBACK' not in m.group(2):
                interfaces.append(m.group(1))
        return interfaces
    except:
        return []

def main():
    parser = argparse.ArgumentParser(description="OSINT Network Tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # MAC lookup
    p_mac = sub.add_parser("mac", help="Lookup MAC address vendor & device type")
    p_mac.add_argument("mac", help="MAC address (e.g., 1c:ce:51:9b:d8:e9)")

    # LAN scan
    p_scan = sub.add_parser("scan", help="Scan LAN for IP-MAC-vendor")
    p_scan.add_argument("-i", "--interface", help="Network interface (e.g., eth0, wlan0)")

    # Update OUI
    p_update = sub.add_parser("update", help="Update local OUI database")

    # Interfaces
    p_iface = sub.add_parser("iface", help="List network interfaces")

    args = parser.parse_args()

    if args.cmd == "mac":
        vendor, dtype = lookup_mac(args.mac)
        print(f"\n{'='*50}")
        print(f"MAC Address: {args.mac}")
        print(f"Vendor:      {vendor}")
        print(f"Device Type: {dtype} (best guess)")
        print(f"{'='*50}\n")

    elif args.cmd == "scan":
        print(f"[*] Scanning LAN...")
        if args.interface:
            print(f"[*] Interface: {args.interface}")
        results = scan_lan(args.interface)
        if not results:
            print("[!] No hosts found (try with sudo for better results)")
        else:
            print(f"\n{'IP Address':<16} {'MAC Address':<18} {'Vendor':<35} {'Device Type':<20} Source")
            print("-" * 110)
            for r in results:
                dtype = r.get("device_type", "")
                if not dtype and "vendor" in r:
                    _, dtype = lookup_mac(r["mac"])
                print(f"{r['ip']:<16} {r['mac']:<18} {r.get('vendor','')[:35]:<35} {dtype:<20} {r['source']}")

    elif args.cmd == "update":
        download_oui_database()

    elif args.cmd == "iface":
        ifaces = get_interfaces()
        print("Available interfaces:")
        for i in ifaces:
            print(f"  {i}")

if __name__ == "__main__":
    main()