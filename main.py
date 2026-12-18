#!/usr/bin/env python3
"""
Net Scanner
- ARP discovery (hostname via DNS/mDNS, vendor from MAC, OS guess from TTL)
- Multi-device port scan (threaded) with banner grabbing + progress bar
- Save results to JSON / CSV, alert on new / missing devices vs a previous scan
Use ONLY on networks you own or have explicit permission to scan.
"""
import argparse as ap
import csv
import json
import os
import re
import socket as soc
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout, as_completed
from datetime import datetime as dt

import scapy.all as scapy

try:
    from tqdm import tqdm 
except ImportError:          # progress bar اختياري
    tqdm = None

PORTS_PATTERN = r"\d{1,5}(-\d{1,5}|(,\d{1,5})*)"
HTTP_PORTS = {80, 8000, 8080, 8888}
HTTPS_PORTS = {443, 8443}
LINE = 110

resolver = ThreadPoolExecutor(max_workers=10)
IDs = []
clients_empty = []


# ---------------- Colors ----------------

class C:
    enabled = sys.stdout.isatty()
    RED, GREEN, YELLOW, CYAN, END = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[0m"

    @classmethod
    def paint(cls, text, color):
        return f"{color}{text}{cls.END}" if cls.enabled else text


# ---------------- Arguments ----------------

def get_arguments():
    parser = ap.ArgumentParser(description="Network discovery + port scanner")
    parser.add_argument("-t", "--target", dest="ip",
                        help="Target IP / range, e.g. 192.168.1.0/24 (default: auto-detect /24)")
    parser.add_argument("-p", "--ports", dest="ports",
                        help="Ports: 80 | 80,53,22,443 | 1-65535")
    parser.add_argument("-i", "--iface", dest="iface", help="Network interface, e.g. eth0 / wlan0")
    parser.add_argument("-d", "--duration", dest="duration", type=int, default=None,
                        help="Discovery duration in seconds (default: until Ctrl+C)")
    parser.add_argument("-o", "--output", dest="output",
                        help="Save results to file (.json or .csv)")
    parser.add_argument("-k", "--known", dest="known",
                        help="Previous JSON results file to compare against (new/missing devices)")
    parser.add_argument("--no-banner", dest="banner", action="store_false",
                        help="Disable banner grabbing")
    parser.add_argument("--no-color", dest="color", action="store_false",
                        help="Disable colored output")
    parser.set_defaults(banner=True, color=True)
    options = parser.parse_args()

    if not options.ports:
        parser.error("[-] Please specify a Port or range of Ports | use --help for more info.")
    if not re.fullmatch(PORTS_PATTERN, options.ports):
        parser.error("[-] Invalid ports format. Use: 80 | 80,53,21 | 1-100")
    if options.output and not options.output.lower().endswith((".json", ".csv")):
        parser.error("[-] Output file must end with .json or .csv")
    if not options.color:
        C.enabled = False
    return options


# ---------------- Helpers ----------------

def check_root():
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(C.paint("[-] Run this script with sudo (raw sockets need root).", C.RED))
        sys.exit(1)


def detect_target(iface=None):
    """يحدد الـ /24 بتاع الشبكة الحالية تلقائيًا."""
    ip = None
    try:
        ip = scapy.get_if_addr(iface or scapy.conf.iface)
    except Exception:
        pass
    if not ip or ip == "0.0.0.0":
        s = soc.socket(soc.AF_INET, soc.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))      # مبيبعتش باكيت فعلي
            ip = s.getsockname()[0]
        except OSError:
            return None
        finally:
            s.close()
    return ".".join(ip.split(".")[:3]) + ".0/24"


def load_known(path):
    if not path:
        return {}
    try:
        with open(path) as f:
            data = json.load(f)
        return {d["mac"]: d for d in data.get("devices", [])}
    except (OSError, ValueError, KeyError) as err:
        print(C.paint(f"[-] Could not read known-devices file: {err}", C.YELLOW))
        return {}


# ---------------- Name / vendor / OS ----------------

def dns_name(ip, timeout=2):
    future = resolver.submit(soc.gethostbyaddr, ip)
    try:
        return future.result(timeout=timeout)[0]
    except (FutureTimeout, OSError):
        return None


def mdns_name(ip, timeout=1):
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    query = scapy.DNS(rd=0, qd=scapy.DNSQR(qname=rev, qtype="PTR", qclass=0x8001))
    sock = soc.socket(soc.AF_INET, soc.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(bytes(query), ("224.0.0.251", 5353))
        end = time.time() + timeout
        while time.time() < end:
            data, addr = sock.recvfrom(4096)
            if addr[0] != ip:
                continue
            try:
                pkt = scapy.DNS(data)
                if pkt.ancount:
                    name = pkt.an[0].rdata
                    if isinstance(name, bytes):
                        name = name.decode(errors="ignore")
                    return name.rstrip(".")
            except Exception:
                return None
    except OSError:
        return None
    finally:
        sock.close()
    return None


def get_hostname(ip):
    return dns_name(ip) or mdns_name(ip) or "Unknown"


def get_vendor(mac):
    try:
        vendor = scapy.conf.manufdb._get_manuf(mac)
        return "Unknown" if vendor == mac else vendor
    except Exception:
        return "Unknown"


def guess_os(ip, iface=None):
    """تخمين بسيط للنظام من قيمة TTL في رد ICMP (تقريبي فقط)."""
    try:
        reply = scapy.sr1(scapy.IP(dst=ip) / scapy.ICMP(), timeout=1, verbose=False, iface=iface)
    except Exception:
        return "Unknown"
    if reply is None:
        return "No ICMP reply"
    ttl = reply.ttl
    if ttl <= 64:
        return "Linux/Android/Apple"
    if ttl <= 128:
        return "Windows"
    return "Network device"


# ---------------- Network discovery ----------------

def scan_network(ip, duration=None, iface=None, known=None):
    known = known or {}
    start = time.time()
    end_time = start + duration if duration else None

    print(f"Target : {ip}")
    print(f"Start  : {dt.now().strftime('%I:%M:%S %p')}"
          + (f" | Duration: {duration}s" if duration else " | Press Ctrl+C to stop"))
    print("-" * LINE)
    print(f"{'ID':<4}{'IP Address':<16}{'MAC Address':<19}{'Hostname':<24}"
          f"{'Vendor':<24}{'OS (TTL guess)':<20}")
    print("-" * LINE)

    try:
        while end_time is None or time.time() < end_time:
            packet = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=ip)
            answered = scapy.srp(packet, timeout=1, retry=0, verbose=False, iface=iface)[0]

            for element in answered:
                mac = element[1].hwsrc
                if mac in clients_empty:
                    continue
                ip_addr = element[1].psrc
                device = {
                    "id": len(IDs),
                    "ip": ip_addr,
                    "mac": mac,
                    "name": get_hostname(ip_addr),
                    "vendor": get_vendor(mac),
                    "os": guess_os(ip_addr, iface),
                    "new": bool(known) and mac not in known,
                }
                clients_empty.append(mac)
                IDs.append(device)

                row = (f"{device['id']:<4}{ip_addr:<16}{mac:<19}{device['name'][:22]:<24}"
                       f"{device['vendor'][:22]:<24}{device['os']:<20}")
                if device["new"]:
                    row += C.paint(" [NEW DEVICE]", C.RED)
                print(row)
            time.sleep(2)

    except KeyboardInterrupt:
        print()

    print("-" * LINE)
    print(f"Discovery finished at {dt.now().strftime('%I:%M:%S %p')} | Devices found: {len(IDs)}")

    if known:
        new = [d for d in IDs if d["new"]]
        missing = [d for mac, d in known.items() if mac not in clients_empty]
        print(C.paint(f"[!] New devices (not in previous scan): {len(new)}", C.RED if new else C.GREEN))
        for d in new:
            print(f"    + {d['ip']}  {d['mac']}  {d['vendor']}")
        if missing:
            print(C.paint(f"[i] Devices from previous scan not seen now: {len(missing)}", C.YELLOW))
            for d in missing:
                print(f"    - {d.get('ip', '?')}  {d['mac']}  {d.get('vendor', '')}")
    print("-" * LINE)


# ---------------- Device selection ----------------

def Get_IP_Scan():
    """بترجع list من الأجهزة المختارة. تقبل: 2 | 0,2,5 | 1-3 | all"""
    if not IDs:
        print(C.paint("[-] No devices found.", C.RED))
        return []

    raw = input("Select device ID(s) to scan [e.g. 2 | 0,2,5 | 1-3 | all] >>> ").strip().lower()
    wanted = set()
    try:
        if raw == "all":
            wanted = {d["id"] for d in IDs}
        else:
            for part in raw.split(","):
                part = part.strip()
                if "-" in part:
                    a, b = map(int, part.split("-"))
                    wanted.update(range(a, b + 1))
                else:
                    wanted.add(int(part))
    except ValueError:
        print(C.paint("[-] Invalid selection.", C.RED))
        return []

    chosen = [d for d in IDs if d["id"] in wanted]
    missing = wanted - {d["id"] for d in chosen}
    if missing:
        print(C.paint(f"[-] IDs not found: {sorted(missing)}", C.YELLOW))
    if not chosen:
        print(C.paint("[-] Nothing selected.", C.RED))
    return chosen


# ---------------- Port scan + banner grabbing ----------------

def grab_banner(ip, port):
    raw = soc.socket(soc.AF_INET, soc.SOCK_STREAM)
    raw.settimeout(1.5)
    conn = raw
    try:
        raw.connect((ip, port))
        is_http = port in HTTP_PORTS or port in HTTPS_PORTS
        if port in HTTPS_PORTS:
            conn = ssl._create_unverified_context().wrap_socket(raw, server_hostname=ip)
        if is_http:
            conn.send(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        data = conn.recv(512).decode(errors="ignore").strip()
        if not data:
            return ""
        lines = data.splitlines()
        if is_http:
            server = next((l.split(":", 1)[1].strip() for l in lines
                           if l.lower().startswith("server:")), "")
            return f"{lines[0]} | Server: {server}" if server else lines[0]
        return lines[0][:80]
    except Exception:
        return ""
    finally:
        try:
            conn.close()
        except Exception:
            pass


def check_port(ip, port, banner=True):
    sock = soc.socket(soc.AF_INET, soc.SOCK_STREAM)
    sock.settimeout(0.5)
    try:
        if sock.connect_ex((ip, port)) != 0:
            return None
    finally:
        sock.close()
    try:
        service = soc.getservbyport(port)
    except OSError:
        service = "Unknown"
    return {"port": port, "service": service,
            "banner": grab_banner(ip, port) if banner else ""}


def parse_ports(ports):
    if re.fullmatch(r"\d{1,5}", ports):
        return [int(ports)]
    if re.fullmatch(r"\d{1,5}(,\d{1,5})+", ports):
        return [int(p) for p in ports.split(",")]
    if re.fullmatch(r"\d{1,5}-\d{1,5}", ports):
        start, end = map(int, ports.split("-"))
        if start > end:
            print(C.paint("[-] Start port must be <= end port.", C.RED))
            return None
        return list(range(start, end + 1))
    print(C.paint("[-] Invalid format. Use: 80 | 80,53,21 | 1-100", C.RED))
    return None


def Scan_Ports(device, ports, banner=True):
    ip = device["ip"]
    port_list = parse_ports(ports)
    if port_list is None:
        return None
    if not all(0 < p <= 65535 for p in port_list):
        print(C.paint("[-] Ports must be between 1 and 65535.", C.RED))
        return None

    print(f"\nScan Target : {ip} | {device['name']} | {device['vendor']} | {device['mac']}")

    results = []
    executor = ThreadPoolExecutor(max_workers=100)
    try:
        futures = [executor.submit(check_port, ip, p, banner) for p in port_list]
        iterator = as_completed(futures)
        if tqdm:
            iterator = tqdm(iterator, total=len(futures), desc="Scanning", unit="port", leave=False)
        for future in iterator:
            res = future.result()
            if res:
                results.append(res)
    except KeyboardInterrupt:
        print(C.paint("\n<<< Port scan interrupted by user >>>", C.YELLOW))
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    results.sort(key=lambda r: r["port"])
    print("-" * LINE)
    print(f"{'PORT':<10}{'STATE':<10}{'SERVICE':<16}BANNER")
    print("-" * LINE)
    if not results:
        print("No open ports found.")
    for r in results:
        print(f"{r['port']:<10}" + C.paint(f"{'OPEN':<10}", C.GREEN)
              + f"{r['service']:<16}{r['banner']}")
    print("-" * LINE)
    return {"ip": ip, "mac": device["mac"], "name": device["name"], "open_ports": results}


# ---------------- Save results ----------------

def save_results(path, target_range, port_scans):
    ports_by_ip = {s["ip"]: s["open_ports"] for s in port_scans if s}
    try:
        if path.lower().endswith(".json"):
            with open(path, "w") as f:
                json.dump({
                    "scan_time": dt.now().isoformat(timespec="seconds"),
                    "target_range": target_range,
                    "devices": IDs,
                    "port_scans": [s for s in port_scans if s],
                }, f, indent=2)
        else:
            with open(path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["id", "ip", "mac", "hostname", "vendor", "os", "new", "open_ports"])
                for d in IDs:
                    ports = ";".join(f"{p['port']}/{p['service']}" for p in ports_by_ip.get(d["ip"], []))
                    writer.writerow([d["id"], d["ip"], d["mac"], d["name"], d["vendor"],
                                     d["os"], d["new"], ports])
        print(C.paint(f"[+] Results saved to {path}", C.GREEN))
    except OSError as err:
        print(C.paint(f"[-] Could not save results: {err}", C.RED))


# ---------------- Main ----------------

if __name__ == "__main__":
    args = get_arguments()
    check_root()

    if args.iface:
        scapy.conf.iface = args.iface

    target_range = args.ip or detect_target(args.iface)
    if not target_range:
        print(C.paint("[-] Could not detect the network. Use -t to specify it.", C.RED))
        sys.exit(1)

    known = load_known(args.known)
    scan_network(target_range, args.duration, args.iface, known)

    selected = Get_IP_Scan()
    port_scans = [Scan_Ports(dev, args.ports, args.banner) for dev in selected]

    if args.output:
        save_results(args.output, target_range, port_scans)