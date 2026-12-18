<div align="center">

# 🔍 NetScan

**A lightweight Python tool for local network discovery and TCP port scanning.**

Find devices on your LAN, identify them (hostname, vendor, OS guess), scan their open ports, grab service banners, and track changes between scans.

![Python](https://img.shields.io/badge/python-3.8%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![Built with](https://img.shields.io/badge/built%20with-Scapy-orange)

</div>

---

## ⚠️ Legal Disclaimer

This tool is intended for **educational purposes and for auditing networks you own or have explicit written permission to test**. Scanning networks or devices without authorization may be illegal in your country. The author takes no responsibility for misuse or damage caused by this tool.

---

## 📑 Table of Contents

- [Features](#-features)
- [How It Works](#-how-it-works)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Usage](#-usage)
- [Command-Line Arguments](#-command-line-arguments)
- [Examples](#-examples)
- [Sample Output](#-sample-output)
- [Saving & Comparing Results](#-saving--comparing-results)
- [Port Format](#-port-format)
- [OS Detection (TTL)](#-os-detection-ttl)
- [Project Structure](#-project-structure)
- [Troubleshooting](#-troubleshooting)
- [Limitations](#-limitations)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [License](#-license)

---

## ✨ Features

| Category | Feature |
|---|---|
| **Discovery** | ARP-based live host discovery on the local network |
| **Identification** | Hostname via Reverse DNS with mDNS fallback |
| | Vendor lookup from the MAC address (OUI database) |
| | Basic OS guess from the ICMP reply TTL |
| **Port Scanning** | Multithreaded TCP connect scan (100 threads) |
| | Single port, port list, or range support |
| | Service name detection |
| | **Banner grabbing** (SSH, FTP, SMTP, HTTP, HTTPS) |
| | Live progress bar (via `tqdm`) |
| **Multi-target** | Scan one, several, or all discovered devices in one run |
| **Monitoring** | Detect **new** and **missing** devices by comparing with a previous scan |
| **Export** | Save results as **JSON** or **CSV** |
| **Usability** | Auto-detects your network range if `-t` is omitted |
| | Optional timed discovery (`-d`) or run until `Ctrl+C` |
| | Interface selection (`-i`) |
| | Colored output (can be disabled) |
| | Graceful `Ctrl+C` handling in every stage |

---

## ⚙️ How It Works

```
┌──────────────┐   ┌───────────────────┐   ┌──────────────────┐   ┌────────────────┐
│ 1. Discovery │ → │ 2. Identification │ → │ 3. Port scanning │ → │ 4. Export      │
│  ARP request │   │  DNS / mDNS name  │   │  TCP connect     │   │  JSON / CSV    │
│  broadcast   │   │  MAC vendor       │   │  Banner grabbing │   │  Diff vs. old  │
│              │   │  TTL → OS guess   │   │  Progress bar    │   │  scan          │
└──────────────┘   └───────────────────┘   └──────────────────┘   └────────────────┘
```

1. **Discovery:** an ARP broadcast is sent repeatedly (every ~2 seconds) so devices that join the network later are also caught. New devices are printed as soon as they respond.
2. **Identification:** for each new device the tool resolves a hostname (Reverse DNS first, then mDNS), looks up the vendor from the MAC prefix, and sends one ICMP echo request to estimate the OS from the TTL.
3. **Selection:** after you stop discovery (`Ctrl+C` or `-d` timeout) you choose which devices to scan.
4. **Port scan:** ports are checked concurrently with a TCP connect (`connect_ex`). Open ports are probed for a banner.
5. **Export:** results are optionally saved, and compared against a previous JSON file if `-k` was given.

---

## 📦 Requirements

- **Python 3.8+**
- **[Scapy](https://scapy.net/)** (required)
- **[tqdm](https://github.com/tqdm/tqdm)** (optional, for the progress bar)
- **Root / Administrator privileges** (needed for raw sockets used by ARP and ICMP)
- **Windows only:** [Npcap](https://npcap.com/) must be installed

`requirements.txt`:

```text
scapy>=2.5.0
tqdm>=4.60.0
```

---

## 🚀 Installation

```bash
# 1. Clone the repository
git clone https://github.com/Dragon2029/netscan_v1.0.git
cd netscan_v1.0

# 2. (Recommended) create a virtual environment
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt
```

---

## 🧭 Usage

```bash
sudo python3 main.py -p <ports> [options]
```

> If you use a virtual environment, `sudo` may not see it. Run it with the venv's interpreter instead:
> ```bash
> sudo ./venv/bin/python main.py -p 1-1024
> ```

**Typical workflow**

1. Start the scan: devices appear in the table as they are discovered.
2. Press `Ctrl+C` (or wait for `-d` to finish) to stop discovery.
3. Enter the device ID(s) you want to port-scan:
   - `2` → a single device
   - `0,2,5` → several devices
   - `1-3` → a range of IDs
   - `all` → every discovered device
4. Read the results, and optionally export them with `-o`.

---

## 🛠 Command-Line Arguments

| Argument | Long form | Required | Description |
|---|---|:---:|---|
| `-p` | `--ports` | ✅ | Ports to scan: `80`, `80,53,22,443`, or `1-1024` |
| `-t` | `--target` | ❌ | Target IP or CIDR range, e.g. `192.168.1.0/24`. Auto-detects your `/24` if omitted |
| `-i` | `--iface` | ❌ | Network interface to use, e.g. `eth0`, `wlan0` |
| `-d` | `--duration` | ❌ | Discovery duration in seconds. If omitted, runs until `Ctrl+C` |
| `-o` | `--output` | ❌ | Save results to a `.json` or `.csv` file |
| `-k` | `--known` | ❌ | Previous JSON results file; flags new and missing devices |
| | `--no-banner` | ❌ | Disable banner grabbing (faster, less intrusive) |
| | `--no-color` | ❌ | Disable colored output |
| `-h` | `--help` | ❌ | Show the help message |

---

## 💡 Examples

**Basic scan with auto-detected network**
```bash
sudo python3 main.py -p 1-1024
```

**Specific network and a few common ports**
```bash
sudo python3 main.py -t 192.168.1.0/24 -p 22,80,443,3389
```

**Timed discovery (60 s) on a chosen interface**
```bash
sudo python3 main.py -i wlan0 -d 60 -p 1-1024
```

**Full port range, no banner grabbing, saved to JSON**
```bash
sudo python3 main.py -p 1-65535 --no-banner -o scan1.json
```

**Monitoring: compare today's scan with a previous one**
```bash
sudo python3 main.py -p 22,80,443 -k scan1.json -o scan2.json
```

**Export to CSV for Excel / Google Sheets**
```bash
sudo python3 main.py -p 1-1024 -o devices.csv
```

---

## 🖥 Sample Output

> The output below is an illustrative example.

**Discovery**

```text
Target : 192.168.1.0/24
Start  : 09:15:02 PM | Press Ctrl+C to stop
--------------------------------------------------------------------------------------------------------------
ID  IP Address      MAC Address        Hostname                Vendor                  OS (TTL guess)
--------------------------------------------------------------------------------------------------------------
0   192.168.1.1     aa:bb:cc:11:22:33  router.local            TP-Link Technologies    Linux/Android/Apple
1   192.168.1.12    aa:bb:cc:44:55:66  desktop-pc              Intel Corporate         Windows
2   192.168.1.20    aa:bb:cc:77:88:99  Unknown                 Unknown                 No ICMP reply [NEW DEVICE]
--------------------------------------------------------------------------------------------------------------
Discovery finished at 09:16:10 PM | Devices found: 3
[!] New devices (not in previous scan): 1
    + 192.168.1.20  aa:bb:cc:77:88:99  Unknown
--------------------------------------------------------------------------------------------------------------
Select device ID(s) to scan [e.g. 2 | 0,2,5 | 1-3 | all] >>> 0
```

**Port scan**

```text
Scan Target : 192.168.1.1 | router.local | TP-Link Technologies | aa:bb:cc:11:22:33
--------------------------------------------------------------------------------------------------------------
PORT      STATE     SERVICE         BANNER
--------------------------------------------------------------------------------------------------------------
22        OPEN      ssh             SSH-2.0-dropbear_2020.81
53        OPEN      domain
80        OPEN      http            HTTP/1.1 200 OK | Server: lighttpd/1.4.55
443       OPEN      https           HTTP/1.1 200 OK | Server: lighttpd/1.4.55
--------------------------------------------------------------------------------------------------------------
[+] Results saved to scan1.json
```

---

## 💾 Saving & Comparing Results

### JSON structure (`-o results.json`)

```json
{
  "scan_time": "2026-12-18T21:16:10",
  "target_range": "192.168.1.0/24",
  "devices": [
    {
      "id": 0,
      "ip": "192.168.1.1",
      "mac": "aa:bb:cc:11:22:33",
      "name": "router.local",
      "vendor": "TP-Link Technologies",
      "os": "Linux/Android/Apple",
      "new": false
    }
  ],
  "port_scans": [
    {
      "ip": "192.168.1.1",
      "mac": "aa:bb:cc:11:22:33",
      "name": "router.local",
      "open_ports": [
        { "port": 22, "service": "ssh", "banner": "SSH-2.0-dropbear_2020.81" },
        { "port": 80, "service": "http", "banner": "HTTP/1.1 200 OK | Server: lighttpd/1.4.55" }
      ]
    }
  ]
}
```

### CSV columns (`-o results.csv`)

`id, ip, mac, hostname, vendor, os, new, open_ports`

`open_ports` is a semicolon-separated list such as `22/ssh;80/http;443/https`. Devices that weren't port-scanned have this column empty.

### Detecting changes with `-k`

Pass a **JSON** file from a previous run. Devices are matched by **MAC address**:

- 🔴 **`[NEW DEVICE]`**: a MAC that was not in the previous scan
- 🟡 **Missing devices**: MACs from the previous scan that did not respond this time

> On the first run (no `-k`), no device is flagged as new.

---

## 🔌 Port Format

| Format | Example | Meaning |
|---|---|---|
| Single | `80` | Only port 80 |
| List | `80,53,22,443` | Exactly these ports |
| Range | `1-1024` | Ports 1 through 1024 (inclusive) |

Valid ports are `1`–`65535`. The format is validated **before** any scanning starts, so a typo fails immediately.

---

## 🧬 OS Detection (TTL)

A single ICMP echo request is sent and the TTL of the reply is used for a rough guess:

| TTL in reply | Label | Typical systems |
|---|---|---|
| ≤ 64 | `Linux/Android/Apple` | Linux, Android, iOS, macOS |
| ≤ 128 | `Windows` | Windows |
| > 128 | `Network device` | Routers, switches, some appliances |
| none | `No ICMP reply` | ICMP blocked / host ignores ping |

> This is only an **approximation**. TTL can be changed by the user or altered by the network, and it cannot distinguish between systems that share the same default.

---

## 📁 Project Structure

```text
netscan/
├── main.py            # The whole tool (discovery, port scan, export)
├── requirements.txt   # Python dependencies
└── README.md          # This file
```

**Main functions in `main.py`**

| Function | Purpose |
|---|---|
| `get_arguments()` | Parses and validates command-line arguments |
| `detect_target()` | Auto-detects the local `/24` network |
| `scan_network()` | ARP discovery loop with live table output |
| `get_hostname()` | Reverse DNS → mDNS → `Unknown` |
| `get_vendor()` | MAC → manufacturer lookup |
| `guess_os()` | TTL-based OS guess via ICMP |
| `Get_IP_Scan()` | Interactive device selection (`2`, `0,2,5`, `1-3`, `all`) |
| `parse_ports()` | Converts the ports argument into a list |
| `check_port()` | TCP connect check for one port |
| `grab_banner()` | Retrieves a service banner from an open port |
| `Scan_Ports()` | Threaded scan of one device with progress bar |
| `save_results()` | Writes JSON or CSV output |
| `load_known()` | Loads a previous JSON scan for comparison |

---

## 🧯 Troubleshooting

<details>
<summary><b>"Run this script with sudo" / permission errors</b></summary>

ARP and ICMP use raw sockets, which require elevated privileges. Run with `sudo` on Linux/macOS or from an Administrator terminal on Windows.
</details>

<details>
<summary><b>No devices are found</b></summary>

- Make sure you're connected to the network you're scanning.
- ARP only works on the **same local network segment** (it does not cross routers).
- Specify the interface explicitly: `-i wlan0` or `-i eth0`.
- If you use a VPN or several adapters, Scapy may pick the wrong one.
</details>

<details>
<summary><b>Hostname shows "Unknown"</b></summary>

Many home routers don't register device names in DNS, and some devices don't answer mDNS. Phones often use randomized MAC addresses too, which also means the vendor can't be identified.
</details>

<details>
<summary><b>Vendor shows "Unknown"</b></summary>

The device likely uses a **private / randomized MAC** (default on modern iOS and Android) or its vendor isn't in Scapy's database.
</details>

<details>
<summary><b>Windows: nothing works</b></summary>

Install [Npcap](https://npcap.com/) (check "WinPcap API-compatible mode") and run the terminal as Administrator.
</details>

<details>
<summary><b>The port scan is slow</b></summary>

- Use a smaller range (`1-1024` instead of `1-65535`).
- Use `--no-banner` to skip banner grabbing.
- Closed or filtered ports wait for the 0.5 s timeout; this is normal for large ranges.
- Lower `max_workers` in `Scan_Ports()` if the target or network struggles with 100 simultaneous connections.
</details>

<details>
<summary><b><code>Ctrl+C</code> takes a moment to stop</b></summary>

Threads that are already running finish their current connection attempt (up to ~0.5–1.5 s) before the program exits.
</details>

---

## 🚧 Limitations

- **IPv4 only.**
- **TCP connect scan only.** No SYN/stealth scan and no UDP scan. Connect scans are easily logged by the target.
- **Local network discovery only.** ARP does not work across routers.
- Banner grabbing **actively sends data** to open services. Use `--no-banner` for a quieter scan.
- The 0.5 s port timeout may miss ports on very slow or heavily loaded hosts.
- OS detection by TTL is a rough estimate, not real fingerprinting.
- The device list lives in memory while the program runs; use `-o` to keep it.

---

## 🗺 Roadmap

- [ ] UDP scan support
- [ ] SYN (half-open) scan mode
- [ ] Configurable timeout and thread count via CLI (`--timeout`, `--threads`)
- [ ] HTML report export
- [ ] Vulnerability hints based on detected service versions
- [ ] IPv6 support
- [ ] Scheduled / continuous monitoring mode with notifications

---

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m "Add my feature"`
4. Push the branch: `git push origin feature/my-feature`
5. Open a Pull Request

Please open an issue first for major changes so we can discuss them.

---

## 📄 License

Distributed under the **MIT License**. See `LICENSE` for more information.

---

<div align="center">

Made with ❤️ and Python. If you find this useful, consider giving it a ⭐

</div>
