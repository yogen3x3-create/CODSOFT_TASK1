# PacketScope — Network Packet Analyzer

**CodSoft Cyber Security Internship — Task 1**

PacketScope is a privacy-conscious, SOC-style network packet analyzer built with **Python 3.12**, **Scapy**, **Streamlit**, **Pandas**, and **Plotly** for Windows 11 with **Npcap**. It captures live packets on an explicitly selected, authorized network interface, extracts structured protocol metadata in memory, and visualizes traffic telemetry in a localhost-bound Security Operations Center (SOC) dashboard.

---

## Features

### Packet Capture & Analysis Engine (`analyzer.py`)
- **Live Scapy Packet Capture**: Captures real network frames via `scapy.all.AsyncSniffer` with Npcap on Windows.
- **Automatic Interface Detection**: Discovers available Npcap interfaces with friendly names, IPv4/IPv6 addresses, descriptions, and loopback classification, prioritizing active non-APIPA interfaces.
- **Multi-Protocol Identification**: Supports **IPv4**, **IPv6**, **TCP**, **UDP**, **ICMP**, **ICMPv6**, **ARP**, and **DNS** (over UDP or TCP).
- **Structured Metadata Extraction**: Extracts packet ID, timestamp, IP version, source/destination IP, source/destination port, protocol, transport layer, packet length, payload length, and concise non-sensitive protocol summaries.
- **Thread-Safe Session Control**: Enforces configurable capture duration and maximum packet limits with responsive **Start**, **Stop**, and **Clear** lifecycle controls.
- **Privacy-First Payload Handling**: Disables raw payload inspection by default. Provides an opt-in, bounded hexadecimal preview (up to 128 bytes max) strictly for authorized test traffic.
- **Graceful Error Handling**: Translates missing Npcap drivers, administrator/Npcap permission restrictions, invalid interfaces, and empty captures into clear, actionable diagnostics.

### SOC Dashboard (`app.py`)
- **Dark Navy SOC Theme**: High-contrast dark navy surfaces (`#060d1f`, `#0b1630`) with cyan (`#00e5ff`) and electric blue (`#2979ff`) accents, monospace telemetry typography, and minimal distracting animations.
- **KPI Telemetry Cards**: Live counts for **Total Captured Packets**, **Total Captured Bytes**, **TCP Packets**, and **UDP Packets**.
- **Interactive Plotly Charts**:
  - Protocol distribution donut chart
  - Network traffic timeline (packets/sec & bytes/sec)
  - Top source and destination IP address horizontal bar charts
- **Interactive Packet Stream & Deep Inspector**:
  - Protocol multiselect filter and source/destination IP search
  - Row-selectable packet table synced with a **Packet Details Inspector**
  - On-demand **CSV Download** (excludes hex payload unless explicitly enabled)

---

## Project Architecture

```text
network packet analyzer/
├── analyzer.py              # Scapy capture engine, protocol parser, thread-safe PacketCaptureManager
├── app.py                   # Streamlit + Plotly SOC dashboard UI
├── requirements.txt         # Python runtime dependencies
├── README.md                # Project overview, setup, usage, and ethical guidelines
├── .gitignore               # Excludes .venv, packet captures, CSV exports, and caches
├── tests/
│   └── test_analyzer.py     # Unit tests with synthetic Scapy packets and mocked sniffer tests
└── .streamlit/
    └── config.toml          # Localhost server binding (127.0.0.1) and dark navy theme
```

### Data Flow
1. **Capture Layer (`PacketCaptureManager`)**: Validates Npcap and resolves the user-selected interface, then runs Scapy's `AsyncSniffer` with `store=False` so raw packets are never accumulated in memory.
2. **Parser (`parse_packet`)**: Extracts metadata from each frame in real time under a `threading.RLock`, dropping payload contents unless opt-in limited hex inspection is enabled.
3. **Presentation Layer (`app.py`)**: Polls `PacketCaptureManager` every 1 second only while a capture is actively running, renders Plotly telemetry, and provides filtering, deep packet inspection, and in-memory CSV export.

---

## Prerequisites & Installation

### System Requirements
- **Windows 11**
- **Python 3.12**
- **Npcap** installed and running (with WinPcap API-compatible mode enabled; if Npcap was installed in *Admin-only Mode*, launch your terminal as Administrator)

### Setup
1. Activate the existing virtual environment (`.venv`):
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies if setting up in a fresh environment:
   ```powershell
   pip install -r requirements.txt
   ```

---

## Usage

1. Start the PacketScope SOC dashboard (bound to `127.0.0.1:8501` by default via `.streamlit/config.toml`):
   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run app.py
   ```
2. Open `http://127.0.0.1:8501` in your browser.
3. Select an authorized **Network Interface** (click **Refresh** if adapters changed).
4. Set **Duration (sec)** and **Max Packets**.
5. Leave **Enable limited hex payload inspection** unchecked for metadata-only monitoring (enable only for authorized test traffic).
6. Click **Start Capture** to monitor live traffic, **Stop Capture** to halt early, **Download CSV** to export filtered metadata, or **Clear Capture** to reset the session.

---

## Running Unit Tests

Run the synthetic Scapy packet and error-handling test suite using the `.venv` Python interpreter:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## Security & Ethical-Use Policy

- **Authorized Monitoring Only**: Use PacketScope exclusively on networks, hosts, and interfaces that you own or have explicit written authorization to analyze. Unauthorized packet sniffing violates organizational policies and applicable laws.
- **Localhost Binding**: The dashboard binds strictly to `127.0.0.1` by default and disables Streamlit telemetry (`gatherUsageStats = false`).
- **No External Transmission**: Captured packet metadata remains strictly in local memory and is never sent to external servers or APIs.
- **No Credential / Sensitive Payload Harvesting**: Raw packet payloads are discarded by default. The optional hex preview is strictly bounded and disabled by default.
- **Git Hygiene**: Virtual environments (`.venv/`), `.pcap`/`.pcapng` files, and `.csv` traffic exports are excluded via `.gitignore`.
