# Advanced Packet Sniffer + ARP Spoofing Detector

A comprehensive network security tool that combines a **real-time Next.js web dashboard** (with WebSocket simulation) and a **raw Python-based Scapy packet capture CLI** to sniff network traffic and detect ARP Spoofing (ARP Poisoning) attacks.

---

## 🏗️ Project Architecture

The repository is structured into two main components:

1. **Web Dashboard Dashboard (`/src` & `/mini-services/sniffer-service`)**:
   - **Frontend**: A Next.js application styled with TailwindCSS and Shadcn UI. Features real-time packet streaming tables, interactive charts for protocol distribution, active binding tables, and a detailed security alert timeline.
   - **WebSocket Backend**: A Node/TypeScript service (`sniffer-service`) that simulates various network traffic scenarios (Normal traffic, ARP Poisoning Attacks, and Mixed traffic). It executes detection logic and streams packets/alerts/stats to the frontend via Socket.IO.
   - **Database**: Prisma ORM with SQLite for persistent application data.
2. **Python Command-Line Tool (`/download/packet_sniffer_arp_detector`)**:
   - Built on top of **Scapy** for capturing live raw network interface packets (requires root/administrator access).
   - Implements four real-time detection rules (Gratuitous ARP, binding mismatch, Ethernet vs. ARP MAC mismatch, etc.) and supports active verification (sending ARP pings to double-check attacks).
   - Exports captures to standard `.pcap` files (readable in Wireshark) and outputs live machine-readable JSON states.

---

## 🛠️ Technology Stack

- **Frontend**: React 19, Next.js 16 (Turbopack), TailwindCSS v4, Lucide React, Recharts, Shadcn/UI
- **Backend Service**: Bun, TypeScript, Socket.IO, Prisma (SQLite)
- **CLI Tool**: Python 3, Scapy, Colorama

---

## ⚡ Quick Start: Web Dashboard

The web dashboard is fully optimized for local development using **Bun** or **Node.js/npm**.

### 1. Prerequisites
Ensure you have **Node.js** and **Bun** (recommended) installed:
- Bun installation path on Windows is automatically referenced if installed in `%USERPROFILE%\.bun\bin`.

### 2. Install Dependencies
Run dependency installs in both the root folder (frontend) and the sniffer-service subdirectory:

```bash
# Install root (Next.js) dependencies
bun install

# Install WebSocket sniffer service dependencies
cd mini-services/sniffer-service
bun install
cd ../..
```

### 3. Initialize the Database
Ensure your SQLite database is in sync with the Prisma schema:

```bash
bun run db:push
```

### 4. Running the Project (Dev Mode)
To run the project locally, you need to spin up both the **Next.js Frontend** and the **WebSocket Service**:

#### Run the Sniffer Service (Port 3003)
```bash
cd mini-services/sniffer-service
bun run dev
```

#### Run the Next.js Dev Server (Port 3000)
Open a new terminal window or tab and run:
```bash
bun x next dev -p 3000
```

Open [http://localhost:3000](http://localhost:3000) in your web browser. The dashboard will automatically connect to the WebSocket simulation backend.

---

## 🐍 Quick Start: Python CLI Tool

The Python-based packet capture tool resides in `download/packet_sniffer_arp_detector`.

### 1. Installation
Install Scapy and other scripting dependencies (using a virtual environment is recommended):

```bash
cd download/packet_sniffer_arp_detector
pip install -r requirements.txt
```

### 2. Modes of Operation

- **Offline Demo Mode** (Requires no root/admin privileges):
  ```bash
  python main.py demo
  ```
- **List Interfaces**:
  ```bash
  python main.py list-ifaces
  ```
- **Live Detection** (Requires Administrator/Sudo privileges):
  ```bash
  # Run live sniffer and ARP detector on interface eth0 (or equivalent Windows interface)
  sudo python main.py detect -i eth0 --verify
  ```
- **Combined Mode** (Sniffs, runs detector, logs, saves to PCAP, and exports JSON states):
  ```bash
  sudo python main.py combined -i eth0 -o capture.pcap --json-state state.json
  ```

---

## 🛡️ ARP Spoofing Detection Logic

Both the Web Service simulation and Python Scapy backend implement the following network heuristics:

| Detection Rule | Severity | Trigger | What it catches |
| :--- | :--- | :--- | :--- |
| **`BINDING_CHANGED`** | **WARN / CRITICAL** | IP-to-MAC mapping changes | An IP that used to map to MAC address `A` now reports MAC address `B`. Escalated to CRITICAL if it is on a Whitelist. |
| **`ETHER_ARP_MAC_MISMATCH`** | **CRITICAL** | Layer 2 Header MAC vs. Layer 3 ARP payload mismatch | The Ethernet source MAC address doesn't match the ARP sender MAC. A classic sign of tool-based spoofing (e.g., Ettercap/Cain & Abel). |
| **`MAC_MANY_IPS`** | **CRITICAL** | 1 MAC answering for multiple IPs | A single MAC address responds to ARP queries for multiple IP addresses (often gateway impersonation). |
| **`GRATUITOUS_ARP`** | **WARN** | Unsolicited ARP responses | A MAC unsolicitedly broadcasts that it holds an IP address, which is commonly used to poison caches. |

---

## 📁 Repository Structure

```
├── .zscripts/           # Build and helper bash scripts
├── db/                  # SQLite local database folder
├── download/            # Distribution folder containing the Python CLI tool
│   └── packet_sniffer_arp_detector/
│       ├── arp_detector.py  # Detector heuristics
│       ├── sniffer.py       # Scapy sniffer logic
│       ├── main.py          # CLI Entrypoint
│       └── requirements.txt
├── mini-services/
│   └── sniffer-service/ # WebSocket simulation backend (Node/TypeScript)
├── prisma/              # Prisma configuration and database schemas
├── src/                 # Next.js 16 frontend app
│   ├── app/             # Page routing and layouts
│   ├── components/      # UI components (dashboard widgets, tables, etc.)
│   └── hooks/           # Custom React hooks (use-sniffer.ts)
├── package.json         # Root configurations
└── Caddyfile            # Reverse proxy configuration
```
