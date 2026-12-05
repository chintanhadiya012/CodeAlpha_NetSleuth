# NETSLEUTH — Live Network Traffic Analyzer

**CodeAlpha Cybersecurity Internship Project**  
A real-time SOC-style network traffic metadata monitor built with **Python**, **Scapy**, **Streamlit**, **Plotly**, and **Pandas**.

---

## 1. Execution Modes

NetSleuth supports two cleanly separated operating modes controlled by the `NETSLEUTH_DEMO_MODE` environment variable (or Streamlit Secrets):

| Mode | Configuration | Data Source | Scapy Usage |
| :--- | :--- | :--- | :--- |
| **Local Live Mode** (default) | `NETSLEUTH_DEMO_MODE` unset or `false` | **Real live network packets** from host adapters via Scapy `AsyncSniffer` + Npcap/libpcap | Active |
| **Cloud Demo Mode** | `NETSLEUTH_DEMO_MODE=true` | **Simulated packet metadata** (`demo_simulator.py`) with a visible **`DEMO MODE – SIMULATED DATA`** banner | Not imported or executed |

> **Important:** Cloud hosting platforms (including Streamlit Community Cloud) do not allow raw socket or promiscuous packet capture on host network interfaces. Cloud Demo Mode uses simulated metadata to demonstrate the SOC dashboard, charts, Packet Explorer, CSV/Markdown exports, and anomaly investigation panels.

---

## 2. Key Features

- **Live Packet Capture (`sniffer.py`, Local Mode)**
  - Uses Scapy's `AsyncSniffer` (`store=False`) in a dedicated background thread with a bounded `queue.Queue`.
  - **Strict Metadata-Only Privacy:** Inspects Layer 2 size, Layer 3 addresses, and Layer 4 protocol/ports only. Never captures, stores, logs, or exports payloads or credentials.
- **Cloud Demo Simulator (`demo_simulator.py`, Demo Mode)**
  - Mirrors the capture queue interface using simulated TCP/UDP/ICMP/Other metadata when `NETSLEUTH_DEMO_MODE=true`, without importing `scapy`.
- **Enterprise SOC Dashboard (`app.py`)**
  - 7-page navigation: `Dashboard`, `Live Monitoring`, `Packet Explorer`, `Traffic Analytics`, `Reports & Exports`, `Settings`, `About Project`.
  - Real-time Plotly charts (`PPS`, `Bandwidth KB/s`, `Protocol Distribution`, `TCP vs UDP Comparison`), Top Source/Destination IP tables, and paginated `Packet Explorer` with protocol/IP/keyword filters.
- **Explainable Anomaly Investigation Panel (`analyzer.py`)**
  - Configurable `Low` / `Medium` / `High` heuristic thresholds for `High Packet Rate Burst`, `Bandwidth Throughput Spike`, `Multi-Port Fan-Out Heuristic` (windowed), and `ICMP Rate Surge`.
  - Deduplicated investigation cards with source IP, destination IPs, ports, unique port count, detection time, evidence, explanation, recommended triage steps, and expandable `Evidence Details`.
  - Never automatically classifies activity as malicious (`Potentially suspicious activity — heuristic alerts do not confirm an attack`).
- **CSV & Session Report Exports**
  - Exports metadata-only CSV files (`captures/`) and Markdown session summary reports (`reports/`).

---

## 3. Project Structure

```text
CodeAlpha_NetSleuth/
├── .streamlit/
│   └── config.toml          # Dark SOC theme configuration
├── captures/                # Exported metadata-only CSV files
├── reports/                 # Generated Markdown session summary reports
├── tests/
│   └── test_netsleuth.py    # Automated QA, capture, UI, security & demo-mode tests
├── analyzer.py              # Bounded buffer, metrics, anomaly rules, CSV & report export
├── app.py                   # Main Streamlit entry point (local & cloud demo modes)
├── demo_simulator.py        # Simulated metadata engine for Cloud Demo Mode (zero Scapy)
├── sniffer.py               # Local Scapy AsyncSniffer capture engine
├── requirements.txt         # Python dependencies
├── .gitignore               # Git ignore rules
└── README.md                # Local & Streamlit Community Cloud documentation
```

---

## 4. Local Installation & Usage (Real Packet Capture)

### Windows Prerequisite: Npcap
1. Download and install **Npcap** from <https://npcap.com/>.
2. Keep **"Install Npcap in WinPcap API-compatible Mode"** enabled.
3. If your Npcap installation restricts capture to administrators, open PowerShell as **Administrator**.

### Run Locally
```powershell
cd CodeAlpha_NetSleuth
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

*(On Windows with the Python launcher, you can also run `py -m pip install -r requirements.txt` and `py -m streamlit run app.py`.)*

### Test Cloud Demo Mode Locally
```powershell
$env:NETSLEUTH_DEMO_MODE = "true"
py -m streamlit run app.py
```

---

## 5. Deploying to Streamlit Community Cloud

1. Push the `CodeAlpha_NetSleuth` repository to GitHub (ensure `.gitignore` is committed so local `.csv`/`.md` exports and caches are excluded).
2. Sign in to **Streamlit Community Cloud** (<https://share.streamlit.io/>) and click **New app**.
3. Select your GitHub repository and branch, and set **Main file path** to:
   ```text
   app.py
   ```
   *(If `CodeAlpha_NetSleuth` is a subfolder inside a larger repository, set Main file path to `CodeAlpha_NetSleuth/app.py`.)*
4. Open **Advanced settings → Secrets** and add:
   ```toml
   NETSLEUTH_DEMO_MODE = "true"
   ```
5. Click **Deploy**. The cloud app will boot in **Cloud Demo Mode** with the **`DEMO MODE – SIMULATED DATA`** banner, simulated traffic controls, charts, Packet Explorer filters, CSV/Markdown exports, and an optional **Simulate Fan-Out Event** button in the sidebar.

---

## 6. Running Automated Tests

```powershell
py -m pytest tests/test_netsleuth.py -v
```
