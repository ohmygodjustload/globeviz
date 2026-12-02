# GlobeViz - Real-Time 3D Network Traffic Visualizer

A real-time network telemetry dashboard that captures live IPv4/IPv6 packets, maps connections to local OS processes and geographic coordinates, and streams animated traffic arcs onto an interactive 3D WebGL globe.

## Architecture & Engineering Highlights
- **Fast-Path / Slow-Path Concurrency:** Separates packet sniffing (`Scapy` / `Npcap` on a dedicated daemon thread) from blocking enrichment (`ThreadPoolExecutor` for reverse DNS, GeoIP/ASN lookups, and SQLite persistence) using `threading.Lock` synchronization to prevent kernel packet drops.
- **Thread-to-Async Bridge:** Safely hands off enriched traffic events from OS worker threads into `FastAPI`'s single-threaded `asyncio` event loop (`call_soon_threadsafe`) for low-latency WebSocket broadcasting.
- **OS Socket-to-PID Attribution:** Periodically caches active TCP socket tables via `psutil` to attribute bandwidth bursts to local executables without per-packet syscall overhead.
- **Historical Replay & Anomaly Detection:** Logs aggregated traffic bursts to SQLite (`events.db`) for 60x time-lapse replay and flags never-before-seen ASNs/organizations after an initial learning window.

## Setup & Usage

1. **Install Npcap (Windows) or `libpcap` (Linux/macOS):**
   - Windows users must install [Npcap](https://npcap.com) with WinPcap API-compatible mode enabled.

2. **Download MaxMind GeoLite2 Databases:**
   - Place `GeoLite2-City.mmdb` (and optionally `GeoLite2-ASN.mmdb`) in the project root directory.

3. **Install Dependencies:**
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

4. **Run the Server (requires Administrator / `sudo` privileges for packet capture):**
   ```bash
   uvicorn server:app --host 127.0.0.1 --port 8000
   ```
   Open `http://127.0.0.1:8000` in your browser.