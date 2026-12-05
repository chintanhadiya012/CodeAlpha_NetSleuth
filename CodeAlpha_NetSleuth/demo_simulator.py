"""
demo_simulator.py — Cloud Demo Mode packet metadata simulator for NETSLEUTH.

Used ONLY when NETSLEUTH_DEMO_MODE is enabled (e.g., on Streamlit Community Cloud,
where raw socket / Npcap packet capture is unavailable). Never imports Scapy or Streamlit.
Generates strictly metadata-only records (no payloads) into a thread-safe queue.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import queue
import random
import threading
import time
from typing import Any

DEFAULT_DEMO_QUEUE_SIZE = 10_000


@dataclass(frozen=True)
class DemoNetworkInterface:
    """Represents a simulated network interface shown in Cloud Demo Mode."""

    name: str
    description: str
    device_name: str
    ip_address: str

    @property
    def display_label(self) -> str:
        ip_part = f" | {self.ip_address}" if self.ip_address else " | No IP"
        return f"{self.name} ({self.description}){ip_part}"


def demo_check_capture_environment() -> tuple[bool, str]:
    """Return environment readiness info for Cloud Demo Mode (no Scapy execution)."""
    return (
        True,
        "Cloud Demo Mode active (simulated metadata stream; real Scapy/Npcap packet capture is disabled).",
    )


def demo_list_network_interfaces() -> list[DemoNetworkInterface]:
    """Return simulated virtual adapters for Cloud Demo Mode."""
    return [
        DemoNetworkInterface(
            name="Virtual Wi-Fi (Demo)",
            description="Simulated Wireless Adapter — Cloud Demo Mode",
            device_name="demo_wlan0",
            ip_address="192.168.10.24",
        ),
        DemoNetworkInterface(
            name="Virtual Ethernet0 (Demo)",
            description="Simulated Wired Adapter — Cloud Demo Mode",
            device_name="demo_eth0",
            ip_address="10.0.2.15",
        ),
    ]


class DemoPacketSimulator:
    """
    Simulated background packet-metadata producer mirroring PacketSniffer's interface.
    """

    _FLOWS: tuple[tuple[str, str, str, int | str, int | str, tuple[int, int]], ...] = (
        ("192.168.10.24", "142.250.190.46", "TCP", 52410, 443, (128, 1460)),
        ("142.250.190.46", "192.168.10.24", "TCP", 443, 52410, (96, 1480)),
        ("192.168.10.24", "104.18.26.120", "TCP", 52488, 443, (84, 1320)),
        ("192.168.10.24", "8.8.8.8", "UDP", 58211, 53, (64, 148)),
        ("8.8.8.8", "192.168.10.24", "UDP", 53, 58211, (92, 320)),
        ("192.168.10.31", "224.0.0.251", "UDP", 5353, 5353, (74, 240)),
        ("192.168.10.24", "1.1.1.1", "ICMP", "-", "-", (60, 98)),
        ("192.168.10.1", "ff02::1", "Other", "-", "-", (64, 110)),
    )
    _WEIGHTS: tuple[float, ...] = (0.28, 0.22, 0.16, 0.12, 0.09, 0.05, 0.05, 0.03)

    def __init__(self, max_queue_size: int = DEFAULT_DEMO_QUEUE_SIZE, seed: int = 2026) -> None:
        self.packet_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue_size)
        self._rng = random.Random(seed)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._is_running = False
        self._dropped_packets = 0
        self._last_error: str | None = None
        self._active_interface: str | None = None
        self._started_at: datetime | None = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._is_running and self._thread is not None and self._thread.is_alive()

    @property
    def dropped_packets(self) -> int:
        with self._lock:
            return self._dropped_packets

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    @property
    def active_interface(self) -> str | None:
        with self._lock:
            return self._active_interface

    @property
    def started_at(self) -> datetime | None:
        with self._lock:
            return self._started_at

    def _build_record(self, epoch_float: float) -> dict[str, Any]:
        src, dst, proto, sp, dp, size_rng = self._rng.choices(self._FLOWS, weights=self._WEIGHTS, k=1)[0]
        if self._active_interface == "demo_eth0" and src == "192.168.10.24":
            src = "10.0.2.15"
        if self._active_interface == "demo_eth0" and dst == "192.168.10.24":
            dst = "10.0.2.15"
        return {
            "epoch_sec": int(epoch_float),
            "timestamp": datetime.fromtimestamp(epoch_float).strftime("%H:%M:%S.%f")[:-3],
            "src_ip": src,
            "dst_ip": dst,
            "protocol": proto,
            "src_port": sp,
            "dst_port": dp,
            "packet_size": self._rng.randint(size_rng[0], size_rng[1]),
        }

    def seed_initial_history(self, analyzer: Any, seconds: int = 18) -> None:
        """Populate initial simulated metadata on cloud startup so charts/tables are ready to explore."""
        now_sec = int(time.time())
        for offset in range(seconds, 0, -1):
            sec = now_sec - offset
            count = self._rng.randint(3, 8)
            for idx in range(count):
                rec = self._build_record(float(sec) + (idx / max(1, count)) * 0.85)
                analyzer.ingest_record(rec)

    def trigger_simulated_fanout_burst(self, port_count: int = 24) -> int:
        """Enqueue a controlled simulated multi-port fan-out burst for cloud demo testing."""
        now = time.time()
        pushed = 0
        for idx in range(port_count):
            rec = {
                "epoch_sec": int(now),
                "timestamp": datetime.fromtimestamp(now + idx * 0.005).strftime("%H:%M:%S.%f")[:-3],
                "src_ip": "192.168.10.77",
                "dst_ip": "192.168.10.10",
                "protocol": "TCP",
                "src_port": 49152 + idx,
                "dst_port": 20 + idx * 17,
                "packet_size": 64,
            }
            try:
                self.packet_queue.put_nowait(rec)
                pushed += 1
            except queue.Full:
                with self._lock:
                    self._dropped_packets += 1
        return pushed

    def clear_queue(self) -> None:
        while True:
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            now = time.time()
            burst_len = self._rng.randint(4, 12)
            for idx in range(burst_len):
                rec = self._build_record(now + idx * 0.01)
                try:
                    self.packet_queue.put_nowait(rec)
                except queue.Full:
                    with self._lock:
                        self._dropped_packets += 1
            self._stop_event.wait(0.8)

    def start(self, interface_device: str) -> tuple[bool, str]:
        with self._lock:
            if self._is_running and self._thread is not None and self._thread.is_alive():
                return True, f"Simulated capture already running on {self._active_interface}."

            self.clear_queue()
            self._dropped_packets = 0
            self._last_error = None
            self._active_interface = interface_device or "demo_wlan0"
            self._stop_event.clear()
            self._started_at = datetime.now()
            self._is_running = True

            thread = threading.Thread(
                target=self._run_loop,
                name="NetSleuthDemoSimulator",
                daemon=True,
            )
            self._thread = thread
            thread.start()

            label = next(
                (i.name for i in demo_list_network_interfaces() if i.device_name == self._active_interface),
                self._active_interface,
            )
            return True, f"Simulated traffic stream started on {label} (DEMO MODE – SIMULATED DATA)."

    def stop(self) -> tuple[bool, str]:
        with self._lock:
            thread = self._thread
            was_running = self._is_running
            self._stop_event.set()
            self._is_running = False
            self._thread = None

        if not was_running:
            return True, "Simulated capture is already stopped."
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.5)
        return True, "Simulated traffic stream stopped."
