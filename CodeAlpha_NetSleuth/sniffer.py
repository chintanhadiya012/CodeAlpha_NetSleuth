"""
sniffer.py — Real-time packet capture engine for NETSLEUTH.

Captures network packet metadata using Scapy's AsyncSniffer and transfers
metadata records through a thread-safe queue to the Streamlit dashboard.
Strictly avoids capturing, inspecting, or storing packet payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import logging
import os
import platform
import queue
import threading
import time
from typing import Any

from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.all import AsyncSniffer, conf, get_if_list, get_working_ifaces

logger = logging.getLogger(__name__)

# Maximum items held in the thread-safe queue between capture and UI threads.
DEFAULT_QUEUE_SIZE = 10_000


@dataclass(frozen=True)
class NetworkInterface:
    """Represents a discoverable host network interface."""

    name: str
    description: str
    device_name: str
    ip_address: str

    @property
    def display_label(self) -> str:
        """Human-readable label shown in the dashboard selector."""
        ip_part = f" | {self.ip_address}" if self.ip_address else " | No IP"
        desc_part = f" ({self.description})" if self.description and self.description != self.name else ""
        return f"{self.name}{desc_part}{ip_part}"


def check_capture_environment() -> tuple[bool, str]:
    """
    Verify whether Scapy and Windows Npcap (or OS capture drivers) are ready.

    Returns:
        (is_ready, status_message)
    """
    system = platform.system()
    if system == "Windows":
        npcap_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
        if not os.path.isdir(npcap_dir) and not getattr(conf, "use_pcap", False):
            return (
                False,
                "Npcap does not appear to be installed. Install Npcap (https://npcap.com/) "
                "with 'WinPcap API-compatible Mode' enabled to capture live packets on Windows.",
            )
        if not getattr(conf, "use_pcap", False):
            return (
                False,
                "Scapy Layer-2 pcap backend is inactive. Ensure Npcap is installed and "
                "restart NetSleuth (run as Administrator if access is restricted).",
            )
        return True, "Npcap capture backend detected and ready."

    # Linux / macOS
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return (
            True,
            "Running without root privileges. If capture fails, run with sudo or grant cap_net_raw.",
        )
    return True, f"Capture backend ready on {system}."


def _interface_sort_key(iface: NetworkInterface) -> tuple[int, str]:
    """Prioritize interfaces with active non-APIPA IPv4 addresses, then Loopback, then others."""
    ip = iface.ip_address
    if ip and not ip.startswith("169.254.") and ip != "127.0.0.1":
        return (0, iface.name.lower())
    if ip == "127.0.0.1" or "loopback" in iface.name.lower():
        return (1, iface.name.lower())
    if ip:
        return (2, iface.name.lower())
    return (3, iface.name.lower())


def list_network_interfaces() -> list[NetworkInterface]:
    """
    Enumerate available network interfaces safely.

    Returns:
        Sorted list of NetworkInterface objects.
    """
    interfaces: list[NetworkInterface] = []
    seen_devices: set[str] = set()

    try:
        working = get_working_ifaces()
        for iface in working:
            device_name = getattr(iface, "network_name", None) or getattr(iface, "name", "")
            if not device_name or device_name in seen_devices:
                continue
            seen_devices.add(device_name)
            interfaces.append(
                NetworkInterface(
                    name=str(getattr(iface, "name", device_name)),
                    description=str(getattr(iface, "description", "") or ""),
                    device_name=str(device_name),
                    ip_address=str(getattr(iface, "ip", "") or ""),
                )
            )
    except Exception as exc:
        logger.warning("get_working_ifaces failed, falling back to get_if_list: %s", exc)

    if not interfaces:
        try:
            for dev in get_if_list():
                if dev in seen_devices:
                    continue
                seen_devices.add(dev)
                interfaces.append(
                    NetworkInterface(
                        name=str(dev),
                        description="",
                        device_name=str(dev),
                        ip_address="",
                    )
                )
        except Exception as exc:
            logger.error("Failed to list network interfaces: %s", exc)

    interfaces.sort(key=_interface_sort_key)
    return interfaces


def validate_interface(device_name: str) -> tuple[bool, str]:
    """
    Confirm that the selected interface exists and is available for capture.

    Args:
        device_name: Scapy device identifier (e.g., '\\Device\\NPF_{...}' or 'eth0').

    Returns:
        (is_valid, error_or_ok_message)
    """
    if not device_name:
        return False, "No network interface was selected."

    available = list_network_interfaces()
    if not available:
        return (
            False,
            "No network interfaces were detected. Verify your network adapters and Npcap installation.",
        )

    valid_devices = {iface.device_name for iface in available}
    valid_names = {iface.name for iface in available}
    if device_name not in valid_devices and device_name not in valid_names:
        return (
            False,
            f"Selected interface '{device_name}' is unavailable or disconnected. "
            "Refresh interfaces and choose an active adapter.",
        )

    return True, "Interface verified."


def resolve_interface_label(device_name: str) -> str:
    """Resolve a Scapy device identifier to a human-friendly adapter name for notifications."""
    if not device_name:
        return "selected interface"
    try:
        for iface in list_network_interfaces():
            if iface.device_name == device_name or iface.name == device_name:
                return f"{iface.name} ({iface.ip_address})" if iface.ip_address else iface.name
    except Exception:
        pass
    return device_name


def extract_packet_metadata(packet: Any) -> dict[str, Any]:
    """
    Extract header metadata only from a Scapy packet.

    PRIVACY GUARANTEE:
        Never reads, stores, logs, or exports Raw payloads, application bodies,
        credentials, or user data. Only L2 size, L3 addresses, and L4 protocol/ports
        are inspected.

    Args:
        packet: Scapy Packet instance.

    Returns:
        Dictionary containing sanitized packet metadata.
    """
    epoch_now = float(getattr(packet, "time", time.time()))
    timestamp_str = datetime.fromtimestamp(epoch_now).strftime("%H:%M:%S.%f")[:-3]

    src_ip = "N/A"
    dst_ip = "N/A"
    protocol = "Other"
    src_port: int | str = "-"
    dst_port: int | str = "-"

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif packet.haslayer(IPv6):
        ipv6_layer = packet[IPv6]
        src_ip = str(ipv6_layer.src)
        dst_ip = str(ipv6_layer.dst)
    elif packet.haslayer(ARP):
        arp_layer = packet[ARP]
        src_ip = str(arp_layer.psrc)
        dst_ip = str(arp_layer.pdst)
    elif packet.haslayer(Ether):
        eth_layer = packet[Ether]
        src_ip = str(eth_layer.src)
        dst_ip = str(eth_layer.dst)

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        protocol = "TCP"
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        protocol = "UDP"
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
    elif (
        packet.haslayer(ICMP)
        or packet.haslayer(ICMPv6EchoRequest)
        or packet.haslayer(ICMPv6EchoReply)
        or (packet.haslayer(IPv6) and getattr(packet[IPv6], "nh", None) == 58)
    ):
        protocol = "ICMP"

    try:
        packet_size = int(len(packet))
    except Exception:
        packet_size = 0

    return {
        "epoch_sec": int(epoch_now),
        "timestamp": timestamp_str,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "packet_size": packet_size,
    }


def _format_capture_error(exc: Exception, interface_device: str) -> str:
    """Translate low-level Scapy/OS exceptions into clear user-facing guidance."""
    msg = str(exc)
    lowered = msg.lower()
    friendly_name = resolve_interface_label(interface_device)

    if isinstance(exc, PermissionError) or "access is denied" in lowered or "permission" in lowered:
        return (
            "Permission denied while opening packet capture. On Windows, ensure Npcap is installed "
            "and run your terminal/Streamlit process as Administrator if Npcap is restricted to admins."
        )
    if "npcap" in lowered or "winpcap" in lowered or "pcap" in lowered:
        return (
            f"Packet capture driver error ({msg}). Verify Npcap is installed and its service is running."
        )
    if "no such device" in lowered or "not found" in lowered or "cannot open" in lowered:
        return (
            f"Interface '{friendly_name}' could not be opened ({msg}). "
            "It may have been disconnected or disabled."
        )
    return f"Unable to start packet capture on '{friendly_name}': {msg}"


class PacketSniffer:
    """
    Thread-safe background packet capture controller powered by Scapy AsyncSniffer.

    This class never touches Streamlit UI APIs; all captured packet metadata is
    pushed onto a bounded `queue.Queue` for consumption by the UI thread.
    """

    def __init__(self, max_queue_size: int = DEFAULT_QUEUE_SIZE) -> None:
        self.packet_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue_size)
        self._sniffer: AsyncSniffer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._is_running = False
        self._dropped_packets = 0
        self._last_error: str | None = None
        self._active_interface: str | None = None
        self._started_at: datetime | None = None

    @property
    def is_running(self) -> bool:
        """Whether the background AsyncSniffer is currently active."""
        with self._lock:
            if not self._is_running or self._sniffer is None:
                return False
            running = bool(getattr(self._sniffer, "running", False))
            if not running:
                exc = getattr(self._sniffer, "exception", None)
                friendly_iface = resolve_interface_label(self._active_interface or "")
                if isinstance(exc, Exception):
                    self._last_error = _format_capture_error(exc, self._active_interface or "unknown")
                elif not self._last_error:
                    self._last_error = (
                        f"Packet capture stopped unexpectedly on '{friendly_iface}'. "
                        "Verify the adapter is connected and Npcap is running."
                    )
                self._is_running = False
                self._sniffer = None
                self._thread = None
            return running

    @property
    def dropped_packets(self) -> int:
        """Number of metadata items dropped because the UI queue was temporarily full."""
        with self._lock:
            return self._dropped_packets

    @property
    def last_error(self) -> str | None:
        """Most recent capture error message, if any."""
        with self._lock:
            return self._last_error

    @property
    def active_interface(self) -> str | None:
        """Interface currently (or most recently) monitored."""
        with self._lock:
            return self._active_interface

    @property
    def started_at(self) -> datetime | None:
        """Timestamp when the current/last capture session started."""
        with self._lock:
            return self._started_at

    def _on_packet(self, packet: Any) -> None:
        """
        Scapy callback executed in the background sniffer thread.
        Must remain fast, non-blocking, and completely independent of Streamlit.
        """
        try:
            metadata = extract_packet_metadata(packet)
            self.packet_queue.put_nowait(metadata)
        except queue.Full:
            with self._lock:
                self._dropped_packets += 1
        except Exception as exc:
            logger.debug("Packet metadata extraction skipped a malformed frame: %s", exc)

    def clear_queue(self) -> None:
        """Drain any stale metadata items from the queue."""
        while True:
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break

    def start(self, interface_device: str) -> tuple[bool, str]:
        """
        Validate the environment and interface, then start background packet capture.

        Args:
            interface_device: Network interface identifier to capture from.

        Returns:
            (success, message)
        """
        env_ok, env_msg = check_capture_environment()
        if not env_ok:
            with self._lock:
                self._last_error = env_msg
            return False, env_msg

        iface_ok, iface_msg = validate_interface(interface_device)
        if not iface_ok:
            with self._lock:
                self._last_error = iface_msg
            return False, iface_msg

        with self._lock:
            friendly_name = resolve_interface_label(interface_device)
            if self._is_running and self._sniffer is not None and getattr(self._sniffer, "running", False):
                active_friendly = resolve_interface_label(self._active_interface or interface_device)
                return True, f"Monitoring is already active on {active_friendly}."

            # Prevent launching a duplicate thread if a previous sniffer thread is still winding down
            if self._thread is not None and self._thread.is_alive():
                self._thread.join(timeout=1.0)
                if self._thread.is_alive():
                    msg = "Previous capture thread is still stopping. Please retry in a moment."
                    self._last_error = msg
                    return False, msg

            self.clear_queue()
            self._dropped_packets = 0
            self._last_error = None
            self._active_interface = interface_device

            sniffer = AsyncSniffer(
                iface=interface_device,
                prn=self._on_packet,
                store=False,
            )

            try:
                sniffer.start()
                # Brief wait to confirm the capture thread initialized without immediate socket failure
                deadline = time.monotonic() + 1.5
                while not getattr(sniffer, "running", False) and time.monotonic() < deadline:
                    thread = getattr(sniffer, "thread", None)
                    if thread is not None and not thread.is_alive():
                        break
                    time.sleep(0.05)

                if not getattr(sniffer, "running", False):
                    exc = getattr(sniffer, "exception", None)
                    raise exc if isinstance(exc, Exception) else RuntimeError(
                        "Capture thread exited unexpectedly before starting."
                    )

                self._sniffer = sniffer
                self._thread = getattr(sniffer, "thread", None)
                self._is_running = True
                self._started_at = datetime.now()
                return True, f"Live capture started on {friendly_name}."

            except (PermissionError, OSError, Scapy_Exception, RuntimeError, Exception) as exc:
                # Ensure any partially started AsyncSniffer thread is cleaned up
                try:
                    if getattr(sniffer, "running", False):
                        sniffer.stop()
                    thread = getattr(sniffer, "thread", None)
                    if thread is not None and thread.is_alive():
                        thread.join(timeout=1.0)
                except Exception:
                    pass
                friendly_msg = _format_capture_error(exc, interface_device)
                self._last_error = friendly_msg
                self._sniffer = None
                self._thread = None
                self._is_running = False
                return False, friendly_msg

    def stop(self) -> tuple[bool, str]:
        """
        Stop the background AsyncSniffer cleanly and wait briefly for thread termination.

        Returns:
            (stopped_cleanly, status_message)
        """
        with self._lock:
            sniffer = self._sniffer
            thread = self._thread or (getattr(sniffer, "thread", None) if sniffer is not None else None)
            was_running = self._is_running
            self._sniffer = None
            self._thread = None
            self._is_running = False

        if not was_running or sniffer is None:
            if thread is not None and thread.is_alive():
                thread.join(timeout=1.5)
            return True, "Monitoring is already stopped."

        try:
            if getattr(sniffer, "running", False):
                sniffer.stop()
            if thread is not None and thread.is_alive():
                thread.join(timeout=2.0)
            return True, "Live packet capture stopped."
        except Scapy_Exception as exc:
            # AsyncSniffer can raise Scapy_Exception("Not running") if it stopped just before stop()
            if "not running" in str(exc).lower():
                if thread is not None and thread.is_alive():
                    thread.join(timeout=1.0)
                return True, "Live packet capture stopped."
            msg = f"Error while stopping sniffer: {exc}"
            with self._lock:
                self._last_error = msg
            return False, msg
        except Exception as exc:
            msg = f"Unexpected error while stopping sniffer: {exc}"
            with self._lock:
                self._last_error = msg
            return False, msg

