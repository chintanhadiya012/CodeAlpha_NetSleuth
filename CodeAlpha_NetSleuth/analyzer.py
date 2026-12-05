"""
analyzer.py — Traffic analysis, bounded buffering, anomaly heuristics, filtering, and reporting for NETSLEUTH.

Consumes sanitized packet metadata records from the sniffer's thread-safe queue,
maintains bounded in-memory buffers, computes live SOC metrics, bandwidth & PPS
series, explainable traffic anomaly rules, and metadata-only CSV / Markdown reports.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
import math
from pathlib import Path
import queue
import time
from typing import Any

import pandas as pd

PROTOCOL_CATEGORIES = ("TCP", "UDP", "ICMP", "Other")

TABLE_COLUMNS = [
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packet Size (Bytes)",
]

DEFAULT_BUFFER_SIZE = 5_000
DEFAULT_TIMELINE_SECONDS = 180


@dataclass(frozen=True)
class AnomalyThresholds:
    """Transparent, configurable thresholds for explainable traffic anomaly rules."""

    elevated_pps: int = 150
    high_pps: int = 400
    elevated_kbps: float = 512.0
    high_kbps: float = 2048.0
    port_fanout_threshold: int = 20
    fanout_window_seconds: int = 60
    icmp_pps_threshold: int = 40


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a human-readable string (B, KB, MB, GB)."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(size):,} B"
            return f"{size:,.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes:,} B"


def _empty_packet_dataframe() -> pd.DataFrame:
    """Return an empty DataFrame with the canonical packet metadata schema."""
    return pd.DataFrame(columns=TABLE_COLUMNS)


class PacketAnalyzer:
    """
    Bounded-memory traffic analyzer for packet metadata records.

    Stores recent packets in a fixed-capacity `deque` so memory usage remains
    capped even during extended capture sessions, while keeping accurate
    cumulative protocol and byte counters for the active session.
    """

    def __init__(
        self,
        max_buffer_size: int = DEFAULT_BUFFER_SIZE,
        max_timeline_seconds: int = DEFAULT_TIMELINE_SECONDS,
    ) -> None:
        self.max_buffer_size = max(100, int(max_buffer_size))
        self.max_timeline_seconds = max(30, int(max_timeline_seconds))

        self._buffer: deque[dict[str, Any]] = deque(maxlen=self.max_buffer_size)
        self._per_second: dict[int, dict[str, int]] = {}

        # Cumulative session metrics
        self.total_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.icmp_packets = 0
        self.other_packets = 0
        self.total_bytes = 0
        self.tcp_bytes = 0
        self.udp_bytes = 0
        self.icmp_bytes = 0
        self.other_bytes = 0

        self.session_start: datetime | None = None
        self.last_packet_time: datetime | None = None

        # Versioned caches to avoid redundant O(N) scans across 1-second UI updates
        self._version: int = 0
        self._cached_df: dict[bool, tuple[int, pd.DataFrame]] = {}
        self._cached_top_talkers: dict[int, tuple[int, tuple[pd.DataFrame, pd.DataFrame]]] = {}
        self._cached_anomalies: tuple[tuple[int, AnomalyThresholds, int], dict[str, Any]] | None = None
        self._cached_timeline: tuple[tuple[int, int, int], pd.DataFrame] | None = None
        self._alert_first_seen: dict[tuple[str, str], str] = {}

    def reset(self) -> None:
        """Clear all buffered records and session counters."""
        self._buffer.clear()
        self._per_second.clear()
        self.total_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.icmp_packets = 0
        self.other_packets = 0
        self.total_bytes = 0
        self.tcp_bytes = 0
        self.udp_bytes = 0
        self.icmp_bytes = 0
        self.other_bytes = 0
        self.session_start = None
        self.last_packet_time = None
        self._version += 1
        self._cached_df.clear()
        self._cached_top_talkers.clear()
        self._cached_anomalies = None
        self._cached_timeline = None
        self._alert_first_seen.clear()

    def ingest_record(self, record: dict[str, Any]) -> None:
        """
        Ingest a single sanitized metadata record into the bounded buffer and counters.

        Args:
            record: Dict produced by `sniffer.extract_packet_metadata`.
        """
        proto = str(record.get("protocol", "Other"))
        if proto not in PROTOCOL_CATEGORIES:
            proto = "Other"

        size = int(record.get("packet_size", 0) or 0)
        epoch_sec = int(record.get("epoch_sec", int(time.time())))

        sanitized = {
            "epoch_sec": epoch_sec,
            "Timestamp": str(record.get("timestamp", "")),
            "Source IP": str(record.get("src_ip", "N/A")),
            "Destination IP": str(record.get("dst_ip", "N/A")),
            "Protocol": proto,
            "Source Port": str(record.get("src_port", "-")),
            "Destination Port": str(record.get("dst_port", "-")),
            "Packet Size (Bytes)": size,
        }

        self._buffer.append(sanitized)

        now = datetime.now()
        if self.session_start is None:
            self.session_start = now
        self.last_packet_time = now

        # Update cumulative counters
        self.total_packets += 1
        self.total_bytes += size
        if proto == "TCP":
            self.tcp_packets += 1
            self.tcp_bytes += size
        elif proto == "UDP":
            self.udp_packets += 1
            self.udp_bytes += size
        elif proto == "ICMP":
            self.icmp_packets += 1
            self.icmp_bytes += size
        else:
            self.other_packets += 1
            self.other_bytes += size

        # Update bounded per-second timeline bucket
        bucket = self._per_second.setdefault(
            epoch_sec,
            {"Total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0, "Bytes": 0},
        )
        bucket["Total"] += 1
        bucket[proto] += 1
        bucket["Bytes"] += size

        self._prune_timeline()
        self._version += 1

    def _prune_timeline(self) -> None:
        """Keep per-second timeline strictly bounded to `max_timeline_seconds`."""
        if not self._per_second:
            return
        latest_sec = max(self._per_second.keys())
        cutoff = latest_sec - self.max_timeline_seconds + 1
        stale_keys = [sec for sec in self._per_second if sec < cutoff]
        for sec in stale_keys:
            del self._per_second[sec]

        if len(self._per_second) > self.max_timeline_seconds:
            overflow = len(self._per_second) - self.max_timeline_seconds
            for sec in sorted(self._per_second.keys())[:overflow]:
                del self._per_second[sec]

    def drain_queue(self, packet_queue: queue.Queue[dict[str, Any]], max_batch: int = 5_000) -> int:
        """
        Drain up to `max_batch` metadata items from the thread-safe capture queue.

        Returns:
            Number of packet records ingested during this drain call.
        """
        count = 0
        while count < max_batch:
            try:
                record = packet_queue.get_nowait()
            except queue.Empty:
                break
            self.ingest_record(record)
            count += 1
        return count

    def get_metrics(self, is_capturing: bool = False) -> dict[str, Any]:
        """Return current session KPI and throughput metrics."""
        current_pps = 0
        current_bps = 0
        peak_pps = 0
        peak_bps = 0

        if self._per_second:
            ref_sec = int(time.time()) if is_capturing else max(self._per_second.keys())
            active_bucket = self._per_second.get(ref_sec) or self._per_second.get(ref_sec - 1)
            if active_bucket is not None:
                current_pps = active_bucket["Total"]
                current_bps = active_bucket["Bytes"]

            peak_pps = max(b["Total"] for b in self._per_second.values())
            peak_bps = max(b["Bytes"] for b in self._per_second.values())

        avg_packet_size = (
            round(self.total_bytes / self.total_packets, 1) if self.total_packets > 0 else 0.0
        )

        return {
            "total_packets": self.total_packets,
            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "icmp_packets": self.icmp_packets,
            "other_packets": self.other_packets,
            "total_bytes": self.total_bytes,
            "tcp_bytes": self.tcp_bytes,
            "udp_bytes": self.udp_bytes,
            "icmp_bytes": self.icmp_bytes,
            "other_bytes": self.other_bytes,
            "current_pps": current_pps,
            "peak_pps": peak_pps,
            "current_kbps": round(current_bps / 1024.0, 2),
            "peak_kbps": round(peak_bps / 1024.0, 2),
            "avg_packet_size": avg_packet_size,
            "buffered_packets": len(self._buffer),
            "max_buffer_size": self.max_buffer_size,
        }

    def get_recent_records(self, limit: int = 7) -> list[dict[str, Any]]:
        """Return up to `limit` most recent metadata records in O(limit) without building a full DataFrame."""
        if not self._buffer or limit <= 0:
            return []
        buf_len = len(self._buffer)
        start = max(0, buf_len - limit)
        # Convert only the tail slice and reverse for newest-first display
        tail = [self._buffer[idx] for idx in range(buf_len - 1, start - 1, -1)]
        return tail

    def get_dataframe(self, newest_first: bool = True) -> pd.DataFrame:
        """
        Build a Pandas DataFrame from the bounded packet metadata buffer.
        Results are cached by buffer version to prevent redundant rebuilds.

        Args:
            newest_first: If True, orders rows with most recent packets at the top.
        """
        if not self._buffer:
            return _empty_packet_dataframe()

        cached = self._cached_df.get(newest_first)
        if cached is not None and cached[0] == self._version:
            return cached[1]

        records = list(self._buffer)
        if newest_first:
            records.reverse()

        df = pd.DataFrame(records, columns=TABLE_COLUMNS)
        self._cached_df[newest_first] = (self._version, df)
        return df

    def get_protocol_distribution(self) -> pd.DataFrame:
        """Return protocol counts, share %, data volume, and average packet size."""
        total = self.total_packets
        raw_rows = [
            ("TCP", self.tcp_packets, self.tcp_bytes),
            ("UDP", self.udp_packets, self.udp_bytes),
            ("ICMP", self.icmp_packets, self.icmp_bytes),
            ("Other", self.other_packets, self.other_bytes),
        ]
        rows = []
        for proto, count, num_bytes in raw_rows:
            share = round((count / total) * 100.0, 1) if total > 0 else 0.0
            avg_sz = round(num_bytes / count, 1) if count > 0 else 0.0
            rows.append(
                {
                    "Protocol": proto,
                    "Packets": count,
                    "Share (%)": share,
                    "Bytes": num_bytes,
                    "Volume": format_bytes(num_bytes),
                    "Avg Size (B)": avg_sz,
                }
            )
        return pd.DataFrame(rows)

    def get_tcp_udp_comparison(self) -> pd.DataFrame:
        """Return side-by-side TCP vs UDP packet and byte metrics."""
        return pd.DataFrame(
            [
                {"Protocol": "TCP", "Packets": self.tcp_packets, "Total Bytes": self.tcp_bytes},
                {"Protocol": "UDP", "Packets": self.udp_packets, "Total Bytes": self.udp_bytes},
            ]
        )

    def get_pps_timeline(self, is_capturing: bool = False, window_seconds: int = 60) -> pd.DataFrame:
        """
        Return continuous 1-second resolution packet-rate and bandwidth timeline DataFrame.
        Quiet seconds within the active window are zero-filled for smooth live charts.
        """
        columns = [
            "Time",
            "Total PPS",
            "TCP PPS",
            "UDP PPS",
            "ICMP PPS",
            "Other PPS",
            "Bytes/sec",
            "KB/s",
        ]
        if not self._per_second:
            return pd.DataFrame(columns=columns)

        latest_data_sec = max(self._per_second.keys())
        end_sec = max(latest_data_sec, int(time.time())) if is_capturing else latest_data_sec
        cache_key = (self._version, end_sec, window_seconds)
        if self._cached_timeline is not None and self._cached_timeline[0] == cache_key:
            return self._cached_timeline[1]

        earliest_data_sec = min(self._per_second.keys())
        start_sec = max(earliest_data_sec, end_sec - window_seconds + 1)

        rows = []
        for sec in range(start_sec, end_sec + 1):
            bucket = self._per_second.get(sec)
            label = datetime.fromtimestamp(sec).strftime("%H:%M:%S")
            if bucket is None:
                rows.append(
                    {
                        "Time": label,
                        "Total PPS": 0,
                        "TCP PPS": 0,
                        "UDP PPS": 0,
                        "ICMP PPS": 0,
                        "Other PPS": 0,
                        "Bytes/sec": 0,
                        "KB/s": 0.0,
                    }
                )
            else:
                rows.append(
                    {
                        "Time": label,
                        "Total PPS": bucket["Total"],
                        "TCP PPS": bucket["TCP"],
                        "UDP PPS": bucket["UDP"],
                        "ICMP PPS": bucket["ICMP"],
                        "Other PPS": bucket["Other"],
                        "Bytes/sec": bucket["Bytes"],
                        "KB/s": round(bucket["Bytes"] / 1024.0, 2),
                    }
                )
        timeline_df = pd.DataFrame(rows, columns=columns)
        self._cached_timeline = (cache_key, timeline_df)
        return timeline_df

    def get_top_talkers(self, limit: int = 8) -> tuple[pd.DataFrame, pd.DataFrame]:
        """
        Compute top source and destination IPs from the bounded buffer,
        including packet count, data volume, and share percentage.
        Cached per buffer version to avoid redundant full-buffer scans.
        """
        src_cols = ["Source IP", "Packets", "Bytes", "Volume", "Share (%)"]
        dst_cols = ["Destination IP", "Packets", "Bytes", "Volume", "Share (%)"]
        if not self._buffer:
            return pd.DataFrame(columns=src_cols), pd.DataFrame(columns=dst_cols)

        cached = self._cached_top_talkers.get(limit)
        if cached is not None and cached[0] == self._version:
            return cached[1]

        src_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        dst_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        valid_src_total = 0
        valid_dst_total = 0

        for row in self._buffer:
            size = int(row["Packet Size (Bytes)"])
            src_ip = row["Source IP"]
            dst_ip = row["Destination IP"]
            if src_ip != "N/A":
                src_stats[src_ip][0] += 1
                src_stats[src_ip][1] += size
                valid_src_total += 1
            if dst_ip != "N/A":
                dst_stats[dst_ip][0] += 1
                dst_stats[dst_ip][1] += size
                valid_dst_total += 1

        top_src_items = sorted(src_stats.items(), key=lambda kv: kv[1][0], reverse=True)[:limit]
        top_dst_items = sorted(dst_stats.items(), key=lambda kv: kv[1][0], reverse=True)[:limit]

        src_rows = [
            {
                "Source IP": ip,
                "Packets": counts[0],
                "Bytes": counts[1],
                "Volume": format_bytes(counts[1]),
                "Share (%)": round((counts[0] / valid_src_total) * 100.0, 1) if valid_src_total else 0.0,
            }
            for ip, counts in top_src_items
        ]
        dst_rows = [
            {
                "Destination IP": ip,
                "Packets": counts[0],
                "Bytes": counts[1],
                "Volume": format_bytes(counts[1]),
                "Share (%)": round((counts[0] / valid_dst_total) * 100.0, 1) if valid_dst_total else 0.0,
            }
            for ip, counts in top_dst_items
        ]
        result = (pd.DataFrame(src_rows, columns=src_cols), pd.DataFrame(dst_rows, columns=dst_cols))
        self._cached_top_talkers[limit] = (self._version, result)
        return result

    def evaluate_traffic_anomalies(
        self,
        thresholds: AnomalyThresholds | None = None,
        is_capturing: bool = False,
    ) -> dict[str, Any]:
        """
        Evaluate transparent, explainable metadata heuristics for unusual traffic.

        Never labels normal traffic as malicious without observable quantitative evidence.
        Every rule reports exact observed metrics, configured thresholds, and plain-English
        reasoning. Cached per buffer version and threshold configuration.
        """
        cfg = thresholds or AnomalyThresholds()
        ref_sec = int(time.time()) if is_capturing else -1
        cache_key = (self._version, cfg, ref_sec)
        if self._cached_anomalies is not None and self._cached_anomalies[0] == cache_key:
            return self._cached_anomalies[1]

        metrics = self.get_metrics(is_capturing=is_capturing)

        if self.total_packets == 0:
            rules = [
                {
                    "Rule": "High Packet Rate Burst",
                    "Severity": "Normal",
                    "Observed": "0 pkt/s",
                    "Threshold": f">= {cfg.elevated_pps} pkt/s",
                    "Evidence": "No traffic captured yet.",
                    "Explanation": "Flags sudden spikes in packets per second above baseline thresholds.",
                },
                {
                    "Rule": "Bandwidth Throughput Spike",
                    "Severity": "Normal",
                    "Observed": "0.00 KB/s",
                    "Threshold": f">= {cfg.elevated_kbps:.0f} KB/s",
                    "Evidence": "No traffic captured yet.",
                    "Explanation": "Flags unusually high sustained bytes/sec throughput.",
                },
                {
                    "Rule": "Multi-Port Fan-Out Heuristic",
                    "Severity": "Normal",
                    "Observed": "0 unique ports",
                    "Threshold": f">= {cfg.port_fanout_threshold} ports / {cfg.fanout_window_seconds}s",
                    "Evidence": "No traffic captured yet.",
                    "Explanation": "Detects a single source contacting multiple unique destination ports within a configurable window.",
                },
                {
                    "Rule": "ICMP Rate Surge",
                    "Severity": "Normal",
                    "Observed": "0 ICMP pkt/s",
                    "Threshold": f">= {cfg.icmp_pps_threshold} ICMP pkt/s",
                    "Evidence": "No traffic captured yet.",
                    "Explanation": "Flags unusually rapid ICMP bursts compared to normal diagnostics.",
                },
            ]
            return {
                "overall_status": "Normal",
                "triggered_count": 0,
                "total_rules": len(rules),
                "summary": "Awaiting captured traffic. 0 of 4 heuristic rules triggered.",
                "rules": rules,
                "alerts": [],
            }

        severity_rank = {"Normal": 0, "Informational": 1, "Low": 2, "Medium": 3, "High": 4}
        now_dt = datetime.now()
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        alerts_by_key: dict[tuple[str, str], dict[str, Any]] = {}

        def _register_alert(
            rule_id: str,
            source_ip: str,
            alert_name: str,
            triggered_rule: str,
            destination_ips: list[str],
            destination_ports: list[str],
            unique_port_count: int,
            observed_value: str,
            threshold_text: str,
            evidence_text: str,
            explanation_text: str,
            severity: str,
            recommended_steps: list[str],
            details: dict[str, Any],
        ) -> None:
            key = (rule_id, source_ip)
            det_time = self._alert_first_seen.setdefault(key, now_str)
            # Deduplicate by (rule_id, source_ip): update existing entry instead of duplicating
            alerts_by_key[key] = {
                "alert_key": f"{rule_id}:{source_ip}",
                "rule_id": rule_id,
                "alert_name": alert_name,
                "triggered_rule": triggered_rule,
                "source_ip": source_ip,
                "destination_ips": destination_ips,
                "destination_ports": destination_ports,
                "unique_port_count": unique_port_count,
                "observed_value": observed_value,
                "threshold": threshold_text,
                "detection_time": det_time,
                "evidence": evidence_text,
                "explanation": explanation_text,
                "severity": severity,
                "recommended_steps": recommended_steps,
                "details": details,
            }

        def _sort_ports(port_set: set[str]) -> list[str]:
            return sorted(port_set, key=lambda p: (0, int(p)) if p.isdigit() else (1, p))

        # Helper to summarize recent window endpoints for rate-based heuristics
        recent_secs = sorted(self._per_second.keys())[-15:]
        recent_cutoff = recent_secs[0] if recent_secs else int(time.time()) - 15
        recent_rows = [row for row in self._buffer if int(row.get("epoch_sec", 0)) >= recent_cutoff]

        def _top_src_and_targets(rows_subset: list[dict[str, Any]]) -> tuple[str, list[str], list[str]]:
            if not rows_subset:
                return "Multiple / Local", [], []
            src_counts: dict[str, int] = defaultdict(int)
            for r in rows_subset:
                if r["Source IP"] != "N/A":
                    src_counts[r["Source IP"]] += 1
            if not src_counts:
                return "Multiple / Local", [], []
            top_src = max(src_counts.items(), key=lambda kv: kv[1])[0]
            dst_ips = sorted({r["Destination IP"] for r in rows_subset if r["Source IP"] == top_src and r["Destination IP"] != "N/A"})
            dst_ports = _sort_ports(
                {str(r["Destination Port"]) for r in rows_subset if r["Source IP"] == top_src and r["Destination Port"] != "-"}
            )
            return top_src, dst_ips, dst_ports

        recent_peak_pps = max((self._per_second[s]["Total"] for s in recent_secs), default=0)
        recent_peak_kbps = max((self._per_second[s]["Bytes"] / 1024.0 for s in recent_secs), default=0.0)
        recent_peak_icmp = max((self._per_second[s]["ICMP"] for s in recent_secs), default=0)

        # 1. High Packet Rate Burst (Low >= elevated_pps, Med >= midpoint, High >= high_pps)
        low_pps = int(cfg.elevated_pps)
        high_pps = max(low_pps + 2, int(cfg.high_pps)) if int(cfg.high_pps) > low_pps else low_pps + 2
        med_pps = int(round((low_pps + high_pps) / 2.0))

        if recent_peak_pps >= high_pps:
            pps_sev = "High"
            active_pps_req = high_pps
        elif recent_peak_pps >= med_pps:
            pps_sev = "Medium"
            active_pps_req = med_pps
        elif recent_peak_pps >= low_pps:
            pps_sev = "Low"
            active_pps_req = low_pps
        else:
            pps_sev = "Normal"
            active_pps_req = low_pps

        pps_explanation = (
            "Monitors 1-second packet rate spikes against configured Low, Medium, and High baselines. "
            "Heuristic alerts indicate potentially suspicious activity and do not confirm an attack."
        )
        pps_tier_summary = f"Low >= {low_pps:,} / Med >= {med_pps:,} / High >= {high_pps:,} pkt/s"

        if pps_sev != "Normal":
            top_src, dst_ips, dst_ports = _top_src_and_targets(recent_rows)
            dst_summary = ", ".join(dst_ips[:3]) if dst_ips else "N/A"
            port_summary = ", ".join(str(p) for p in dst_ports[:5]) if dst_ports else "-"
            pps_evidence = (
                f"Potentially suspicious activity (heuristic alerts do not confirm an attack): "
                f"Observed {recent_peak_pps:,} pkt/s in the recent 15s window vs required {pps_sev} threshold "
                f">= {active_pps_req:,} pkt/s. Source IP: {top_src} -> Destination IP(s): {dst_summary} "
                f"(Ports: {port_summary})."
            )
            _register_alert(
                rule_id="HIGH_PPS",
                source_ip=top_src,
                alert_name="Potentially Suspicious High Packet Rate Burst",
                triggered_rule="High Packet Rate Burst",
                destination_ips=dst_ips,
                destination_ports=dst_ports,
                unique_port_count=len(dst_ports),
                observed_value=f"{recent_peak_pps:,} pkt/s",
                threshold_text=f">= {active_pps_req:,} pkt/s ({pps_sev}) | Tiers: {pps_tier_summary}",
                evidence_text=pps_evidence,
                explanation_text=pps_explanation,
                severity=pps_sev,
                recommended_steps=[
                    f"Filter Packet Explorer by Source IP '{top_src}' to inspect burst traffic patterns.",
                    "Confirm whether a legitimate high-throughput transfer, backup, or speed test is running.",
                    "Check destination ports and host resource utilization for unexpected traffic spikes.",
                ],
                details={
                    "window_seconds": 15,
                    "sample_packet_count": len(recent_rows),
                    "observed_metric": f"{recent_peak_pps:,} pkt/s",
                    "configured_threshold": f">= {active_pps_req:,} pkt/s ({pps_sev}) [{pps_tier_summary}]",
                    "all_destination_ips": dst_ips,
                    "all_destination_ports": dst_ports,
                    "recent_timestamps": [r["Timestamp"] for r in recent_rows[-5:]],
                },
            )
        else:
            pps_evidence = (
                f"Peak {recent_peak_pps:,} pkt/s remains below configured Low threshold (>= {low_pps:,} pkt/s)."
            )

        # 2. Bandwidth Throughput Spike (Low >= elevated_kbps, Med >= midpoint, High >= high_kbps)
        low_kbps = float(cfg.elevated_kbps)
        high_kbps = max(low_kbps + 2.0, float(cfg.high_kbps)) if float(cfg.high_kbps) > low_kbps else low_kbps + 2.0
        med_kbps = round((low_kbps + high_kbps) / 2.0, 1)

        if recent_peak_kbps >= high_kbps:
            bw_sev = "High"
            active_bw_req = high_kbps
        elif recent_peak_kbps >= med_kbps:
            bw_sev = "Medium"
            active_bw_req = med_kbps
        elif recent_peak_kbps >= low_kbps:
            bw_sev = "Low"
            active_bw_req = low_kbps
        else:
            bw_sev = "Normal"
            active_bw_req = low_kbps

        bw_explanation = (
            "Monitors 1-second byte throughput spikes from L2 packet sizes. High bandwidth often reflects "
            "legitimate downloads or media streams; heuristic alerts do not confirm an attack."
        )
        bw_tier_summary = f"Low >= {low_kbps:,.0f} / Med >= {med_kbps:,.0f} / High >= {high_kbps:,.0f} KB/s"

        if bw_sev != "Normal":
            top_src, dst_ips, dst_ports = _top_src_and_targets(recent_rows)
            dst_summary = ", ".join(dst_ips[:3]) if dst_ips else "N/A"
            port_summary = ", ".join(str(p) for p in dst_ports[:5]) if dst_ports else "-"
            bw_evidence = (
                f"Potentially suspicious activity (heuristic alerts do not confirm an attack): "
                f"Observed {recent_peak_kbps:,.1f} KB/s in the recent 15s window vs required {bw_sev} threshold "
                f">= {active_bw_req:,.1f} KB/s. Source IP: {top_src} -> Destination IP(s): {dst_summary} "
                f"(Ports: {port_summary})."
            )
            _register_alert(
                rule_id="HIGH_BANDWIDTH",
                source_ip=top_src,
                alert_name="Potentially Suspicious Bandwidth Throughput Spike",
                triggered_rule="Bandwidth Throughput Spike",
                destination_ips=dst_ips,
                destination_ports=dst_ports,
                unique_port_count=len(dst_ports),
                observed_value=f"{recent_peak_kbps:,.1f} KB/s",
                threshold_text=f">= {active_bw_req:,.1f} KB/s ({bw_sev}) | Tiers: {bw_tier_summary}",
                evidence_text=bw_evidence,
                explanation_text=bw_explanation,
                severity=bw_sev,
                recommended_steps=[
                    f"Verify if '{top_src}' is performing an authorized file transfer, update, or media stream.",
                    "Inspect Top Destination IPs and Packet Size distribution in Traffic Analytics.",
                    "Monitor whether elevated bandwidth persists beyond normal transfer duration.",
                ],
                details={
                    "window_seconds": 15,
                    "sample_packet_count": len(recent_rows),
                    "observed_metric": f"{recent_peak_kbps:,.1f} KB/s",
                    "configured_threshold": f">= {active_bw_req:,.1f} KB/s ({bw_sev}) [{bw_tier_summary}]",
                    "all_destination_ips": dst_ips,
                    "all_destination_ports": dst_ports,
                    "recent_timestamps": [r["Timestamp"] for r in recent_rows[-5:]],
                },
            )
        else:
            bw_evidence = (
                f"Peak {recent_peak_kbps:,.1f} KB/s remains below configured Low threshold (>= {low_kbps:,.0f} KB/s)."
            )

        # 3. Multi-Port Fan-Out Heuristic (same source IP -> multiple unique dst ports within configurable window)
        low_ports = int(cfg.port_fanout_threshold)
        med_ports = max(low_ports + 1, int(math.ceil(low_ports * 1.5)))
        high_ports = max(med_ports + 1, low_ports * 2)
        fanout_tier_summary = f"Low >= {low_ports} / Med >= {med_ports} / High >= {high_ports} ports"
        fanout_explanation = (
            f"Detects a single source IP contacting many unique destination ports within a {cfg.fanout_window_seconds}s window. "
            "Could indicate port probing or multi-port discovery; heuristic alerts do not confirm an attack."
        )

        latest_epoch = max((int(row.get("epoch_sec", 0)) for row in self._buffer), default=int(time.time()))
        fanout_cutoff = latest_epoch - max(1, cfg.fanout_window_seconds) + 1
        src_fanout: dict[str, dict[str, Any]] = {}

        for row in self._buffer:
            row_epoch = int(row.get("epoch_sec", 0))
            if row_epoch < fanout_cutoff:
                continue
            if row["Protocol"] not in ("TCP", "UDP") or row["Destination Port"] == "-":
                continue
            src_ip = row["Source IP"]
            if src_ip == "N/A":
                continue
            entry = src_fanout.setdefault(
                src_ip,
                {"dst_ips": set(), "dst_ports": set(), "count": 0, "timestamps": []},
            )
            if row["Destination IP"] != "N/A":
                entry["dst_ips"].add(row["Destination IP"])
            entry["dst_ports"].add(str(row["Destination Port"]))
            entry["count"] += 1
            if len(entry["timestamps"]) < 8:
                entry["timestamps"].append(row["Timestamp"])

        max_fanout = 0
        worst_fanout_src = "-"
        triggered_fanout_sources: list[tuple[str, dict[str, Any]]] = []
        for src_ip, info in src_fanout.items():
            port_count = len(info["dst_ports"])
            if port_count > max_fanout:
                max_fanout = port_count
                worst_fanout_src = src_ip
            if port_count >= low_ports:
                triggered_fanout_sources.append((src_ip, info))

        fanout_sev = "Normal"
        if triggered_fanout_sources:
            triggered_fanout_sources.sort(key=lambda item: len(item[1]["dst_ports"]), reverse=True)
            for src_ip, info in triggered_fanout_sources:
                port_count = len(info["dst_ports"])
                if port_count >= high_ports:
                    src_sev = "High"
                    active_port_req = high_ports
                elif port_count >= med_ports:
                    src_sev = "Medium"
                    active_port_req = med_ports
                else:
                    src_sev = "Low"
                    active_port_req = low_ports
                if severity_rank[src_sev] > severity_rank[fanout_sev]:
                    fanout_sev = src_sev

                sorted_ports = _sort_ports(info["dst_ports"])
                sorted_dsts = sorted(info["dst_ips"])
                dst_summary = ", ".join(sorted_dsts[:3]) if sorted_dsts else "N/A"
                port_summary = ", ".join(str(p) for p in sorted_ports[:6])
                if len(sorted_ports) > 6:
                    port_summary += f" (+{len(sorted_ports) - 6} more)"

                src_evidence = (
                    f"Potentially suspicious activity (heuristic alerts do not confirm an attack): "
                    f"Source IP {src_ip} contacted {port_count} unique destination ports across Destination IP(s) "
                    f"[{dst_summary}] (Ports: {port_summary}) within {cfg.fanout_window_seconds}s "
                    f"vs required {src_sev} threshold >= {active_port_req} ports."
                )
                _register_alert(
                    rule_id="PORT_FANOUT",
                    source_ip=src_ip,
                    alert_name="Potentially Suspicious Multi-Port Fan-Out",
                    triggered_rule="Multi-Port Fan-Out Heuristic",
                    destination_ips=sorted_dsts,
                    destination_ports=sorted_ports,
                    unique_port_count=port_count,
                    observed_value=f"{port_count} unique ports",
                    threshold_text=(
                        f">= {active_port_req} ports / {cfg.fanout_window_seconds}s ({src_sev}) | "
                        f"Tiers: {fanout_tier_summary}"
                    ),
                    evidence_text=src_evidence,
                    explanation_text=fanout_explanation,
                    severity=src_sev,
                    recommended_steps=[
                        f"Check whether {src_ip} is an authorized network scanner, service discovery tool, or workstation.",
                        f"Filter Packet Explorer by '{src_ip}' to inspect destination ports and connection sequence.",
                        "Verify host firewall logs and listening services on the contacted destination IP(s).",
                        "Confirm whether ephemeral client/P2P behavior explains the port diversity before escalating.",
                    ],
                    details={
                        "window_seconds": cfg.fanout_window_seconds,
                        "sample_packet_count": info["count"],
                        "observed_metric": f"{port_count} unique ports",
                        "configured_threshold": (
                            f">= {active_port_req} ports in {cfg.fanout_window_seconds}s ({src_sev}) "
                            f"[{fanout_tier_summary}]"
                        ),
                        "all_destination_ips": sorted_dsts,
                        "all_destination_ports": sorted_ports,
                        "recent_timestamps": info["timestamps"],
                    },
                )
            fanout_evidence = (
                f"Observed {max_fanout} unique destination ports from {worst_fanout_src} within "
                f"{cfg.fanout_window_seconds}s ({fanout_tier_summary})."
            )
        else:
            fanout_evidence = (
                f"Max {max_fanout} unique destination ports per source within {cfg.fanout_window_seconds}s "
                f"(below configured Low threshold >= {low_ports} ports)."
            )

        # 4. ICMP Rate Surge (Low >= icmp_pps_threshold, Med >= 1.5x, High >= 2x)
        low_icmp = int(cfg.icmp_pps_threshold)
        med_icmp = max(low_icmp + 1, int(math.ceil(low_icmp * 1.5)))
        high_icmp = max(med_icmp + 1, low_icmp * 2)
        icmp_tier_summary = f"Low >= {low_icmp} / Med >= {med_icmp} / High >= {high_icmp} ICMP pkt/s"
        icmp_explanation = (
            "Detects rapid 1-second ICMP bursts compared to normal diagnostic traffic. "
            "Heuristic alerts indicate potentially suspicious activity and do not confirm an attack."
        )

        if recent_peak_icmp >= high_icmp:
            icmp_sev = "High"
            active_icmp_req = high_icmp
        elif recent_peak_icmp >= med_icmp:
            icmp_sev = "Medium"
            active_icmp_req = med_icmp
        elif recent_peak_icmp >= low_icmp:
            icmp_sev = "Low"
            active_icmp_req = low_icmp
        else:
            icmp_sev = "Normal"
            active_icmp_req = low_icmp

        if icmp_sev != "Normal":
            icmp_rows = [r for r in recent_rows if r["Protocol"] == "ICMP"]
            top_src, dst_ips, _ = _top_src_and_targets(icmp_rows)
            dst_summary = ", ".join(dst_ips[:3]) if dst_ips else "N/A"
            icmp_evidence = (
                f"Potentially suspicious activity (heuristic alerts do not confirm an attack): "
                f"Observed {recent_peak_icmp:,} ICMP pkt/s in 1s vs required {icmp_sev} threshold "
                f">= {active_icmp_req:,} ICMP pkt/s. Source IP: {top_src} -> Destination IP(s): {dst_summary}."
            )
            _register_alert(
                rule_id="ICMP_SURGE",
                source_ip=top_src,
                alert_name="Potentially Suspicious ICMP Rate Surge",
                triggered_rule="ICMP Rate Surge",
                destination_ips=dst_ips,
                destination_ports=[],
                unique_port_count=0,
                observed_value=f"{recent_peak_icmp:,} ICMP pkt/s",
                threshold_text=f">= {active_icmp_req:,} ICMP pkt/s ({icmp_sev}) | Tiers: {icmp_tier_summary}",
                evidence_text=icmp_evidence,
                explanation_text=icmp_explanation,
                severity=icmp_sev,
                recommended_steps=[
                    f"Filter Packet Explorer by protocol 'ICMP' and Source IP '{top_src}'.",
                    "Confirm whether continuous ping, traceroute, or network monitoring probes are active.",
                    "Inspect destination IP spread to distinguish single-host diagnostics from sweeping.",
                ],
                details={
                    "window_seconds": 15,
                    "sample_packet_count": len(icmp_rows),
                    "observed_metric": f"{recent_peak_icmp:,} ICMP pkt/s",
                    "configured_threshold": f">= {active_icmp_req:,} ICMP pkt/s ({icmp_sev}) [{icmp_tier_summary}]",
                    "all_destination_ips": dst_ips,
                    "all_destination_ports": [],
                    "recent_timestamps": [r["Timestamp"] for r in icmp_rows[-5:]],
                },
            )
        else:
            icmp_evidence = (
                f"Peak {recent_peak_icmp:,} ICMP pkt/s remains below configured Low threshold (>= {low_icmp} ICMP pkt/s)."
            )

        rules = [
            {
                "Rule": "High Packet Rate Burst",
                "Severity": pps_sev,
                "Observed": f"{recent_peak_pps:,} pkt/s",
                "Threshold": pps_tier_summary,
                "Evidence": pps_evidence,
                "Explanation": pps_explanation,
            },
            {
                "Rule": "Bandwidth Throughput Spike",
                "Severity": bw_sev,
                "Observed": f"{recent_peak_kbps:,.1f} KB/s",
                "Threshold": bw_tier_summary,
                "Evidence": bw_evidence,
                "Explanation": bw_explanation,
            },
            {
                "Rule": "Multi-Port Fan-Out Heuristic",
                "Severity": fanout_sev,
                "Observed": f"{max_fanout} unique ports",
                "Threshold": f"{fanout_tier_summary} ({cfg.fanout_window_seconds}s)",
                "Evidence": fanout_evidence,
                "Explanation": fanout_explanation,
            },
            {
                "Rule": "ICMP Rate Surge",
                "Severity": icmp_sev,
                "Observed": f"{recent_peak_icmp:,} ICMP pkt/s",
                "Threshold": icmp_tier_summary,
                "Evidence": icmp_evidence,
                "Explanation": icmp_explanation,
            },
        ]

        alerts = sorted(
            alerts_by_key.values(),
            key=lambda a: (severity_rank.get(a["severity"], 0), a["unique_port_count"]),
            reverse=True,
        )

        if alerts:
            overall = max(alerts, key=lambda a: severity_rank.get(a["severity"], 0))["severity"]
            summary = (
                f"Potentially suspicious activity: {len(alerts)} deduplicated heuristic alert(s) triggered "
                f"(highest severity: {overall}; not a confirmed attack). Review evidence and triage steps below."
            )
        else:
            overall = "Normal"
            summary = (
                f"Normal traffic profile: 0 of {len(rules)} heuristic rules triggered "
                f"(current {metrics['current_pps']:,} pkt/s, {metrics['current_kbps']:.2f} KB/s)."
            )

        result = {
            "overall_status": overall,
            "triggered_count": len(alerts),
            "total_rules": len(rules),
            "summary": summary,
            "rules": rules,
            "alerts": alerts,
        }
        self._cached_anomalies = (cache_key, result)
        return result


def filter_packets(
    df: pd.DataFrame,
    protocols: list[str] | None = None,
    ip_query: str = "",
    search_query: str = "",
) -> pd.DataFrame:
    """
    Filter a packet metadata DataFrame by protocol, source/destination IP, and search text.

    Args:
        df: Source DataFrame with `TABLE_COLUMNS`.
        protocols: List of allowed protocols (e.g., ["TCP", "UDP"]). None/empty means all.
        ip_query: Substring or exact IP address matched against Source IP or Destination IP.
        search_query: General case-insensitive search matched across all metadata columns.
    """
    if df.empty:
        return df

    filtered = df
    did_filter = False

    if protocols:
        allowed = {p.strip() for p in protocols if p.strip()}
        if allowed and allowed != set(PROTOCOL_CATEGORIES):
            filtered = filtered[filtered["Protocol"].isin(allowed)]
            did_filter = True

    clean_ip = ip_query.strip().lower()
    if clean_ip and not filtered.empty:
        src_match = filtered["Source IP"].astype(str).str.lower().str.contains(clean_ip, regex=False)
        dst_match = filtered["Destination IP"].astype(str).str.lower().str.contains(clean_ip, regex=False)
        filtered = filtered[src_match | dst_match]
        did_filter = True

    clean_search = search_query.strip().lower()
    if clean_search and not filtered.empty:
        combined = (
            filtered["Timestamp"].astype(str)
            + " "
            + filtered["Source IP"].astype(str)
            + " "
            + filtered["Destination IP"].astype(str)
            + " "
            + filtered["Protocol"].astype(str)
            + " "
            + filtered["Source Port"].astype(str)
            + " "
            + filtered["Destination Port"].astype(str)
            + " "
            + filtered["Packet Size (Bytes)"].astype(str)
        ).str.lower()
        filtered = filtered[combined.str.contains(clean_search, regex=False)]
        did_filter = True

    return filtered.reset_index(drop=True) if did_filter else filtered


def export_to_csv(
    df: pd.DataFrame,
    output_dir: Path | str = "captures",
    prefix: str = "netsleuth_capture",
) -> tuple[Path, bytes]:
    """
    Export packet metadata ONLY to a timestamped CSV file inside `output_dir`.

    Returns:
        (saved_file_path, utf8_csv_bytes)
    """
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # Enforce strict metadata-only schema before writing
    safe_df = df[TABLE_COLUMNS].copy() if not df.empty else _empty_packet_dataframe()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    file_path = out_path / f"{prefix}_{stamp}.csv"

    csv_text = safe_df.to_csv(index=False)
    file_path.write_text(csv_text, encoding="utf-8")
    return file_path, csv_text.encode("utf-8")


def generate_session_report(
    analyzer: PacketAnalyzer,
    interface_label: str,
    mode_label: str = "Live Capture (Real Network Traffic)",
    output_dir: Path | str = "reports",
    prefix: str = "netsleuth_report",
    thresholds: AnomalyThresholds | None = None,
) -> tuple[Path, str]:
    """
    Generate a SOC-style session summary report in Markdown format.
    Contains only aggregated statistics, anomaly rule findings, and metadata (never packet payloads).

    Returns:
        (saved_report_path, report_markdown_text)
    """
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    metrics = analyzer.get_metrics(is_capturing=False)
    proto_df = analyzer.get_protocol_distribution()
    top_src, top_dst = analyzer.get_top_talkers(limit=8)
    anomaly_report = analyzer.evaluate_traffic_anomalies(thresholds=thresholds, is_capturing=False)

    now = datetime.now()
    start_str = analyzer.session_start.strftime("%Y-%m-%d %H:%M:%S") if analyzer.session_start else "N/A"
    end_str = (
        analyzer.last_packet_time.strftime("%Y-%m-%d %H:%M:%S")
        if analyzer.last_packet_time
        else now.strftime("%Y-%m-%d %H:%M:%S")
    )
    if analyzer.session_start and analyzer.last_packet_time:
        duration_sec = max(0.0, (analyzer.last_packet_time - analyzer.session_start).total_seconds())
        duration_str = f"{duration_sec:.1f} seconds"
    else:
        duration_str = "0.0 seconds"

    proto_lines = [
        f"| {row['Protocol']} | {int(row['Packets']):,} | {row['Share (%)']:.1f}% | "
        f"{row['Volume']} | {row['Avg Size (B)']:.1f} B |"
        for _, row in proto_df.iterrows()
    ]

    src_lines = (
        "\n".join(
            f"| `{r['Source IP']}` | {int(r['Packets']):,} | {r['Volume']} | {r['Share (%)']:.1f}% |"
            for _, r in top_src.iterrows()
        )
        if not top_src.empty
        else "| _No data_ | 0 | 0 B | 0.0% |"
    )
    dst_lines = (
        "\n".join(
            f"| `{r['Destination IP']}` | {int(r['Packets']):,} | {r['Volume']} | {r['Share (%)']:.1f}% |"
            for _, r in top_dst.iterrows()
        )
        if not top_dst.empty
        else "| _No data_ | 0 | 0 B | 0.0% |"
    )

    rule_lines = "\n".join(
        f"| {r['Rule']} | **{r['Severity']}** | `{r['Observed']}` | `{r['Threshold']}` | {r['Evidence']} |"
        for r in anomaly_report["rules"]
    )

    report = f"""# NETSLEUTH — Session Summary Report

**Generated:** {now.strftime("%Y-%m-%d %H:%M:%S")}  
**Analysis Mode:** {mode_label}  
**Monitored Interface:** {interface_label}  
**Session Start:** {start_str}  
**Last Packet Seen:** {end_str}  
**Observed Span:** {duration_str}  

---

## 1. Executive Traffic & Bandwidth Summary

| Metric | Value |
| :--- | :--- |
| **Total Packets Captured** | {metrics['total_packets']:,} |
| **TCP Packets** | {metrics['tcp_packets']:,} |
| **UDP Packets** | {metrics['udp_packets']:,} |
| **ICMP Packets** | {metrics['icmp_packets']:,} |
| **Other Protocol Packets** | {metrics['other_packets']:,} |
| **Total Captured Data Size** | {format_bytes(metrics['total_bytes'])} ({metrics['total_bytes']:,} bytes) |
| **Average Packet Size** | {metrics['avg_packet_size']:.1f} bytes |
| **Peak Packet Rate** | {metrics['peak_pps']:,} pkt/s |
| **Peak Bandwidth** | {metrics['peak_kbps']:,.2f} KB/s |
| **Packets Retained in Bounded Buffer** | {metrics['buffered_packets']:,} / {metrics['max_buffer_size']:,} |

---

## 2. Protocol Distribution Analytics

| Protocol | Packet Count | Share | Volume | Avg Packet Size |
| :--- | ---: | ---: | ---: | ---: |
{chr(10).join(proto_lines)}

---

## 3. Explainable Traffic Anomaly Indicator

**Overall Assessment:** `{anomaly_report['overall_status'].upper()}`  
**Summary:** {anomaly_report['summary']}

| Rule | Status | Observed | Threshold | Evidence |
| :--- | :--- | :--- | :--- | :--- |
{rule_lines}

---

## 4. Top Observed Endpoints (Bounded Buffer)

### Top Source IPs
| Source IP | Packets | Volume | Share |
| :--- | ---: | ---: | ---: |
{src_lines}

### Top Destination IPs
| Destination IP | Packets | Volume | Share |
| :--- | ---: | ---: | ---: |
{dst_lines}

---

## 5. Privacy & Compliance Attestation

- **Metadata-Only Capture:** NetSleuth inspects Layer 2 length, Layer 3 addresses, and Layer 4 protocol/port headers exclusively.
- **Zero Payload Collection:** Application payloads, credentials, cookies, and raw packet bodies were **never captured, stored, or exported**.
"""

    stamp = now.strftime("%Y%m%d_%H%M%S")
    file_path = out_path / f"{prefix}_{stamp}.md"
    file_path.write_text(report, encoding="utf-8")
    return file_path, report
