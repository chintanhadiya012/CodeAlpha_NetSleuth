"""
Automated test suite for NETSLEUTH (CodeAlpha_NetSleuth).

Covers:
1. Metadata-only extraction & zero-payload privacy guarantee
2. Bounded buffer behavior, bandwidth (KB/s), PPS timeline, and cumulative metrics
3. Protocol distribution analytics and Top Source / Destination IP tables
4. Explainable suspicious traffic rules (never flags normal traffic without evidence)
5. Packet filtering and search
6. CSV export and downloadable session summary report generation
7. Interface validation and real Scapy AsyncSniffer start/capture/stop lifecycle
8. Streamlit dashboard rendering and interactive Start/Stop/Export lifecycle via AppTest
"""

from __future__ import annotations

from pathlib import Path
import os
import py_compile
import re
import socket
import subprocess
import sys
import threading
import time

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analyzer import (
    TABLE_COLUMNS,
    AnomalyThresholds,
    PacketAnalyzer,
    export_to_csv,
    filter_packets,
    generate_session_report,
)
from sniffer import (
    PacketSniffer,
    check_capture_environment,
    extract_packet_metadata,
    list_network_interfaces,
    validate_interface,
)


def _make_record(
    epoch_sec: int,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    src_port: int | str,
    dst_port: int | str,
    packet_size: int,
) -> dict:
    return {
        "epoch_sec": epoch_sec,
        "timestamp": "12:00:00.000",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "packet_size": packet_size,
    }


def _populate_normal_traffic(analyzer: PacketAnalyzer, base_sec: int | None = None) -> None:
    """Ingest a realistic low-rate normal HTTPS/DNS/ICMP fixture for unit tests."""
    sec = base_sec if base_sec is not None else int(time.time())
    flows = [
        ("192.168.1.10", "142.250.190.46", "TCP", 51400, 443, 620),
        ("192.168.1.10", "8.8.8.8", "UDP", 58000, 53, 84),
        ("8.8.8.8", "192.168.1.10", "UDP", 53, 58000, 140),
        ("192.168.1.10", "1.1.1.1", "ICMP", "-", "-", 74),
        ("192.168.1.1", "ff02::1", "Other", "-", "-", 64),
    ]
    for offset in range(3):
        for src, dst, proto, sp, dp, size in flows:
            analyzer.ingest_record(_make_record(sec + offset, src, dst, proto, sp, dp, size))


def test_extract_packet_metadata_never_leaks_payloads():
    """Sensitive Raw payloads must never appear in extracted metadata."""
    secret_payload = b"Authorization: Bearer TOP_SECRET_TOKEN_12345 password=hunter2"
    tcp_pkt = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=54321, dport=443)
        / Raw(load=secret_payload)
    )
    udp_pkt = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=60000, dport=53)
        / Raw(load=b"secret_dns_query")
    )
    icmp_pkt = Ether() / IP(src="192.168.1.10", dst="1.1.1.1") / ICMP() / Raw(load=b"icmp_secret")
    arp_pkt = Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.10")
    icmpv6_pkt = Ether() / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest()

    tcp_meta = extract_packet_metadata(tcp_pkt)
    assert tcp_meta["protocol"] == "TCP"
    assert tcp_meta["src_ip"] == "192.168.1.10"
    assert tcp_meta["dst_ip"] == "93.184.216.34"
    assert tcp_meta["src_port"] == 54321
    assert tcp_meta["dst_port"] == 443
    assert tcp_meta["packet_size"] == len(tcp_pkt)
    assert set(tcp_meta.keys()) == {
        "epoch_sec",
        "timestamp",
        "src_ip",
        "dst_ip",
        "protocol",
        "src_port",
        "dst_port",
        "packet_size",
    }
    assert "TOP_SECRET_TOKEN_12345" not in str(tcp_meta)
    assert "hunter2" not in str(tcp_meta)

    udp_meta = extract_packet_metadata(udp_pkt)
    assert udp_meta["protocol"] == "UDP"
    assert udp_meta["dst_port"] == 53
    assert "secret_dns_query" not in str(udp_meta)

    icmp_meta = extract_packet_metadata(icmp_pkt)
    assert icmp_meta["protocol"] == "ICMP"
    assert icmp_meta["src_port"] == "-"
    assert "icmp_secret" not in str(icmp_meta)

    arp_meta = extract_packet_metadata(arp_pkt)
    assert arp_meta["protocol"] == "Other"
    assert arp_meta["src_ip"] == "192.168.1.1"

    v6_meta = extract_packet_metadata(icmpv6_pkt)
    assert v6_meta["protocol"] == "ICMP"


def test_bounded_buffer_and_bandwidth_metrics():
    """Buffer size stays capped while session totals and bandwidth KB/s remain accurate."""
    analyzer = PacketAnalyzer(max_buffer_size=100, max_timeline_seconds=60)
    now_sec = int(time.time())

    for i in range(150):
        proto = ("TCP", "UDP", "ICMP", "Other")[i % 4]
        analyzer.ingest_record(
            _make_record(
                now_sec,
                f"10.0.0.{i % 10}",
                "192.168.1.1",
                proto,
                50000 + i if proto in ("TCP", "UDP") else "-",
                443 if proto == "TCP" else (53 if proto == "UDP" else "-"),
                1024,
            )
        )

    metrics = analyzer.get_metrics()
    assert metrics["total_packets"] == 150
    assert metrics["total_bytes"] == 153_600
    assert metrics["current_kbps"] == 150.0
    assert metrics["peak_kbps"] == 150.0
    assert metrics["peak_pps"] == 150
    assert metrics["avg_packet_size"] == 1024.0
    assert metrics["buffered_packets"] == 100
    assert len(analyzer.get_dataframe()) == 100

    timeline = analyzer.get_pps_timeline()
    assert "KB/s" in timeline.columns
    assert timeline["KB/s"].iloc[-1] == 150.0


def test_protocol_distribution_and_top_talkers():
    """Protocol distribution analytics and top source/destination tables compute shares and volumes."""
    analyzer = PacketAnalyzer()
    _populate_normal_traffic(analyzer)

    proto_df = analyzer.get_protocol_distribution()
    assert set(proto_df.columns) == {"Protocol", "Packets", "Share (%)", "Bytes", "Volume", "Avg Size (B)"}
    assert proto_df["Packets"].sum() == 15
    assert round(proto_df["Share (%)"].sum(), 1) == pytest.approx(100.0, abs=0.3)

    top_src, top_dst = analyzer.get_top_talkers(limit=5)
    assert list(top_src.columns) == ["Source IP", "Packets", "Bytes", "Volume", "Share (%)"]
    assert list(top_dst.columns) == ["Destination IP", "Packets", "Bytes", "Volume", "Share (%)"]
    assert top_src.iloc[0]["Source IP"] == "192.168.1.10"
    assert top_src.iloc[0]["Packets"] == 9


def test_anomaly_rules_never_flag_normal_traffic_without_evidence():
    """Normal baseline traffic must remain Normal with 0 triggered rules."""
    analyzer = PacketAnalyzer()
    empty_res = analyzer.evaluate_traffic_anomalies()
    assert empty_res["overall_status"] == "Normal"
    assert empty_res["triggered_count"] == 0
    assert empty_res["alerts"] == []

    _populate_normal_traffic(analyzer)
    normal_res = analyzer.evaluate_traffic_anomalies()
    assert normal_res["overall_status"] == "Normal"
    assert normal_res["triggered_count"] == 0
    assert normal_res["alerts"] == []
    assert all(r["Severity"] == "Normal" for r in normal_res["rules"])


def test_anomaly_rules_detect_burst_bandwidth_fanout_and_icmp_with_evidence():
    """Explainable rules trigger with exact evidence, valid severities, and non-malicious phrasing."""
    analyzer = PacketAnalyzer()
    sec = int(time.time())
    thresholds = AnomalyThresholds(
        elevated_pps=50,
        high_pps=120,
        elevated_kbps=100.0,
        high_kbps=300.0,
        port_fanout_threshold=10,
        fanout_window_seconds=60,
        icmp_pps_threshold=20,
    )

    for port in range(1000, 1015):
        for _ in range(6):
            analyzer.ingest_record(_make_record(sec, "10.10.10.99", "192.168.1.50", "TCP", 44444, port, 1400))
    for _ in range(25):
        analyzer.ingest_record(_make_record(sec, "10.10.10.99", "192.168.1.50", "ICMP", "-", "-", 64))

    res = analyzer.evaluate_traffic_anomalies(thresholds=thresholds)
    assert res["overall_status"] in ("Informational", "Low", "Medium", "High")
    assert res["triggered_count"] == 4
    assert "potentially suspicious activity" in res["summary"].lower()
    assert "confirmed attack" in res["summary"].lower()  # "not a confirmed attack"

    by_rule = {r["Rule"]: r for r in res["rules"]}
    assert by_rule["High Packet Rate Burst"]["Severity"] == "Medium"  # 115 pkt/s >= midpoint (85), < 120
    assert by_rule["Bandwidth Throughput Spike"]["Severity"] == "Low"  # 124.6 KB/s >= 100, < midpoint (200)
    assert by_rule["Multi-Port Fan-Out Heuristic"]["Severity"] == "Medium"  # 15 ports >= 1.5x (15), < 20
    assert "10.10.10.99" in by_rule["Multi-Port Fan-Out Heuristic"]["Evidence"]
    assert by_rule["ICMP Rate Surge"]["Severity"] == "Low"  # 25 pkt/s >= 20, < 1.5x (30)

    for alert in res["alerts"]:
        assert alert["severity"] in ("Low", "Medium", "High")
        assert alert["source_ip"] == "10.10.10.99"
        assert len(alert["recommended_steps"]) >= 3
        assert "do not confirm an attack" in alert["evidence"].lower()
        assert "do not confirm an attack" in alert["explanation"].lower()


def test_all_four_rules_low_medium_high_threshold_mapping():
    """Verify exact Low, Medium, High severity mappings match configured thresholds across all 4 rules."""
    cfg = AnomalyThresholds(
        elevated_pps=20,
        high_pps=40,       # midpoint = 30
        elevated_kbps=10.0,
        high_kbps=30.0,    # midpoint = 20.0
        port_fanout_threshold=10,  # med = 15, high = 20
        fanout_window_seconds=60,
        icmp_pps_threshold=10,     # med = 15, high = 20
    )
    sec = int(time.time())

    # --- Rule 1 & Rule 2: PPS and Bandwidth Low / Med / High ---
    for pps_count, pkt_size, exp_pps_sev, exp_bw_sev in (
        (22, 512, "Low", "Low"),       # 22 pkt/s (>=20), 11.0 KB/s (>=10)
        (30, 700, "Medium", "Medium"), # 30 pkt/s (>=30), 20.5 KB/s (>=20)
        (40, 1024, "High", "High"),    # 40 pkt/s (>=40), 40.0 KB/s (>=30)
    ):
        a = PacketAnalyzer()
        for i in range(pps_count):
            a.ingest_record(_make_record(sec, "10.0.0.5", "10.0.0.6", "TCP", 5000 + i, 443, pkt_size))
        by_rule = {r["Rule"]: r for r in a.evaluate_traffic_anomalies(thresholds=cfg)["rules"]}
        assert by_rule["High Packet Rate Burst"]["Severity"] == exp_pps_sev
        assert by_rule["Bandwidth Throughput Spike"]["Severity"] == exp_bw_sev

    # --- Rule 3: Multi-Port Fan-Out Low / Med / High ---
    for n_ports, exp_sev in ((10, "Low"), (15, "Medium"), (20, "High")):
        a = PacketAnalyzer()
        for p in range(100, 100 + n_ports):
            a.ingest_record(_make_record(sec, "10.0.0.7", "10.0.0.8", "TCP", 40000, p, 64))
        by_rule = {r["Rule"]: r for r in a.evaluate_traffic_anomalies(thresholds=cfg)["rules"]}
        assert by_rule["Multi-Port Fan-Out Heuristic"]["Severity"] == exp_sev

    # --- Rule 4: ICMP Burst Low / Med / High ---
    for n_icmp, exp_sev in ((10, "Low"), (15, "Medium"), (20, "High")):
        a = PacketAnalyzer()
        for _ in range(n_icmp):
            a.ingest_record(_make_record(sec, "10.0.0.9", "10.0.0.10", "ICMP", "-", "-", 64))
        by_rule = {r["Rule"]: r for r in a.evaluate_traffic_anomalies(thresholds=cfg)["rules"]}
        assert by_rule["ICMP Rate Surge"]["Severity"] == exp_sev


def test_friendly_adapter_names_in_success_message_and_settings_device_id():
    """Start success message shows friendly adapter name while Settings retains Scapy Device ID."""
    from streamlit.testing.v1 import AppTest

    env_ok, _ = check_capture_environment()
    interfaces = list_network_interfaces()
    if env_ok and interfaces:
        loopback = [i for i in interfaces if "loopback" in i.name.lower() or i.ip_address == "127.0.0.1"]
        target = loopback[0] if loopback else interfaces[0]
        s = PacketSniffer()
        ok, msg = s.start(target.device_name)
        if ok:
            try:
                assert "\\Device\\NPF_" not in msg
                assert target.name in msg
            finally:
                s.stop()

    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=15)
    at.run()
    nav_radio = [r for r in at.radio if r.label == "Navigation"][0]
    nav_radio.set_value("Settings").run()
    assert not at.exception
    if interfaces:
        assert any("Scapy Device ID" in df.value.columns for df in at.dataframe)


def test_multi_port_fanout_window_deduplication_and_investigation_panel():
    """Controlled test of configurable Multi-Port Fan-Out window, deduplication, and UI panel."""
    from streamlit.testing.v1 import AppTest

    analyzer = PacketAnalyzer()
    now_sec = int(time.time())
    cfg = AnomalyThresholds(
        elevated_pps=500,
        high_pps=1000,
        elevated_kbps=5000.0,
        high_kbps=10000.0,
        port_fanout_threshold=10,
        fanout_window_seconds=30,
        icmp_pps_threshold=100,
    )

    # Case 1: Old ports outside 30s window + only 4 ports inside window -> must NOT trigger
    for port in range(2000, 2012):
        analyzer.ingest_record(_make_record(now_sec - 120, "10.20.30.40", "192.168.1.20", "TCP", 55000, port, 64))
    for port in range(3000, 3004):
        analyzer.ingest_record(_make_record(now_sec, "10.20.30.40", "192.168.1.20", "TCP", 55000, port, 64))

    res_outside = analyzer.evaluate_traffic_anomalies(thresholds=cfg)
    assert res_outside["overall_status"] == "Normal"
    assert res_outside["alerts"] == []

    # Case 2: Contact 11 additional ports inside the 30s window across two destination IPs -> 15 unique ports
    for port in range(3004, 3015):
        dst = "192.168.1.20" if port % 2 == 0 else "192.168.1.21"
        analyzer.ingest_record(_make_record(now_sec, "10.20.30.40", dst, "TCP", 55000, port, 64))

    res_triggered = analyzer.evaluate_traffic_anomalies(thresholds=cfg)
    assert len(res_triggered["alerts"]) == 1
    alert = res_triggered["alerts"][0]
    assert alert["triggered_rule"] == "Multi-Port Fan-Out Heuristic"
    assert alert["source_ip"] == "10.20.30.40"
    assert alert["destination_ips"] == ["192.168.1.20", "192.168.1.21"]
    assert alert["unique_port_count"] == 15
    assert alert["severity"] == "Medium"
    first_det_time = alert["detection_time"]

    # Case 3: More packets from same source update the single alert without duplicating it
    for port in range(3015, 3018):
        analyzer.ingest_record(_make_record(now_sec + 1, "10.20.30.40", "192.168.1.20", "UDP", 55001, port, 64))
    res_updated = analyzer.evaluate_traffic_anomalies(thresholds=cfg)
    assert len(res_updated["alerts"]) == 1
    assert res_updated["alerts"][0]["unique_port_count"] == 18
    assert res_updated["alerts"][0]["detection_time"] == first_det_time

    # Case 4: Verify Investigation Panel & Evidence Details render cleanly in Streamlit UI
    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=15)
    at.run()
    at.session_state["live_analyzer"] = analyzer
    at.session_state["anomaly_thresholds"] = cfg
    at.run()
    assert not at.exception

    inv_blocks = [m.value for m in at.markdown if '<div class="inv-panel' in m.value]
    assert len(inv_blocks) == 1
    panel_html = inv_blocks[0]
    assert "10.20.30.40" in panel_html
    assert "18" in panel_html
    assert "Potentially Suspicious Multi-Port Fan-Out" in panel_html
    assert "Recommended Investigation Steps" in panel_html
    assert any("Evidence Details" in exp.label for exp in at.expander)


def test_filtering_by_protocol_ip_and_search():
    """Packet filtering matches protocol, source/destination IP, and search text."""
    analyzer = PacketAnalyzer()
    _populate_normal_traffic(analyzer)
    df = analyzer.get_dataframe()
    assert list(df.columns) == TABLE_COLUMNS

    tcp_only = filter_packets(df, protocols=["TCP"])
    assert not tcp_only.empty
    assert set(tcp_only["Protocol"].unique()) == {"TCP"}

    ip_filtered = filter_packets(df, ip_query="8.8.8.8")
    assert not ip_filtered.empty
    assert all(
        ("8.8.8.8" in r["Source IP"]) or ("8.8.8.8" in r["Destination IP"])
        for _, r in ip_filtered.iterrows()
    )

    port_search = filter_packets(df, search_query="443")
    assert not port_search.empty


def test_csv_export_and_session_report(tmp_path: Path):
    """CSV export and Markdown session report save cleanly with all new sections."""
    analyzer = PacketAnalyzer()
    _populate_normal_traffic(analyzer)
    df = analyzer.get_dataframe()

    csv_path, csv_bytes = export_to_csv(df, output_dir=tmp_path / "captures")
    assert csv_path.exists()
    header_line = csv_bytes.decode("utf-8").splitlines()[0]
    assert header_line == ",".join(TABLE_COLUMNS)

    report_path, report_md = generate_session_report(
        analyzer,
        interface_label="Test Adapter",
        mode_label="Test Verification",
        output_dir=tmp_path / "reports",
    )
    assert report_path.exists()
    assert "NETSLEUTH" in report_md
    assert "Peak Bandwidth" in report_md
    assert "Explainable Traffic Anomaly Indicator" in report_md
    assert "Zero Payload Collection" in report_md


def test_interface_validation_and_invalid_start():
    """Invalid interfaces are rejected clearly without crashing."""
    env_ok, env_msg = check_capture_environment()
    assert isinstance(env_ok, bool)
    assert len(env_msg) > 0

    ok, msg = validate_interface("NON_EXISTENT_ADAPTER_XYZ_999")
    assert not ok
    assert "unavailable" in msg.lower() or "no network interfaces" in msg.lower()

    sniffer = PacketSniffer()
    started, start_msg = sniffer.start("NON_EXISTENT_ADAPTER_XYZ_999")
    assert not started
    assert not sniffer.is_running
    assert len(start_msg) > 0


def test_live_sniffer_capture_loopback_or_active():
    """Verify real Scapy AsyncSniffer captures live metadata and stops cleanly."""
    env_ok, _ = check_capture_environment()
    if not env_ok:
        pytest.skip("Capture environment not available on this host.")

    interfaces = list_network_interfaces()
    if not interfaces:
        pytest.skip("No network interfaces found.")

    loopback = [i for i in interfaces if "loopback" in i.name.lower() or i.ip_address == "127.0.0.1"]
    target_iface = loopback[0] if loopback else interfaces[0]

    sniffer = PacketSniffer()
    ok, msg = sniffer.start(target_iface.device_name)
    if not ok:
        pytest.skip(f"Live capture could not start in current privilege context: {msg}")

    try:
        assert sniffer.is_running
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _ in range(5):
                sock.sendto(b"netsleuth-healthcheck", ("127.0.0.1", 59999))
                time.sleep(0.05)
        finally:
            sock.close()

        time.sleep(0.6)
    finally:
        stopped, stop_msg = sniffer.stop()
        assert stopped, stop_msg
        assert not sniffer.is_running

    analyzer = PacketAnalyzer()
    drained = analyzer.drain_queue(sniffer.packet_queue)
    if loopback:
        assert drained > 0, "Expected real loopback UDP packets to be captured."
        df = analyzer.get_dataframe()
        assert list(df.columns) == TABLE_COLUMNS
        assert "netsleuth-healthcheck" not in df.to_string()


def test_streamlit_app_renders_all_views():
    """Verify Streamlit app.py boots with zero fake traffic, no raw HTML blocks, and no duplicate controls."""
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=15)
    at.run()
    assert not at.exception
    assert at.session_state["live_analyzer"].total_packets == 0

    # Verify zero duplicate Start/Stop controls in sidebar and exactly one pair in main dashboard
    sidebar_labels = [b.label for b in at.sidebar.button]
    assert not any("start" in lbl.lower() or "stop" in lbl.lower() for lbl in sidebar_labels)
    start_buttons = [b for b in at.button if b.label == "Start Capture"]
    stop_buttons = [b for b in at.button if b.label == "Stop Capture"]
    assert len(start_buttons) == 1
    assert len(stop_buttons) == 1

    # Verify all 4 KPI cards appear inside single-line compacted HTML (never raw indented blocks)
    kpi_blocks = [m.value for m in at.markdown if '<div class="kpi-grid">' in m.value]
    assert len(kpi_blocks) == 1
    for label in ("TOTAL PACKETS", "TCP PACKETS", "UDP PACKETS", "ICMP PACKETS"):
        assert label in kpi_blocks[0]

    for page in (
        "Dashboard",
        "Live Monitoring",
        "Packet Explorer",
        "Traffic Analytics",
        "Reports & Exports",
        "Settings",
        "About Project",
    ):
        nav_radio = [r for r in at.radio if r.label == "Navigation"][0]
        nav_radio.set_value(page).run()
        assert not at.exception, f"Exception on page {page}: {at.exception}"
        for md in at.markdown:
            if "<div" in md.value or "<style" in md.value:
                assert "\n    <" not in md.value, f"Indented raw HTML found on page {page}"
                assert "\n\n" not in md.value, f"Blank line inside HTML block on page {page}"
            # Verify no CommonMark 4-space indented code block accidentally wraps page prose
            for line in md.value.splitlines():
                assert not line.startswith("    **"), f"Indented Markdown prose on page {page}: {line}"
                assert not line.startswith("    ####"), f"Indented Markdown heading on page {page}: {line}"


def test_streamlit_start_stop_pagination_and_export_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Test Hero Start/Stop, real loopback capture, Packet Explorer pagination, and Exports."""
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("NETSLEUTH_CAPTURES_DIR", str(tmp_path / "captures"))
    monkeypatch.setenv("NETSLEUTH_REPORTS_DIR", str(tmp_path / "reports"))

    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=15)
    at.run()
    assert not at.exception

    # Select Loopback adapter if available so local socket sendto produces real traffic deterministically
    adapter_box = [sb for sb in at.selectbox if sb.label == "Select Adapter"][0]
    loopback_indices = [
        idx for idx, opt in enumerate(adapter_box.options) if "loopback" in str(opt).lower()
    ]
    if loopback_indices:
        adapter_box.select_index(loopback_indices[0]).run()

    # Test Hero Start Capture button
    start_btn = [b for b in at.button if b.label == "Start Capture"][0]
    start_btn.click().run()
    assert not at.exception

    if at.session_state["is_capturing"]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # Generate enough real local packets to span multiple pages (> 25)
            for idx in range(30):
                sock.sendto(f"ui-lifecycle-{idx}".encode("ascii"), ("127.0.0.1", 59998))
                time.sleep(0.01)
        finally:
            sock.close()
        time.sleep(0.5)

        stop_btn = [b for b in at.button if b.label == "Stop Capture"][0]
        stop_btn.click().run()
        assert not at.exception
        assert not at.session_state["is_capturing"]

    if at.session_state["live_analyzer"].total_packets > 0:
        # Test Packet Explorer pagination & filtering
        nav_radio = [r for r in at.radio if r.label == "Navigation"][0]
        nav_radio.set_value("Packet Explorer").run()
        assert not at.exception

        page_size_box = [sb for sb in at.selectbox if sb.label == "Rows / Page"][0]
        page_size_box.select_index(0).run()  # 25 rows per page
        assert not at.exception

        if at.session_state["live_analyzer"].total_packets > 25:
            next_btn = [b for b in at.button if b.label == "Next"][0]
            next_btn.click().run()
            assert not at.exception
            assert at.session_state["explorer_page"] == 2

        # Test Reports & Exports
        nav_radio = [r for r in at.radio if r.label == "Navigation"][0]
        nav_radio.set_value("Reports & Exports").run()
        assert not at.exception

        csv_btn = [b for b in at.button if b.label == "Save Metadata CSV"][0]
        csv_btn.click().run()
        assert not at.exception
        assert len(list((tmp_path / "captures").glob("*.csv"))) == 1

        rep_btn = [b for b in at.button if b.label == "Generate Session Report"][0]
        rep_btn.click().run()
        assert not at.exception
        assert len(list((tmp_path / "reports").glob("*.md"))) == 1


def test_phase1_syntax_and_dependencies():
    """Phase 1: Compile all project Python files and verify core dependencies import."""
    for fname in ("app.py", "sniffer.py", "analyzer.py"):
        py_compile.compile(str(PROJECT_ROOT / fname), doraise=True)

    import pandas  # noqa: F401
    import plotly  # noqa: F401
    import scapy  # noqa: F401
    import streamlit  # noqa: F401


def test_phase2_live_tcp_and_udp_capture_accuracy(tmp_path: Path):
    """Phase 2: Capture real local TCP and UDP packets and verify IP, protocol, size, and CSV."""
    env_ok, _ = check_capture_environment()
    if not env_ok:
        pytest.skip("Capture environment not available on this host.")

    interfaces = list_network_interfaces()
    loopback = [i for i in interfaces if "loopback" in i.name.lower() or i.ip_address == "127.0.0.1"]
    if not loopback:
        pytest.skip("Loopback interface not found.")

    sniffer = PacketSniffer()
    ok, msg = sniffer.start(loopback[0].device_name)
    if not ok:
        pytest.skip(f"Live capture could not start: {msg}")

    try:
        time.sleep(0.25)
        # Generate real TCP handshake/data on loopback
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        tcp_port = srv.getsockname()[1]

        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli.settimeout(2.0)
        cli.connect(("127.0.0.1", tcp_port))
        conn, _ = srv.accept()
        cli.sendall(b"tcp-audit-ping")
        _ = conn.recv(64)
        conn.close()
        cli.close()
        srv.close()

        # Generate real UDP datagrams on loopback to a bound local UDP listener
        udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_srv.bind(("127.0.0.1", 0))
        udp_port = udp_srv.getsockname()[1]
        udp_cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _ in range(5):
                udp_cli.sendto(b"udp-audit-ping", ("127.0.0.1", udp_port))
                time.sleep(0.03)
        finally:
            udp_cli.close()
            udp_srv.close()

        time.sleep(0.8)
    finally:
        stopped, stop_msg = sniffer.stop()
        assert stopped, stop_msg

    analyzer = PacketAnalyzer()
    drained = analyzer.drain_queue(sniffer.packet_queue)
    assert drained > 0
    df = analyzer.get_dataframe()
    assert "TCP" in set(df["Protocol"])
    assert "UDP" in set(df["Protocol"])
    assert all(sz > 0 for sz in df["Packet Size (Bytes)"])
    assert "127.0.0.1" in set(df["Source IP"])

    csv_path, _ = export_to_csv(df, output_dir=tmp_path / "captures")
    assert csv_path.exists()


def test_phase3_repeated_start_stop_and_bounded_memory():
    """Phase 3: Verify repeated Start/Stop cycles leave no thread leaks and memory stays bounded."""
    env_ok, _ = check_capture_environment()
    interfaces = list_network_interfaces()
    loopback = [i for i in interfaces if "loopback" in i.name.lower() or i.ip_address == "127.0.0.1"]
    if env_ok and loopback:
        sniffer = PacketSniffer()
        baseline_threads = threading.active_count()
        for _ in range(4):
            ok, _ = sniffer.start(loopback[0].device_name)
            if not ok:
                break
            time.sleep(0.15)
            stopped, _ = sniffer.stop()
            assert stopped
            assert not sniffer.is_running
        time.sleep(0.2)
        assert threading.active_count() <= baseline_threads + 1

    # Queue overflow drops safely without blocking
    bounded_sniffer = PacketSniffer(max_queue_size=5)
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80)
    for _ in range(20):
        bounded_sniffer._on_packet(pkt)
    assert bounded_sniffer.packet_queue.qsize() == 5
    assert bounded_sniffer.dropped_packets == 15

    # Analyzer buffer & timeline stay bounded under heavy ingestion
    analyzer = PacketAnalyzer(max_buffer_size=5000, max_timeline_seconds=60)
    base_sec = int(time.time()) - 120
    for idx in range(5500):
        analyzer.ingest_record(
            _make_record(base_sec + (idx % 121), "10.0.0.1", "10.0.0.2", "TCP", 1000 + idx, 443, 128)
        )
    assert len(analyzer.get_dataframe()) == 5000
    assert len(analyzer._per_second) <= 62


def test_phase4_error_conditions_and_unexpected_stop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Phase 4: Verify graceful error messages for missing Npcap, permission denied, empty CSV, and unexpected stop."""
    import sniffer as sniffer_mod

    # 1. Empty and invalid interfaces
    assert not validate_interface("")[0]
    assert not validate_interface("NONEXISTENT_ADAPTER_999")[0]

    # 2. Empty CSV export succeeds safely with header only
    empty_df = PacketAnalyzer().get_dataframe()
    empty_csv, csv_bytes = export_to_csv(empty_df, output_dir=tmp_path / "captures")
    assert empty_csv.exists()
    assert csv_bytes.decode("utf-8").strip() == ",".join(TABLE_COLUMNS)

    # 3. Npcap unavailable simulation
    monkeypatch.setattr(sniffer_mod.os.path, "isdir", lambda _p: False)
    monkeypatch.setattr(sniffer_mod.conf, "use_pcap", False)
    ok_env, msg_env = check_capture_environment()
    if sniffer_mod.platform.system() == "Windows":
        assert not ok_env
        assert "npcap" in msg_env.lower()

    # 4. Permission denied simulation
    monkeypatch.setattr(sniffer_mod, "check_capture_environment", lambda: (True, "ok"))
    monkeypatch.setattr(sniffer_mod, "validate_interface", lambda _d: (True, "ok"))

    class _PermDeniedSniffer:
        def __init__(self, **_kwargs):
            self.running = False
            self.thread = None
            self.exception = None

        def start(self):
            raise PermissionError("Access is denied")

    monkeypatch.setattr(sniffer_mod, "AsyncSniffer", _PermDeniedSniffer)
    s = PacketSniffer()
    started, err_msg = s.start("dummy_iface")
    assert not started
    assert "permission denied" in err_msg.lower()

    # 5. Unexpected capture stop detection
    class _FakeStoppedSniffer:
        running = False
        exception = RuntimeError("No such device")

    s2 = PacketSniffer()
    s2._sniffer = _FakeStoppedSniffer()
    s2._is_running = True
    s2._active_interface = "eth_test"
    assert not s2.is_running
    assert s2.last_error is not None
    assert "eth_test" in s2.last_error or "no such device" in s2.last_error.lower()


def test_phase6_security_and_privacy_static_scan():
    """Phase 6: Audit source files for payload inspection, hardcoded secrets, and unsafe execution."""
    forbidden_patterns = [
        r"\bhaslayer\s*\(\s*Raw\s*\)",
        r"\[\s*Raw\s*\]",
        r"\bshell\s*=\s*True\b",
        r"\beval\s*\(",
        r"\bexec\s*\(",
        r"\bpickle\.loads\b",
        r"\bimport\s+requests\b",
        r"\bimport\s+urllib\b",
        r"(?i)(api_key|secret_key|password|token)\s*=\s*['\"][^'\"]+['\"]",
    ]
    for fname in ("app.py", "sniffer.py", "analyzer.py", "demo_simulator.py"):
        src = (PROJECT_ROOT / fname).read_text(encoding="utf-8")
        for pat in forbidden_patterns:
            assert not re.search(pat, src), f"Security audit pattern matched in {fname}: {pat}"


def test_optimization_caching_accuracy_and_thread_isolation():
    """Verify sniffer has no Streamlit dependency and analyzer caching never serves stale data."""
    sniffer_src = (PROJECT_ROOT / "sniffer.py").read_text(encoding="utf-8")
    assert "import streamlit" not in sniffer_src
    assert "from streamlit" not in sniffer_src

    analyzer = PacketAnalyzer(max_buffer_size=100)
    sec = int(time.time())
    assert analyzer.get_recent_records(5) == []

    # Populate 3 packets and warm caches
    for i in range(3):
        analyzer.ingest_record(_make_record(sec, "10.0.0.1", "10.0.0.2", "TCP", 5000 + i, 443, 100))
    assert len(analyzer.get_recent_records(2)) == 2
    assert analyzer.get_recent_records(2)[0]["Source Port"] == "5002"
    df1 = analyzer.get_dataframe()
    assert len(df1) == 3
    assert analyzer.get_dataframe() is df1  # Cache hit on unchanged version

    # Ingest a 4th packet and verify caches invalidate immediately without stale results
    analyzer.ingest_record(_make_record(sec + 1, "10.0.0.9", "8.8.8.8", "UDP", 6000, 53, 80))
    df2 = analyzer.get_dataframe()
    assert len(df2) == 4
    assert df2.iloc[0]["Source IP"] == "10.0.0.9"
    top_src, _ = analyzer.get_top_talkers(5)
    assert "10.0.0.9" in set(top_src["Source IP"])

    # Verify duplicate thread guard if a background thread is still alive
    s = PacketSniffer()

    class _AliveDummyThread:
        def is_alive(self):
            return True

        def join(self, timeout=None):
            return None

    s._thread = _AliveDummyThread()
    ok, msg = s.start(list_network_interfaces()[0].device_name) if list_network_interfaces() else (False, "stopping")
    if list_network_interfaces():
        assert not ok
        assert "stopping" in msg.lower() or "previous capture" in msg.lower()


def test_cloud_demo_mode_avoids_scapy_and_renders_full_dashboard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify NETSLEUTH_DEMO_MODE=true skips Scapy imports, displays demo labels, and runs all UI features."""
    from streamlit.testing.v1 import AppTest

    # 1. Verify in a clean subprocess that importing app in Demo Mode never imports scapy or sniffer
    env = os.environ.copy()
    env["NETSLEUTH_DEMO_MODE"] = "true"
    probe_code = (
        f"import sys; sys.path.insert(0, {repr(str(PROJECT_ROOT))}); "
        "import app; "
        "assert app.IS_DEMO_MODE is True; "
        "assert 'sniffer' not in sys.modules; "
        "assert not any(m == 'scapy' or m.startswith('scapy.') for m in sys.modules); "
        "print('DEMO_NO_SCAPY_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "DEMO_NO_SCAPY_OK" in proc.stdout

    # 2. Verify full Streamlit UI workflow in Demo Mode
    monkeypatch.setenv("NETSLEUTH_DEMO_MODE", "true")
    monkeypatch.setenv("NETSLEUTH_CAPTURES_DIR", str(tmp_path / "captures"))
    monkeypatch.setenv("NETSLEUTH_REPORTS_DIR", str(tmp_path / "reports"))

    at = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=15)
    at.run()
    assert not at.exception
    assert at.session_state["live_analyzer"].total_packets > 0

    all_md = "\n".join(m.value for m in at.markdown)
    assert "DEMO MODE" in all_md and "SIMULATED DATA" in all_md

    # Start & stop simulated capture
    start_btn = [b for b in at.button if b.label == "Start Capture"][0]
    start_btn.click().run()
    assert not at.exception
    assert at.session_state["is_capturing"]
    time.sleep(0.95)
    stop_btn = [b for b in at.button if b.label == "Stop Capture"][0]
    stop_btn.click().run()
    assert not at.exception
    assert not at.session_state["is_capturing"]

    # Trigger simulated fan-out burst and verify Investigation Panel renders
    burst_btn = [b for b in at.sidebar.button if b.label == "Simulate Fan-Out Event"][0]
    burst_btn.click().run()
    assert not at.exception
    assert any('<div class="inv-panel' in m.value for m in at.markdown)

    # Navigate all 7 pages cleanly
    for page in (
        "Dashboard",
        "Live Monitoring",
        "Packet Explorer",
        "Traffic Analytics",
        "Reports & Exports",
        "Settings",
        "About Project",
    ):
        nav_radio = [r for r in at.radio if r.label == "Navigation"][0]
        nav_radio.set_value(page).run()
        assert not at.exception, f"Demo Mode exception on page {page}: {at.exception}"

    # Verify CSV and Session Report exports work in Demo Mode
    nav_radio = [r for r in at.radio if r.label == "Navigation"][0]
    nav_radio.set_value("Reports & Exports").run()
    csv_btn = [b for b in at.button if b.label == "Save Metadata CSV"][0]
    csv_btn.click().run()
    assert len(list((tmp_path / "captures").glob("*.csv"))) == 1

    rep_btn = [b for b in at.button if b.label == "Generate Session Report"][0]
    rep_btn.click().run()
    reports = list((tmp_path / "reports").glob("*.md"))
    assert len(reports) == 1
    assert "Cloud Demo Mode (Simulated Packet Data)" in reports[0].read_text(encoding="utf-8")

