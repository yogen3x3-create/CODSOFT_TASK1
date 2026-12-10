"""Unit tests for PacketScope backend analyzer using synthetic Scapy packets."""

from __future__ import annotations

import threading
import time
import unittest
from unittest.mock import patch

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPv6,
    Raw,
)
from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6ND_NS

from analyzer import (
    MAX_ALLOWED_PAYLOAD_BYTES,
    CapturePermissionError,
    CaptureValidationError,
    InterfaceNotFoundError,
    NpcapNotAvailableError,
    PacketCaptureManager,
    filter_packets,
    format_hex_payload,
    list_network_interfaces,
    packets_to_csv_bytes,
    parse_packet,
    resolve_network_interface,
    summarize_packets,
)


class _DummyInterface:
    """Minimal Scapy-like interface object for isolated manager tests."""

    def __init__(self, name: str = "Ethernet 2", network_name: str = r"\Device\NPF_{TEST}"):
        self.name = name
        self.network_name = network_name
        self.description = "Test Adapter"
        self.ip = "192.168.1.10"
        self.ips = ["192.168.1.10"]
        self.mac = "00:11:22:33:44:55"


class _FakeSniffer:
    """Fake AsyncSniffer for deterministic thread-safe manager tests."""

    def __init__(
        self,
        packets_to_emit=None,
        startup_exception: Exception | None = None,
        emit_delay: float = 0.02,
        **kwargs,
    ) -> None:
        self.packets_to_emit = list(packets_to_emit or [])
        self.startup_exception = startup_exception
        self.emit_delay = emit_delay
        self.prn = kwargs.get("prn")
        self.count = int(kwargs.get("count", 0) or 0)
        self.started_callback = kwargs.get("started_callback")
        self.running = False
        self.exception: Exception | None = None
        self.thread: threading.Thread | None = None
        self._stop = threading.Event()

    def start(self) -> None:
        def _run() -> None:
            if self.startup_exception is not None:
                self.exception = self.startup_exception
                return
            self.running = True
            if self.started_callback:
                self.started_callback()
            emitted = 0
            for pkt in self.packets_to_emit:
                if self._stop.is_set():
                    break
                if self.prn:
                    self.prn(pkt)
                emitted += 1
                if self.count > 0 and emitted >= self.count:
                    break
                self._stop.wait(timeout=self.emit_delay)
            if not self.packets_to_emit:
                # Stay idle until stopped so stop_capture/duration can be tested
                self._stop.wait(timeout=5.0)
            self.running = False

        self.thread = threading.Thread(target=_run, daemon=True)
        self.thread.start()

    def stop(self, join: bool = True) -> None:
        self._stop.set()
        self.running = False
        if join and self.thread is not None:
            self.thread.join(timeout=2.0)


class TestPacketParsing(unittest.TestCase):
    """Verify protocol identification and field extraction on synthetic packets."""

    def test_ipv4_tcp_packet_default_hides_payload(self) -> None:
        secret = b"Authorization: Bearer super_secret_token"
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="93.184.216.34")
            / TCP(sport=54321, dport=443, flags="PA")
            / Raw(load=secret)
        )
        parsed = parse_packet(pkt, packet_id=1)

        self.assertEqual(parsed["packet_id"], 1)
        self.assertEqual(parsed["ip_version"], "IPv4")
        self.assertEqual(parsed["protocol"], "TCP")
        self.assertEqual(parsed["transport_protocol"], "TCP")
        self.assertEqual(parsed["src_ip"], "10.0.0.5")
        self.assertEqual(parsed["dst_ip"], "93.184.216.34")
        self.assertEqual(parsed["src_port"], 54321)
        self.assertEqual(parsed["dst_port"], 443)
        self.assertEqual(parsed["packet_length"], len(pkt))
        self.assertEqual(parsed["payload_length"], len(secret))
        self.assertEqual(parsed["payload_hex"], "")
        self.assertIn("PA", parsed["info"])

    def test_ipv4_udp_packet(self) -> None:
        pkt = (
            Ether()
            / IP(src="192.168.1.20", dst="192.168.1.1")
            / UDP(sport=50000, dport=123)
            / Raw(load=b"\x1b" + b"\x00" * 47)
        )
        parsed = parse_packet(pkt, packet_id=2)

        self.assertEqual(parsed["protocol"], "UDP")
        self.assertEqual(parsed["transport_protocol"], "UDP")
        self.assertEqual(parsed["src_port"], 50000)
        self.assertEqual(parsed["dst_port"], 123)
        self.assertEqual(parsed["payload_length"], 48)

    def test_ipv6_tcp_packet(self) -> None:
        pkt = (
            Ether()
            / IPv6(src="fe80::1", dst="2001:4860:4860::8888")
            / TCP(sport=44000, dport=80, flags="S")
        )
        parsed = parse_packet(pkt, packet_id=3)

        self.assertEqual(parsed["ip_version"], "IPv6")
        self.assertEqual(parsed["protocol"], "TCP")
        self.assertEqual(parsed["src_ip"], "fe80::1")
        self.assertEqual(parsed["dst_ip"], "2001:4860:4860::8888")
        self.assertEqual(parsed["src_port"], 44000)
        self.assertEqual(parsed["dst_port"], 80)

    def test_icmp_packet(self) -> None:
        pkt = Ether() / IP(src="192.168.1.5", dst="8.8.8.8") / ICMP(type=8, code=0)
        parsed = parse_packet(pkt, packet_id=4)

        self.assertEqual(parsed["protocol"], "ICMP")
        self.assertEqual(parsed["transport_protocol"], "")
        self.assertIsNone(parsed["src_port"])
        self.assertIsNone(parsed["dst_port"])
        self.assertIn("Echo Request", parsed["info"])

    def test_icmpv6_packets(self) -> None:
        echo_pkt = (
            Ether()
            / IPv6(src="fe80::10", dst="ff02::1")
            / ICMPv6EchoRequest(data=b"ping")
        )
        nd_pkt = (
            Ether()
            / IPv6(src="fe80::10", dst="ff02::1:ff00:1")
            / ICMPv6ND_NS(tgt="fe80::1")
        )

        parsed_echo = parse_packet(echo_pkt, packet_id=5)
        parsed_nd = parse_packet(nd_pkt, packet_id=6)

        self.assertEqual(parsed_echo["protocol"], "ICMPv6")
        self.assertEqual(parsed_echo["ip_version"], "IPv6")
        self.assertEqual(parsed_nd["protocol"], "ICMPv6")
        self.assertIsNone(parsed_nd["src_port"])

    def test_arp_packet(self) -> None:
        pkt = Ether() / ARP(op=1, psrc="192.168.1.10", pdst="192.168.1.1")
        parsed = parse_packet(pkt, packet_id=7)

        self.assertEqual(parsed["protocol"], "ARP")
        self.assertEqual(parsed["ip_version"], "ARP")
        self.assertEqual(parsed["src_ip"], "192.168.1.10")
        self.assertEqual(parsed["dst_ip"], "192.168.1.1")
        self.assertIsNone(parsed["src_port"])
        self.assertIn("who-has", parsed["info"])

    def test_dns_over_udp_and_tcp(self) -> None:
        dns_udp = (
            Ether()
            / IP(src="192.168.1.10", dst="1.1.1.1")
            / UDP(sport=55123, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com"))
        )
        dns_tcp = (
            Ether()
            / IP(src="1.1.1.1", dst="192.168.1.10")
            / TCP(sport=53, dport=55124, flags="PA")
            / DNS(qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34"))
        )

        parsed_udp = parse_packet(dns_udp, packet_id=8)
        parsed_tcp = parse_packet(dns_tcp, packet_id=9)

        self.assertEqual(parsed_udp["protocol"], "DNS")
        self.assertEqual(parsed_udp["transport_protocol"], "UDP")
        self.assertIn("DNS Query", parsed_udp["info"])
        self.assertEqual(parsed_tcp["protocol"], "DNS")
        self.assertEqual(parsed_tcp["transport_protocol"], "TCP")
        self.assertIn("DNS Response", parsed_tcp["info"])

    def test_raw_ipv4_ipv6_and_other_frames(self) -> None:
        raw_v4 = Ether() / IP(src="10.1.1.1", dst="10.1.1.2", proto=47)
        raw_v6 = Ether() / IPv6(src="::1", dst="::1", nh=59)
        non_ip = Ether(type=0x88CC) / Raw(load=b"\x02\x07")

        self.assertEqual(parse_packet(raw_v4)["protocol"], "IPv4")
        self.assertEqual(parse_packet(raw_v6)["protocol"], "IPv6")
        self.assertEqual(parse_packet(non_ip)["protocol"], "Other")

    def test_optional_limited_hex_payload_and_truncation(self) -> None:
        data = bytes(range(100))
        pkt = Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=1111, dport=2222) / Raw(load=data)

        disabled = parse_packet(pkt, include_payload=False)
        self.assertEqual(disabled["payload_hex"], "")

        enabled = parse_packet(pkt, include_payload=True, max_payload_bytes=16)
        self.assertTrue(enabled["payload_hex"].startswith("00 01 02 03"))
        self.assertIn("(+84 bytes truncated)", enabled["payload_hex"])

        clamped = format_hex_payload(bytes(200), max_bytes=999)
        self.assertIn(f"(+{200 - MAX_ALLOWED_PAYLOAD_BYTES} bytes truncated)", clamped)


class TestSummaryFilterAndExport(unittest.TestCase):
    """Verify packet aggregation, protocol/IP filtering, and safe CSV export."""

    def setUp(self) -> None:
        self.records = [
            parse_packet(
                Ether() / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")),
                packet_id=1,
            ),
            parse_packet(
                Ether() / IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51001, dport=443, flags="S"),
                packet_id=2,
            ),
            parse_packet(
                Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / ICMP(type=8, code=0),
                packet_id=3,
            ),
        ]

    def test_summarize_packets(self) -> None:
        summary = summarize_packets(self.records)
        self.assertEqual(summary["total_packets"], 3)
        self.assertEqual(summary["tcp_count"], 1)
        self.assertEqual(summary["udp_count"], 1)  # DNS over UDP counts as UDP transport
        self.assertEqual(summary["protocol_counts"], {"DNS": 1, "TCP": 1, "ICMP": 1})
        self.assertEqual(summary["top_src_ips"][0], ("10.0.0.1", 2))

    def test_filter_packets_by_protocol_and_ip(self) -> None:
        only_dns = filter_packets(self.records, protocols=["DNS"])
        self.assertEqual(len(only_dns), 1)
        self.assertEqual(only_dns[0]["packet_id"], 1)

        ip_match = filter_packets(self.records, ip_query="93.184")
        self.assertEqual(len(ip_match), 1)
        self.assertEqual(ip_match[0]["packet_id"], 2)

        combined = filter_packets(self.records, protocols=["TCP", "ICMP"], ip_query="10.0.0.2")
        self.assertEqual(len(combined), 1)
        self.assertEqual(combined[0]["packet_id"], 3)

    def test_csv_export_excludes_payload_by_default(self) -> None:
        csv_text = packets_to_csv_bytes(self.records, include_payload=False).decode("utf-8")
        self.assertNotIn("payload_hex", csv_text.splitlines()[0])
        self.assertIn("10.0.0.1", csv_text)

        csv_with_payload = packets_to_csv_bytes(self.records, include_payload=True).decode("utf-8")
        self.assertIn("payload_hex", csv_with_payload.splitlines()[0])


class TestErrorHandlingAndCaptureManager(unittest.TestCase):
    """Verify Npcap/interface/permission error handling and thread-safe capture."""

    def test_missing_npcap_error(self) -> None:
        mgr = PacketCaptureManager(
            npcap_checker=lambda: (False, "Npcap is not installed."),
            interface_resolver=lambda _: _DummyInterface(),
        )
        with self.assertRaises(NpcapNotAvailableError):
            mgr.start_capture("Ethernet 2", duration=5, max_packets=10)
        self.assertEqual(mgr.get_status()["status"], "Error")
        self.assertIn("Npcap", mgr.get_status()["error_message"])

    def test_invalid_interface_error(self) -> None:
        with self.assertRaises(InterfaceNotFoundError):
            resolve_network_interface("")
        with self.assertRaises(InterfaceNotFoundError):
            resolve_network_interface("NonExistentAdapter_XYZ_999")

    def test_validation_errors(self) -> None:
        mgr = PacketCaptureManager(
            npcap_checker=lambda: (True, "OK"),
            interface_resolver=lambda _: _DummyInterface(),
        )
        with self.assertRaises(CaptureValidationError):
            mgr.start_capture("Ethernet 2", duration=0, max_packets=10)
        with self.assertRaises(CaptureValidationError):
            mgr.start_capture("Ethernet 2", duration=5, max_packets=-1)

    def test_permission_error_translated_gracefully(self) -> None:
        perm_err = OSError(
            r"\Device\NPF_Loopback: You don't have permission to perform this capture "
            '(The helper program for "Admin-only Mode" must be allowed)'
        )
        mgr = PacketCaptureManager(
            sniffer_factory=lambda **kw: _FakeSniffer(startup_exception=perm_err, **kw),
            npcap_checker=lambda: (True, "OK"),
            interface_resolver=lambda _: _DummyInterface(),
        )
        with self.assertRaises(CapturePermissionError):
            mgr.start_capture("Ethernet 2", duration=5, max_packets=10)
        status = mgr.get_status()
        self.assertEqual(status["status"], "Error")
        self.assertIn("Permission denied", status["error_message"])

    def test_empty_capture_produces_graceful_warning(self) -> None:
        mgr = PacketCaptureManager(
            sniffer_factory=lambda **kw: _FakeSniffer(packets_to_emit=[], **kw),
            npcap_checker=lambda: (True, "OK"),
            interface_resolver=lambda _: _DummyInterface(),
        )
        mgr.start_capture("Ethernet 2", duration=5, max_packets=10)
        self.assertTrue(mgr.is_running)
        mgr.stop_capture()
        status = mgr.get_status()
        self.assertFalse(mgr.is_running)
        self.assertEqual(status["status"], "Stopped")
        self.assertEqual(status["packet_count"], 0)
        self.assertIsNotNone(status["warning_message"])

    def test_capture_lifecycle_and_clear(self) -> None:
        pkts = [
            Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S"),
            Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / UDP(sport=5353, dport=5353),
            Ether() / ARP(op=1, psrc="10.0.0.1", pdst="10.0.0.2"),
        ]
        mgr = PacketCaptureManager(
            sniffer_factory=lambda **kw: _FakeSniffer(packets_to_emit=pkts, emit_delay=0.05, **kw),
            npcap_checker=lambda: (True, "OK"),
            interface_resolver=lambda _: _DummyInterface(),
        )
        mgr.start_capture("Ethernet 2", duration=5, max_packets=2)

        # Wait briefly for completion at max_packets=2
        deadline = time.monotonic() + 2.0
        while mgr.is_running and time.monotonic() < deadline:
            time.sleep(0.03)

        status = mgr.get_status()
        self.assertEqual(status["status"], "Completed")
        self.assertEqual(status["packet_count"], 2)
        self.assertEqual(len(mgr.get_dataframe()), 2)

        mgr.clear_capture()
        self.assertEqual(mgr.get_status()["status"], "Idle")
        self.assertEqual(mgr.get_status()["packet_count"], 0)

    def test_clear_while_running_raises_and_duration_timeout_completes(self) -> None:
        mgr = PacketCaptureManager(
            sniffer_factory=lambda **kw: _FakeSniffer(packets_to_emit=[], **kw),
            npcap_checker=lambda: (True, "OK"),
            interface_resolver=lambda _: _DummyInterface(),
        )
        mgr.start_capture("Ethernet 2", duration=1, max_packets=10)
        with self.assertRaises(CaptureValidationError):
            mgr.clear_capture()

        deadline = time.monotonic() + 3.0
        while mgr.is_running and time.monotonic() < deadline:
            time.sleep(0.05)

        status = mgr.get_status()
        self.assertFalse(mgr.is_running)
        self.assertEqual(status["status"], "Completed")
        self.assertIsNotNone(status["warning_message"])

    def test_list_interfaces_when_empty(self) -> None:
        with patch("analyzer.conf") as mock_conf:
            mock_conf.ifaces = {}
            self.assertEqual(list_network_interfaces(), [])


if __name__ == "__main__":
    unittest.main()
