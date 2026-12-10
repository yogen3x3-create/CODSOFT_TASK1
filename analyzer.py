"""Backend packet capture and protocol analysis engine for PacketScope.

Uses Scapy with Npcap on Windows (or libpcap on POSIX) to capture live network
packets on an explicitly selected, authorized interface and extract structured,
privacy-preserving metadata.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import io
import os
import sys
import threading
import time
from typing import Any, Callable

import pandas as pd
from scapy.all import ARP, DNS, ICMP, IP, IPv6, TCP, UDP, AsyncSniffer, Packet, Raw, conf
from scapy.error import Scapy_Exception
from scapy.layers.inet6 import _ICMPv6

SUPPORTED_PROTOCOLS: tuple[str, ...] = (
    "DNS",
    "TCP",
    "UDP",
    "ICMP",
    "ICMPv6",
    "ARP",
    "IPv4",
    "IPv6",
    "Other",
)

PACKET_COLUMNS: tuple[str, ...] = (
    "packet_id",
    "timestamp",
    "timestamp_epoch",
    "ip_version",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "transport_protocol",
    "packet_length",
    "payload_length",
    "info",
    "payload_hex",
)

DEFAULT_MAX_PAYLOAD_BYTES = 64
MAX_ALLOWED_PAYLOAD_BYTES = 128

_ARP_OP_NAMES: dict[int, str] = {
    1: "who-has (Request)",
    2: "is-at (Reply)",
}

_ICMP_TYPE_NAMES: dict[int, str] = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo Request",
    9: "Router Advertisement",
    10: "Router Solicitation",
    11: "Time Exceeded",
    12: "Parameter Problem",
}


class PacketScopeError(Exception):
    """Base exception for PacketScope capture and analysis errors."""


class NpcapNotAvailableError(PacketScopeError):
    """Raised when Npcap / libpcap capture support is unavailable."""


class InterfaceNotFoundError(PacketScopeError):
    """Raised when a requested network interface cannot be resolved."""


class CapturePermissionError(PacketScopeError):
    """Raised when the process lacks privileges to capture on an interface."""


class CaptureValidationError(PacketScopeError):
    """Raised when capture configuration or state transitions are invalid."""


def check_npcap_available() -> tuple[bool, str]:
    """Check whether Npcap/libpcap packet capture support is available.

    Returns:
        A tuple ``(is_available, message)``.
    """
    if not getattr(conf, "use_pcap", False):
        return (
            False,
            "Scapy pcap capture is disabled (Npcap/libpcap not detected). "
            "Install Npcap with WinPcap API-compatible mode and restart.",
        )

    if sys.platform.startswith("win"):
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        npcap_dll = os.path.join(system_root, "System32", "Npcap", "wpcap.dll")
        legacy_dll = os.path.join(system_root, "System32", "wpcap.dll")
        if not (os.path.exists(npcap_dll) or os.path.exists(legacy_dll)):
            return (
                False,
                "Npcap runtime (wpcap.dll) was not found. "
                "Please install Npcap and ensure the Npcap service is running.",
            )

    return True, "Npcap/libpcap capture support detected."


def _is_loopback_iface(name: str, description: str, network_name: str) -> bool:
    """Return True if interface metadata represents a loopback adapter."""
    combined = f"{name} {description} {network_name}".lower()
    return "loopback" in combined or "npf_loopback" in combined


def _extract_iface_ips(iface: Any) -> list[str]:
    """Extract unique IPv4/IPv6 strings from a Scapy NetworkInterface object."""
    ips: list[str] = []
    raw_ips = getattr(iface, "ips", None)
    if isinstance(raw_ips, dict):
        for family_ips in raw_ips.values():
            if isinstance(family_ips, (list, tuple, set)):
                ips.extend(str(ip) for ip in family_ips if ip)
    elif isinstance(raw_ips, (list, tuple, set)):
        ips.extend(str(ip) for ip in raw_ips if ip)

    primary_ip = getattr(iface, "ip", None)
    if primary_ip and str(primary_ip) not in ips:
        ips.insert(0, str(primary_ip))

    # Preserve order while deduplicating
    seen: set[str] = set()
    unique_ips: list[str] = []
    for ip in ips:
        if ip and ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)
    return unique_ips


def _build_interface_record(iface: Any) -> dict[str, Any]:
    """Convert a Scapy NetworkInterface into a normalized dictionary."""
    name = str(getattr(iface, "name", "") or "").strip()
    description = str(getattr(iface, "description", "") or "").strip()
    network_name = str(getattr(iface, "network_name", "") or name).strip()
    mac = str(getattr(iface, "mac", "") or "").strip()
    ips = _extract_iface_ips(iface)
    primary_ip = next(
        (ip for ip in ips if "." in ip and not ip.startswith("169.254.")),
        ips[0] if ips else "",
    )
    is_loopback = _is_loopback_iface(name, description, network_name)

    label_name = name or description or network_name
    if primary_ip and description and description != label_name:
        display_label = f"{label_name} ({primary_ip}) - {description}"
    elif primary_ip:
        display_label = f"{label_name} ({primary_ip})"
    elif description and description != label_name:
        display_label = f"{label_name} - {description}"
    else:
        display_label = label_name

    return {
        "name": name or network_name,
        "description": description,
        "network_name": network_name,
        "ip": primary_ip,
        "ips": ips,
        "mac": mac,
        "is_loopback": is_loopback,
        "display_label": display_label,
    }


def list_network_interfaces(include_loopback: bool = True) -> list[dict[str, Any]]:
    """Detect available Scapy network interfaces.

    Args:
        include_loopback: Whether to include loopback adapters in the result.

    Returns:
        Sorted list of interface metadata dictionaries.
    """
    ifaces_map = getattr(conf, "ifaces", None)
    if not ifaces_map:
        return []

    if len(ifaces_map) == 0 and hasattr(ifaces_map, "reload"):
        try:
            ifaces_map.reload()
        except Exception:
            return []

    records: list[dict[str, Any]] = []
    seen_network_names: set[str] = set()
    for iface in list(ifaces_map.values()):
        record = _build_interface_record(iface)
        if not include_loopback and record["is_loopback"]:
            continue
        key = record["network_name"] or record["name"]
        if key in seen_network_names:
            continue
        seen_network_names.add(key)
        records.append(record)

    records.sort(
        key=lambda item: (
            item["is_loopback"],
            not (bool(item["ip"]) and "." in item["ip"] and not item["ip"].startswith("169.254.")),
            not bool(item["ip"]),
            item["name"].lower(),
        )
    )
    return records


def resolve_network_interface(interface: str) -> Any:
    """Resolve an interface name, network device name, or description.

    Args:
        interface: User-selected interface name, ``network_name``, or description.

    Returns:
        The matching Scapy ``NetworkInterface`` object.

    Raises:
        InterfaceNotFoundError: If the interface is empty or not detected.
    """
    if not isinstance(interface, str) or not interface.strip():
        raise InterfaceNotFoundError("Please select a valid network interface.")

    target = interface.strip()
    ifaces_map = getattr(conf, "ifaces", None)
    if not ifaces_map:
        raise InterfaceNotFoundError(
            "No network interfaces are available. Ensure Npcap is installed and running."
        )

    candidates = list(ifaces_map.values())
    for iface in candidates:
        if target in (
            getattr(iface, "network_name", None),
            getattr(iface, "name", None),
            getattr(iface, "description", None),
        ):
            return iface

    lowered = target.lower()
    for iface in candidates:
        name = str(getattr(iface, "name", "") or "").lower()
        net_name = str(getattr(iface, "network_name", "") or "").lower()
        desc = str(getattr(iface, "description", "") or "").lower()
        if lowered in (name, net_name, desc):
            return iface

    raise InterfaceNotFoundError(
        f"Network interface '{target}' was not found among detected capture adapters."
    )


def format_hex_payload(
    raw_bytes: bytes, max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
) -> str:
    """Format a bounded slice of payload bytes into uppercase hexadecimal pairs.

    Args:
        raw_bytes: Raw payload bytes.
        max_bytes: Maximum number of bytes to expose (clamped to 1..128).

    Returns:
        Formatted hex string, or ``""`` when ``raw_bytes`` is empty.
    """
    if not raw_bytes:
        return ""

    bounded = max(1, min(int(max_bytes), MAX_ALLOWED_PAYLOAD_BYTES))
    preview = raw_bytes[:bounded]
    hex_str = " ".join(f"{byte:02X}" for byte in preview)
    if len(raw_bytes) > bounded:
        hex_str += f" ... (+{len(raw_bytes) - bounded} bytes truncated)"
    return hex_str


def _find_icmpv6_layer(packet: Packet) -> Packet | None:
    """Return the first ICMPv6 layer inside a Scapy packet, if present."""
    for layer in packet.iterpayloads():
        if isinstance(layer, _ICMPv6):
            return layer
    return None


def _extract_payload_bytes(packet: Packet) -> bytes:
    """Extract upper-layer payload bytes safely from a Scapy packet."""
    if packet.haslayer(Raw):
        return bytes(packet[Raw].load)
    if packet.haslayer(DNS):
        return bytes(packet[DNS])
    if packet.haslayer(TCP):
        return bytes(packet[TCP].payload)
    if packet.haslayer(UDP):
        return bytes(packet[UDP].payload)
    if packet.haslayer(ICMP):
        return bytes(packet[ICMP].payload)

    icmpv6_layer = _find_icmpv6_layer(packet)
    if icmpv6_layer is not None:
        return bytes(icmpv6_layer.payload)
    if packet.haslayer(IP):
        return bytes(packet[IP].payload)
    if packet.haslayer(IPv6):
        return bytes(packet[IPv6].payload)
    return b""


def identify_protocol(packet: Packet) -> tuple[str, str]:
    """Identify the primary display protocol and transport protocol of a packet.

    Args:
        packet: Scapy packet instance.

    Returns:
        Tuple ``(protocol, transport_protocol)``.
    """
    has_tcp = packet.haslayer(TCP)
    has_udp = packet.haslayer(UDP)
    transport = "TCP" if has_tcp else ("UDP" if has_udp else "")

    if packet.haslayer(DNS):
        return "DNS", transport
    if packet.haslayer(ARP):
        return "ARP", ""
    if packet.haslayer(ICMP):
        return "ICMP", ""
    if _find_icmpv6_layer(packet) is not None:
        return "ICMPv6", ""
    if has_tcp:
        return "TCP", "TCP"
    if has_udp:
        return "UDP", "UDP"
    if packet.haslayer(IP):
        return "IPv4", ""
    if packet.haslayer(IPv6):
        return "IPv6", ""
    return "Other", ""


def _build_packet_info(packet: Packet, protocol: str) -> str:
    """Build a concise, non-sensitive protocol summary for a packet."""
    if protocol == "DNS" and packet.haslayer(DNS):
        dns_layer = packet[DNS]
        kind = "Response" if getattr(dns_layer, "qr", 0) else "Query"
        qdcount = int(getattr(dns_layer, "qdcount", 0) or 0)
        ancount = int(getattr(dns_layer, "ancount", 0) or 0)
        if kind == "Response":
            return f"DNS {kind} (questions={qdcount}, answers={ancount})"
        return f"DNS {kind} (questions={qdcount})"

    if protocol == "TCP" and packet.haslayer(TCP):
        flags = str(packet[TCP].flags)
        return f"TCP Flags [{flags}]"

    if protocol == "UDP" and packet.haslayer(UDP):
        return f"UDP Datagram ({int(packet[UDP].len or 0)} B)"

    if protocol == "ICMP" and packet.haslayer(ICMP):
        icmp_type = int(packet[ICMP].type)
        icmp_code = int(packet[ICMP].code)
        type_name = _ICMP_TYPE_NAMES.get(icmp_type, f"Type {icmp_type}")
        return f"ICMP {type_name} (type={icmp_type}, code={icmp_code})"

    if protocol == "ICMPv6":
        icmpv6_layer = _find_icmpv6_layer(packet)
        if icmpv6_layer is not None:
            layer_name = getattr(icmpv6_layer, "name", "ICMPv6")
            icmp_type = getattr(icmpv6_layer, "type", None)
            icmp_code = getattr(icmpv6_layer, "code", None)
            if icmp_type is not None:
                return f"{layer_name} (type={icmp_type}, code={icmp_code})"
            return str(layer_name)

    if protocol == "ARP" and packet.haslayer(ARP):
        op_code = int(getattr(packet[ARP], "op", 0) or 0)
        op_label = _ARP_OP_NAMES.get(op_code, f"op={op_code}")
        return f"ARP {op_label}"

    if protocol == "IPv4" and packet.haslayer(IP):
        return f"IPv4 Packet (proto={packet[IP].proto}, ttl={packet[IP].ttl})"

    if protocol == "IPv6" and packet.haslayer(IPv6):
        return f"IPv6 Packet (nh={packet[IPv6].nh}, hlim={packet[IPv6].hlim})"

    return "Non-IP Link Frame"


def parse_packet(
    packet: Packet,
    packet_id: int | None = None,
    include_payload: bool = False,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> dict[str, Any]:
    """Parse a Scapy packet into structured metadata.

    Payload bytes are never stored unless ``include_payload=True`` is explicitly
    requested for authorized test traffic inspection.

    Args:
        packet: Scapy ``Packet`` to inspect.
        packet_id: Optional sequential packet identifier.
        include_payload: Whether to include a bounded hex preview of payload bytes.
        max_payload_bytes: Maximum payload bytes to format when enabled.

    Returns:
        Dictionary of extracted packet attributes.
    """
    raw_time = getattr(packet, "time", None)
    epoch = float(raw_time) if raw_time is not None else time.time()
    timestamp_str = datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    protocol, transport_protocol = identify_protocol(packet)

    ip_version = "N/A"
    src_ip = "N/A"
    dst_ip = "N/A"
    if packet.haslayer(IP):
        ip_version = "IPv4"
        src_ip = str(packet[IP].src)
        dst_ip = str(packet[IP].dst)
    elif packet.haslayer(IPv6):
        ip_version = "IPv6"
        src_ip = str(packet[IPv6].src)
        dst_ip = str(packet[IPv6].dst)
    elif packet.haslayer(ARP):
        ip_version = "ARP"
        src_ip = str(packet[ARP].psrc)
        dst_ip = str(packet[ARP].pdst)

    src_port: int | None = None
    dst_port: int | None = None
    if packet.haslayer(TCP):
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
    elif packet.haslayer(UDP):
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)

    payload_bytes = _extract_payload_bytes(packet)
    packet_length = len(packet)
    payload_length = len(payload_bytes)
    info = _build_packet_info(packet, protocol)
    payload_hex = (
        format_hex_payload(payload_bytes, max_bytes=max_payload_bytes)
        if include_payload
        else ""
    )

    return {
        "packet_id": packet_id,
        "timestamp": timestamp_str,
        "timestamp_epoch": epoch,
        "ip_version": ip_version,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "transport_protocol": transport_protocol,
        "packet_length": packet_length,
        "payload_length": payload_length,
        "info": info,
        "payload_hex": payload_hex,
    }


def _classify_capture_exception(exc: Exception, interface_label: str) -> PacketScopeError:
    """Translate low-level Scapy/Npcap exceptions into actionable errors."""
    msg = str(exc)
    lowered = msg.lower()

    if isinstance(exc, PacketScopeError):
        return exc

    if (
        isinstance(exc, PermissionError)
        or "permission" in lowered
        or "admin-only" in lowered
        or "access is denied" in lowered
        or "privilege" in lowered
    ):
        return CapturePermissionError(
            f"Permission denied while opening '{interface_label}'. "
            "Run PacketScope from an elevated (Administrator) terminal or ensure "
            "Npcap non-admin capture permissions are configured."
        )

    if (
        "wpcap" in lowered
        or "npcap" in lowered
        or "winpcap" in lowered
        or "pcap" in lowered
    ):
        return NpcapNotAvailableError(
            f"Npcap capture initialization failed: {msg}. "
            "Verify that Npcap is installed and its service is running."
        )

    if (
        "not found" in lowered
        or "no such device" in lowered
        or "cannot find the device" in lowered
    ):
        return InterfaceNotFoundError(
            f"Interface '{interface_label}' is unavailable or invalid: {msg}"
        )

    return PacketScopeError(f"Packet capture failed on '{interface_label}': {msg}")


class PacketCaptureManager:
    """Thread-safe controller for asynchronous Scapy packet capture sessions."""

    def __init__(
        self,
        sniffer_factory: Callable[..., Any] = AsyncSniffer,
        npcap_checker: Callable[[], tuple[bool, str]] = check_npcap_available,
        interface_resolver: Callable[[str], Any] = resolve_network_interface,
    ) -> None:
        self._sniffer_factory = sniffer_factory
        self._npcap_checker = npcap_checker
        self._interface_resolver = interface_resolver

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._sniffer: Any = None
        self._monitor_thread: threading.Thread | None = None

        self._packets: list[dict[str, Any]] = []
        self._status: str = "Idle"
        self._error_message: str | None = None
        self._warning_message: str | None = None
        self._selected_interface: str | None = None
        self._start_time: float | None = None
        self._end_time: float | None = None
        self._duration: int = 0
        self._max_packets: int = 0
        self._include_payload: bool = False
        self._max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES

    @property
    def is_running(self) -> bool:
        """Return True when a capture session is currently active."""
        with self._lock:
            return self._status == "Running"

    def _on_packet(self, packet: Packet) -> None:
        """Thread-safe callback invoked by Scapy for each captured packet."""
        with self._lock:
            if self._status != "Running":
                return
            if self._max_packets > 0 and len(self._packets) >= self._max_packets:
                return
            next_id = len(self._packets) + 1
            include_payload = self._include_payload
            max_payload_bytes = self._max_payload_bytes

        try:
            parsed = parse_packet(
                packet,
                packet_id=next_id,
                include_payload=include_payload,
                max_payload_bytes=max_payload_bytes,
            )
        except Exception:
            return

        with self._lock:
            if self._status != "Running":
                return
            if self._max_packets > 0 and len(self._packets) >= self._max_packets:
                return
            parsed["packet_id"] = len(self._packets) + 1
            self._packets.append(parsed)

    def _monitor_capture(self, sniffer: Any, duration: int) -> None:
        """Enforce capture duration and reconcile sniffer completion."""
        deadline = time.monotonic() + duration
        timed_out = False

        while not self._stop_event.is_set():
            if time.monotonic() >= deadline:
                timed_out = True
                break

            thread = getattr(sniffer, "thread", None)
            if thread is not None and not thread.is_alive():
                break
            if not getattr(sniffer, "running", False):
                break

            self._stop_event.wait(timeout=0.15)

        if timed_out or self._stop_event.is_set():
            self._safe_stop_sniffer(sniffer)

        thread = getattr(sniffer, "thread", None)
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

        sniffer_exc = getattr(sniffer, "exception", None)
        with self._lock:
            self._end_time = time.time()
            self._sniffer = None
            if sniffer_exc is not None:
                classified = _classify_capture_exception(
                    sniffer_exc, self._selected_interface or "unknown"
                )
                self._status = "Error"
                self._error_message = str(classified)
            elif self._status == "Running":
                if self._stop_event.is_set() and not timed_out:
                    self._status = "Stopped"
                else:
                    self._status = "Completed"
                if len(self._packets) == 0:
                    self._warning_message = (
                        "Capture finished with 0 packets. Verify that traffic is flowing "
                        "on the selected interface or increase the capture duration."
                    )

    @staticmethod
    def _safe_stop_sniffer(sniffer: Any) -> None:
        """Stop an AsyncSniffer instance without raising if already stopped."""
        if sniffer is None:
            return
        try:
            if getattr(sniffer, "running", False):
                sniffer.stop(join=False)
        except Scapy_Exception:
            pass
        except Exception:
            pass

    def start_capture(
        self,
        interface: str,
        duration: int = 15,
        max_packets: int = 500,
        include_payload: bool = False,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
    ) -> None:
        """Start an asynchronous packet capture session on the selected interface.

        Args:
            interface: Friendly name or device name of the authorized interface.
            duration: Maximum capture duration in seconds (> 0).
            max_packets: Maximum packets to capture (0 for duration-only limit).
            include_payload: Opt-in limited hex payload inspection (default False).
            max_payload_bytes: Max payload bytes when ``include_payload`` is True.

        Raises:
            CaptureValidationError: Invalid duration/max_packets or already running.
            NpcapNotAvailableError: Npcap is missing or disabled.
            InterfaceNotFoundError: Selected interface cannot be resolved.
            CapturePermissionError: Insufficient privileges to capture packets.
            PacketScopeError: Other capture startup failures.
        """
        if duration <= 0:
            raise CaptureValidationError("Capture duration must be greater than 0 seconds.")
        if max_packets < 0:
            raise CaptureValidationError("Maximum packet count cannot be negative.")

        npcap_ok, npcap_msg = self._npcap_checker()
        if not npcap_ok:
            with self._lock:
                self._status = "Error"
                self._error_message = npcap_msg
            raise NpcapNotAvailableError(npcap_msg)

        resolved_iface = self._interface_resolver(interface)
        iface_label = str(getattr(resolved_iface, "name", interface))

        with self._lock:
            if self._status == "Running":
                raise CaptureValidationError("A capture session is already running.")

            self._stop_event.clear()
            self._packets = []
            self._error_message = None
            self._warning_message = None
            self._selected_interface = iface_label
            self._duration = int(duration)
            self._max_packets = int(max_packets)
            self._include_payload = bool(include_payload)
            self._max_payload_bytes = max(
                1, min(int(max_payload_bytes), MAX_ALLOWED_PAYLOAD_BYTES)
            )
            self._start_time = time.time()
            self._end_time = None
            self._status = "Running"

        started_event = threading.Event()
        try:
            sniffer = self._sniffer_factory(
                iface=resolved_iface,
                prn=self._on_packet,
                store=False,
                count=int(max_packets),
                started_callback=started_event.set,
            )
            sniffer.start()
        except Exception as exc:
            classified = _classify_capture_exception(exc, iface_label)
            with self._lock:
                self._status = "Error"
                self._error_message = str(classified)
                self._end_time = time.time()
                self._sniffer = None
            raise classified from exc

        # Wait briefly until socket opens or startup fails (e.g. Npcap permission error).
        startup_deadline = time.monotonic() + 3.0
        while not started_event.is_set() and time.monotonic() < startup_deadline:
            exc = getattr(sniffer, "exception", None)
            if exc is not None:
                break
            thread = getattr(sniffer, "thread", None)
            if thread is not None and not thread.is_alive():
                break
            time.sleep(0.02)

        startup_exc = getattr(sniffer, "exception", None)
        if startup_exc is not None:
            classified = _classify_capture_exception(startup_exc, iface_label)
            with self._lock:
                self._status = "Error"
                self._error_message = str(classified)
                self._end_time = time.time()
                self._sniffer = None
            raise classified from startup_exc

        if not started_event.is_set():
            self._safe_stop_sniffer(sniffer)
            err = PacketScopeError(
                f"Capture sniffer on '{iface_label}' failed to initialize in time."
            )
            with self._lock:
                self._status = "Error"
                self._error_message = str(err)
                self._end_time = time.time()
                self._sniffer = None
            raise err

        with self._lock:
            self._sniffer = sniffer

        monitor = threading.Thread(
            target=self._monitor_capture,
            args=(sniffer, int(duration)),
            name="PacketScopeMonitor",
            daemon=True,
        )
        with self._lock:
            self._monitor_thread = monitor
        monitor.start()

    def stop_capture(self, timeout: float = 3.0) -> None:
        """Stop an active packet capture session cleanly."""
        with self._lock:
            sniffer = self._sniffer
            monitor = self._monitor_thread
            was_running = self._status == "Running"
            self._stop_event.set()

        if sniffer is not None:
            self._safe_stop_sniffer(sniffer)

        if monitor is not None and monitor.is_alive() and threading.current_thread() is not monitor:
            monitor.join(timeout=timeout)

        with self._lock:
            if was_running and self._status == "Running":
                self._status = "Stopped"
                self._end_time = time.time()
                self._sniffer = None
                if len(self._packets) == 0 and not self._warning_message:
                    self._warning_message = (
                        "Capture stopped with 0 packets observed on the selected interface."
                    )

    def clear_capture(self) -> None:
        """Clear captured packets and reset session metrics.

        Raises:
            CaptureValidationError: If called while a capture is running.
        """
        with self._lock:
            if self._status == "Running":
                raise CaptureValidationError(
                    "Stop the active capture before clearing captured packets."
                )
            self._packets = []
            self._status = "Idle"
            self._error_message = None
            self._warning_message = None
            self._start_time = None
            self._end_time = None

    def get_packets(self) -> list[dict[str, Any]]:
        """Return a thread-safe shallow snapshot of captured packets."""
        with self._lock:
            return [dict(pkt) for pkt in self._packets]

    def get_dataframe(self) -> pd.DataFrame:
        """Return captured packets as a Pandas DataFrame."""
        packets = self.get_packets()
        if not packets:
            return pd.DataFrame(columns=list(PACKET_COLUMNS))
        return pd.DataFrame(packets, columns=list(PACKET_COLUMNS))

    def get_status(self) -> dict[str, Any]:
        """Return current capture session status and counters."""
        with self._lock:
            packet_count = len(self._packets)
            total_bytes = sum(int(pkt["packet_length"]) for pkt in self._packets)
            if self._start_time is None:
                elapsed = 0.0
            elif self._status == "Running":
                elapsed = max(0.0, time.time() - self._start_time)
            elif self._end_time is not None:
                elapsed = max(0.0, self._end_time - self._start_time)
            else:
                elapsed = 0.0

            return {
                "status": self._status,
                "is_running": self._status == "Running",
                "packet_count": packet_count,
                "total_bytes": total_bytes,
                "error_message": self._error_message,
                "warning_message": self._warning_message,
                "selected_interface": self._selected_interface,
                "elapsed_seconds": round(elapsed, 1),
                "duration": self._duration,
                "max_packets": self._max_packets,
                "include_payload": self._include_payload,
            }

    def get_summary(self) -> dict[str, Any]:
        """Compute aggregate traffic statistics over captured packets."""
        packets = self.get_packets()
        return summarize_packets(packets)


def summarize_packets(packets: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate counts, byte totals, protocol breakdown, and top endpoints."""
    total_packets = len(packets)
    total_bytes = sum(int(pkt.get("packet_length", 0) or 0) for pkt in packets)

    tcp_count = sum(
        1
        for pkt in packets
        if pkt.get("transport_protocol") == "TCP" or pkt.get("protocol") == "TCP"
    )
    udp_count = sum(
        1
        for pkt in packets
        if pkt.get("transport_protocol") == "UDP" or pkt.get("protocol") == "UDP"
    )

    protocol_counts = dict(
        Counter(str(pkt.get("protocol", "Other")) for pkt in packets)
    )
    src_counts = Counter(
        str(pkt.get("src_ip"))
        for pkt in packets
        if pkt.get("src_ip") and pkt.get("src_ip") != "N/A"
    )
    dst_counts = Counter(
        str(pkt.get("dst_ip"))
        for pkt in packets
        if pkt.get("dst_ip") and pkt.get("dst_ip") != "N/A"
    )

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "tcp_count": tcp_count,
        "udp_count": udp_count,
        "protocol_counts": protocol_counts,
        "top_src_ips": src_counts.most_common(10),
        "top_dst_ips": dst_counts.most_common(10),
    }


def filter_packets(
    packets: list[dict[str, Any]],
    protocols: list[str] | None = None,
    ip_query: str = "",
) -> list[dict[str, Any]]:
    """Filter packet dictionaries by protocol list and source/destination IP search."""
    selected_protocols = set(protocols) if protocols else None
    query = ip_query.strip().lower()

    filtered: list[dict[str, Any]] = []
    for pkt in packets:
        if selected_protocols is not None and pkt.get("protocol") not in selected_protocols:
            continue
        if query:
            src = str(pkt.get("src_ip", "")).lower()
            dst = str(pkt.get("dst_ip", "")).lower()
            if query not in src and query not in dst:
                continue
        filtered.append(pkt)
    return filtered


def packets_to_csv_bytes(
    packets: list[dict[str, Any]], include_payload: bool = False
) -> bytes:
    """Serialize packet records to UTF-8 CSV bytes without writing to disk.

    Excludes ``payload_hex`` unless ``include_payload`` is True.
    """
    columns = list(PACKET_COLUMNS)
    if not include_payload:
        columns = [col for col in columns if col != "payload_hex"]

    if not packets:
        df = pd.DataFrame(columns=columns)
    else:
        df = pd.DataFrame(packets)
        for col in columns:
            if col not in df.columns:
                df[col] = ""
        df = df[columns]

    buffer = io.StringIO()
    df.to_csv(buffer, index=False)
    return buffer.getvalue().encode("utf-8")
