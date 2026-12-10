"""PacketScope - SOC-Style Network Packet Analyzer Dashboard.

CodSoft Cyber Security Internship - Task 1
Built with Streamlit, Plotly, Pandas, and Scapy.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from analyzer import (
    DEFAULT_MAX_PAYLOAD_BYTES,
    MAX_ALLOWED_PAYLOAD_BYTES,
    SUPPORTED_PROTOCOLS,
    PacketCaptureManager,
    PacketScopeError,
    check_npcap_available,
    filter_packets,
    list_network_interfaces,
    packets_to_csv_bytes,
    summarize_packets,
)

# SOC color palette: dark navy surfaces with cyan and electric blue accents
PALETTE_BG = "#060d1f"
PALETTE_CARD = "#0b1630"
PALETTE_ELEVATED = "#101f42"
PALETTE_BORDER = "#1c3363"
PALETTE_TEXT = "#e2e8f0"
PALETTE_MUTED = "#94a3b8"
ACCENT_CYAN = "#00e5ff"
ACCENT_BLUE = "#2979ff"

PROTOCOL_COLORS: dict[str, str] = {
    "TCP": "#00e5ff",
    "UDP": "#2979ff",
    "DNS": "#38bdf8",
    "ICMP": "#818cf8",
    "ICMPv6": "#a78bfa",
    "ARP": "#2dd4bf",
    "IPv4": "#0ea5e9",
    "IPv6": "#60a5fa",
    "Other": "#64748b",
}


def _inject_soc_theme() -> None:
    """Apply dark navy SOC styling and clean typography."""
    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {PALETTE_BG};
            color: {PALETTE_TEXT};
        }}
        .block-container {{
            padding-top: 1.5rem;
            padding-bottom: 2rem;
            max-width: 1440px;
        }}
        .ps-header {{
            background: linear-gradient(135deg, {PALETTE_CARD} 0%, #091836 100%);
            border: 1px solid {PALETTE_BORDER};
            border-left: 4px solid {ACCENT_CYAN};
            border-radius: 10px;
            padding: 1.15rem 1.4rem;
            margin-bottom: 1rem;
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.75rem;
        }}
        .ps-brand-title {{
            font-size: 1.65rem;
            font-weight: 700;
            letter-spacing: 0.03em;
            color: #ffffff;
            margin: 0;
            line-height: 1.2;
        }}
        .ps-brand-accent {{
            color: {ACCENT_CYAN};
        }}
        .ps-brand-sub {{
            font-size: 0.88rem;
            color: {PALETTE_MUTED};
            margin-top: 0.25rem;
        }}
        .ps-badges {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            align-items: center;
        }}
        .ps-pill {{
            font-family: Consolas, "Courier New", monospace;
            font-size: 0.75rem;
            padding: 0.28rem 0.65rem;
            border-radius: 999px;
            border: 1px solid {PALETTE_BORDER};
            background-color: {PALETTE_ELEVATED};
            color: {ACCENT_CYAN};
        }}
        .ps-notice {{
            background-color: #09152e;
            border: 1px solid #1e3a6e;
            border-left: 3px solid {ACCENT_BLUE};
            border-radius: 8px;
            padding: 0.7rem 1rem;
            font-size: 0.85rem;
            color: #cbd5e1;
            margin-bottom: 1rem;
        }}
        .ps-section-title {{
            font-size: 0.95rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.07em;
            color: {ACCENT_CYAN};
            margin: 0.35rem 0 0.75rem 0;
        }}
        .ps-kpi-card {{
            background-color: {PALETTE_CARD};
            border: 1px solid {PALETTE_BORDER};
            border-radius: 10px;
            padding: 0.95rem 1.1rem;
            height: 100%;
        }}
        .ps-kpi-label {{
            font-size: 0.76rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: {PALETTE_MUTED};
            margin-bottom: 0.35rem;
        }}
        .ps-kpi-value {{
            font-family: Consolas, "Courier New", monospace;
            font-size: 1.55rem;
            font-weight: 700;
            color: #f8fafc;
            line-height: 1.2;
        }}
        .ps-kpi-sub {{
            font-size: 0.78rem;
            color: {ACCENT_CYAN};
            margin-top: 0.25rem;
        }}
        .ps-status-bar {{
            background-color: {PALETTE_CARD};
            border: 1px solid {PALETTE_BORDER};
            border-radius: 8px;
            padding: 0.7rem 1rem;
            margin: 0.6rem 0 1rem 0;
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.6rem;
            font-size: 0.86rem;
        }}
        .ps-status-badge {{
            font-family: Consolas, "Courier New", monospace;
            font-weight: 700;
            font-size: 0.78rem;
            padding: 0.22rem 0.65rem;
            border-radius: 6px;
            letter-spacing: 0.05em;
        }}
        .ps-status-idle {{ background: #1e293b; color: #cbd5e1; border: 1px solid #334155; }}
        .ps-status-running {{ background: #042f4b; color: {ACCENT_CYAN}; border: 1px solid {ACCENT_CYAN}; }}
        .ps-status-completed {{ background: #052e2b; color: #2dd4bf; border: 1px solid #14b8a6; }}
        .ps-status-stopped {{ background: #1e293b; color: #93c5fd; border: 1px solid #3b82f6; }}
        .ps-status-error {{ background: #3b0a18; color: #fda4af; border: 1px solid #f43f5e; }}
        .ps-inspector-card {{
            background-color: {PALETTE_CARD};
            border: 1px solid {PALETTE_BORDER};
            border-radius: 10px;
            padding: 1rem 1.15rem;
        }}
        .ps-mono {{
            font-family: Consolas, "Courier New", monospace;
        }}
        .ps-hex-box {{
            font-family: Consolas, "Courier New", monospace;
            font-size: 0.82rem;
            background-color: #050a18;
            border: 1px solid {PALETTE_BORDER};
            border-radius: 8px;
            padding: 0.85rem;
            color: #7dd3fc;
            white-space: pre-wrap;
            word-break: break-word;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def _format_bytes(num_bytes: int) -> str:
    """Format byte counts cleanly for SOC KPI cards."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.2f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _hex_to_ascii_preview(hex_str: str) -> str:
    """Generate a printable ASCII preview from space-separated hex bytes."""
    if not hex_str:
        return ""
    tokens = hex_str.split(" ...")[0].split()
    chars: list[str] = []
    for token in tokens:
        try:
            val = int(token, 16)
            chars.append(chr(val) if 32 <= val <= 126 else ".")
        except ValueError:
            continue
    return "".join(chars)


def _get_manager() -> PacketCaptureManager:
    """Return the session-scoped thread-safe PacketCaptureManager."""
    if "capture_manager" not in st.session_state:
        st.session_state["capture_manager"] = PacketCaptureManager()
    return st.session_state["capture_manager"]


def _render_header() -> None:
    """Render PacketScope branding and ethical-use notice."""
    st.markdown(
        """
        <div class="ps-header">
            <div>
                <div class="ps-brand-title">PACKET<span class="ps-brand-accent">SCOPE</span></div>
                <div class="ps-brand-sub">
                    SOC Network Packet Analyzer &middot; CodSoft Cyber Security Internship (Task 1)
                </div>
            </div>
            <div class="ps-badges">
                <span class="ps-pill">LOCALHOST BOUND (127.0.0.1)</span>
                <span class="ps-pill">PRIVACY-FIRST METADATA</span>
                <span class="ps-pill">SCAPY + NPCAP</span>
            </div>
        </div>
        <div class="ps-notice">
            <strong>Authorized &amp; Ethical Use Notice:</strong>
            Capture traffic only on networks and interfaces you own or have explicit written authorization to monitor.
            PacketScope stores packet metadata in memory only, does not transmit data externally, and disables raw payload
            inspection by default to avoid collecting credentials or sensitive personal information.
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_capture_controls(manager: PacketCaptureManager) -> None:
    """Render interface selection, capture parameters, and Start/Stop/Clear controls."""
    npcap_ok, npcap_msg = check_npcap_available()
    interfaces = list_network_interfaces(include_loopback=True)
    status_info = manager.get_status()
    is_running = status_info["is_running"]

    if not npcap_ok:
        st.error(npcap_msg)

    with st.container(border=True):
        st.markdown('<div class="ps-section-title">Capture Configuration</div>', unsafe_allow_html=True)

        col_iface, col_refresh, col_dur, col_max = st.columns([3.4, 0.9, 1.3, 1.3])

        with col_refresh:
            st.markdown("<div style='height: 1.7rem;'></div>", unsafe_allow_html=True)
            if st.button(
                "Refresh",
                key="refresh_interfaces_btn",
                disabled=is_running,
                width="stretch",
                help="Re-scan detected Npcap network interfaces.",
            ):
                from scapy.all import conf

                if hasattr(conf, "ifaces") and hasattr(conf.ifaces, "reload"):
                    conf.ifaces.reload()
                interfaces = list_network_interfaces(include_loopback=True)

        iface_labels = [item["display_label"] for item in interfaces]
        iface_map = {item["display_label"]: item["network_name"] for item in interfaces}

        with col_iface:
            if iface_labels:
                selected_label = st.selectbox(
                    "Network Interface",
                    options=iface_labels,
                    index=0,
                    disabled=is_running,
                    key="selected_interface_label",
                    help="Select the authorized network interface for live packet capture.",
                )
                selected_iface_name = iface_map[selected_label]
            else:
                selected_iface_name = ""
                st.selectbox(
                    "Network Interface",
                    options=["No capture interfaces detected"],
                    index=0,
                    disabled=True,
                    key="no_interface_placeholder",
                )

        with col_dur:
            duration = st.number_input(
                "Duration (sec)",
                min_value=1,
                max_value=300,
                value=15,
                step=5,
                disabled=is_running,
                key="capture_duration_sec",
                help="Maximum live capture duration in seconds.",
            )

        with col_max:
            max_packets = st.number_input(
                "Max Packets",
                min_value=10,
                max_value=10000,
                value=500,
                step=50,
                disabled=is_running,
                key="capture_max_packets",
                help="Stop automatically once this many packets are captured.",
            )

        opt_col, btn_start_col, btn_stop_col, btn_clear_col = st.columns([3.4, 1.1, 1.1, 1.1])

        with opt_col:
            include_payload = st.checkbox(
                "Enable limited hex payload inspection (authorized test traffic only)",
                value=False,
                disabled=is_running,
                key="include_payload_opt",
                help="Disabled by default. When enabled, captures at most a short bounded hex slice.",
            )
            max_payload_bytes = DEFAULT_MAX_PAYLOAD_BYTES
            if include_payload:
                max_payload_bytes = int(
                    st.slider(
                        "Max Hex Preview Bytes",
                        min_value=16,
                        max_value=MAX_ALLOWED_PAYLOAD_BYTES,
                        value=DEFAULT_MAX_PAYLOAD_BYTES,
                        step=16,
                        disabled=is_running,
                        key="max_payload_bytes_slider",
                    )
                )

        with btn_start_col:
            start_clicked = st.button(
                "Start Capture",
                type="primary",
                disabled=is_running or not npcap_ok or not selected_iface_name,
                width="stretch",
                key="start_capture_btn",
            )

        with btn_stop_col:
            stop_clicked = st.button(
                "Stop Capture",
                type="secondary",
                disabled=not is_running,
                width="stretch",
                key="stop_capture_btn",
            )

        with btn_clear_col:
            has_packets = status_info["packet_count"] > 0 or status_info["status"] != "Idle"
            clear_clicked = st.button(
                "Clear Capture",
                type="secondary",
                disabled=is_running or not has_packets,
                width="stretch",
                key="clear_capture_btn",
            )

    if start_clicked:
        try:
            st.session_state.pop("selected_packet_id", None)
            st.session_state.pop("last_ui_error", None)
            manager.start_capture(
                interface=selected_iface_name,
                duration=int(duration),
                max_packets=int(max_packets),
                include_payload=bool(include_payload),
                max_payload_bytes=int(max_payload_bytes),
            )
            st.session_state["_was_running"] = True
            st.rerun()
        except PacketScopeError as exc:
            st.session_state["last_ui_error"] = str(exc)

    if stop_clicked:
        manager.stop_capture()
        st.session_state.pop("last_ui_error", None)
        st.session_state["_was_running"] = False
        st.rerun()

    if clear_clicked:
        manager.clear_capture()
        st.session_state.pop("selected_packet_id", None)
        st.session_state.pop("last_ui_error", None)
        st.session_state["_was_running"] = False
        st.rerun()

    if not interfaces and npcap_ok:
        st.warning(
            "No network interfaces were detected by Scapy. Ensure Npcap is running "
            "and click Refresh."
        )


def _render_status_and_kpis(
    status_info: dict[str, Any], summary: dict[str, Any]
) -> None:
    """Render live capture status bar and SOC KPI metric cards."""
    status = status_info["status"]
    badge_class = f"ps-status-{status.lower()}"
    iface = status_info["selected_interface"] or "None selected"
    elapsed = status_info["elapsed_seconds"]
    duration = status_info["duration"]
    payload_mode = "Limited Hex Enabled" if status_info["include_payload"] else "Metadata Only"

    st.markdown(
        f"""
        <div class="ps-status-bar">
            <div>
                <span class="ps-status-badge {badge_class}">{status.upper()}</span>
                <span style="margin-left: 0.7rem; color: #cbd5e1;">
                    Interface: <strong class="ps-mono">{iface}</strong>
                </span>
            </div>
            <div style="color: #94a3b8;">
                Elapsed: <strong class="ps-mono">{elapsed:.1f}s / {duration}s</strong>
                &nbsp;|&nbsp;
                Mode: <strong class="ps-mono">{payload_mode}</strong>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    ui_err = st.session_state.get("last_ui_error") or status_info.get("error_message")
    if ui_err:
        st.error(ui_err)

    if status_info.get("warning_message"):
        st.warning(status_info["warning_message"])

    total_pkts = summary["total_packets"]
    total_bytes = summary["total_bytes"]
    tcp_count = summary["tcp_count"]
    udp_count = summary["udp_count"]
    tcp_pct = (tcp_count / total_pkts * 100.0) if total_pkts else 0.0
    udp_pct = (udp_count / total_pkts * 100.0) if total_pkts else 0.0

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        st.markdown(
            f"""
            <div class="ps-kpi-card">
                <div class="ps-kpi-label">Total Captured Packets</div>
                <div class="ps-kpi-value">{total_pkts:,}</div>
                <div class="ps-kpi-sub">Active session total</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with k2:
        st.markdown(
            f"""
            <div class="ps-kpi-card">
                <div class="ps-kpi-label">Total Captured Bytes</div>
                <div class="ps-kpi-value">{_format_bytes(total_bytes)}</div>
                <div class="ps-kpi-sub">{total_bytes:,} bytes</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with k3:
        st.markdown(
            f"""
            <div class="ps-kpi-card">
                <div class="ps-kpi-label">TCP Packets</div>
                <div class="ps-kpi-value">{tcp_count:,}</div>
                <div class="ps-kpi-sub">{tcp_pct:.1f}% of traffic</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with k4:
        st.markdown(
            f"""
            <div class="ps-kpi-card">
                <div class="ps-kpi-label">UDP Packets</div>
                <div class="ps-kpi-value">{udp_count:,}</div>
                <div class="ps-kpi-sub">{udp_pct:.1f}% of traffic</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _apply_plotly_soc_layout(fig: go.Figure, title: str, height: int = 320) -> go.Figure:
    """Apply consistent dark navy SOC styling to Plotly charts."""
    fig.update_layout(
        title=dict(
            text=title,
            font=dict(size=14, color=PALETTE_TEXT),
            x=0.02,
            y=0.95,
        ),
        paper_bgcolor=PALETTE_CARD,
        plot_bgcolor=PALETTE_CARD,
        font=dict(color=PALETTE_TEXT, size=12),
        height=height,
        margin=dict(l=18, r=18, t=46, b=24),
        hoverlabel=dict(bgcolor=PALETTE_ELEVATED, font_color="#ffffff"),
    )
    return fig


def _build_protocol_donut(protocol_counts: dict[str, int]) -> go.Figure:
    """Create Plotly donut chart for protocol distribution."""
    labels = list(protocol_counts.keys())
    values = list(protocol_counts.values())
    colors = [PROTOCOL_COLORS.get(lbl, "#64748b") for lbl in labels]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.58,
                marker=dict(colors=colors, line=dict(color=PALETTE_BG, width=2)),
                textinfo="label+percent",
                textfont=dict(color="#f8fafc", size=11),
                hovertemplate="<b>%{label}</b><br>Packets: %{value}<br>Share: %{percent}<extra></extra>",
            )
        ]
    )
    _apply_plotly_soc_layout(fig, "Protocol Distribution", height=320)
    fig.update_layout(
        showlegend=True,
        legend=dict(
            orientation="v",
            yanchor="middle",
            y=0.5,
            xanchor="left",
            x=1.02,
            font=dict(size=11, color=PALETTE_MUTED),
        ),
    )
    return fig


def _build_traffic_timeline(packets: list[dict[str, Any]]) -> go.Figure:
    """Create Plotly traffic timeline showing packets per second."""
    df = pd.DataFrame(packets)
    df["dt"] = pd.to_datetime(df["timestamp_epoch"], unit="s").dt.floor("1s")
    grouped = (
        df.groupby("dt", as_index=False)
        .agg(packets=("packet_id", "count"), total_bytes=("packet_length", "sum"))
        .sort_values("dt")
    )

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=grouped["dt"],
            y=grouped["packets"],
            mode="lines+markers",
            name="Packets / sec",
            line=dict(color=ACCENT_CYAN, width=2.2),
            marker=dict(size=5, color=ACCENT_BLUE),
            fill="tozeroy",
            fillcolor="rgba(0, 229, 255, 0.12)",
            customdata=grouped["total_bytes"],
            hovertemplate=(
                "<b>%{x|%H:%M:%S}</b><br>"
                "Packets: %{y}<br>"
                "Bytes: %{customdata:,}<extra></extra>"
            ),
        )
    )
    _apply_plotly_soc_layout(fig, "Network Traffic Timeline (Packets / Sec)", height=320)
    fig.update_xaxes(
        showgrid=True,
        gridcolor="#14254a",
        tickfont=dict(color=PALETTE_MUTED, size=11),
    )
    fig.update_yaxes(
        showgrid=True,
        gridcolor="#14254a",
        rangemode="tozero",
        tickfont=dict(color=PALETTE_MUTED, size=11),
        title=dict(text="Packets", font=dict(size=11, color=PALETTE_MUTED)),
    )
    return fig


def _build_top_ip_bar(
    top_ips: list[tuple[str, int]], title: str, bar_color: str
) -> go.Figure:
    """Create horizontal bar chart for top source or destination IP addresses."""
    if not top_ips:
        fig = go.Figure()
        _apply_plotly_soc_layout(fig, title, height=290)
        return fig

    ordered = list(reversed(top_ips))
    ips = [item[0] for item in ordered]
    counts = [item[1] for item in ordered]

    fig = go.Figure(
        data=[
            go.Bar(
                x=counts,
                y=ips,
                orientation="h",
                marker=dict(color=bar_color),
                hovertemplate="<b>%{y}</b><br>Packets: %{x}<extra></extra>",
            )
        ]
    )
    _apply_plotly_soc_layout(fig, title, height=290)
    fig.update_xaxes(
        showgrid=True,
        gridcolor="#14254a",
        rangemode="tozero",
        tickfont=dict(color=PALETTE_MUTED, size=11),
    )
    fig.update_yaxes(
        showgrid=False,
        tickfont=dict(family="Consolas, monospace", color=PALETTE_TEXT, size=11),
    )
    return fig


def _render_charts(packets: list[dict[str, Any]], summary: dict[str, Any]) -> None:
    """Render SOC analytics charts or a clean empty-state placeholder."""
    st.markdown('<div class="ps-section-title">Traffic Telemetry &amp; Analytics</div>', unsafe_allow_html=True)

    if not packets:
        with st.container(border=True):
            st.info(
                "No packets captured yet. Select an authorized interface and click "
                "**Start Capture** to inspect live network traffic."
            )
        return

    c1, c2 = st.columns([1.05, 1.45])
    with c1:
        st.plotly_chart(
            _build_protocol_donut(summary["protocol_counts"]),
            width="stretch",
            config={"displayModeBar": False},
        )
    with c2:
        st.plotly_chart(
            _build_traffic_timeline(packets),
            width="stretch",
            config={"displayModeBar": False},
        )

    b1, b2 = st.columns(2)
    with b1:
        st.plotly_chart(
            _build_top_ip_bar(
                summary["top_src_ips"],
                "Top Source IP Addresses",
                ACCENT_CYAN,
            ),
            width="stretch",
            config={"displayModeBar": False},
        )
    with b2:
        st.plotly_chart(
            _build_top_ip_bar(
                summary["top_dst_ips"],
                "Top Destination IP Addresses",
                ACCENT_BLUE,
            ),
            width="stretch",
            config={"displayModeBar": False},
        )


def _render_packet_explorer(
    packets: list[dict[str, Any]], status_info: dict[str, Any]
) -> None:
    """Render protocol filter, IP search, CSV download, interactive table, and inspector."""
    st.markdown('<div class="ps-section-title">Packet Stream &amp; Deep Inspector</div>', unsafe_allow_html=True)

    present_protocols = [
        proto
        for proto in SUPPORTED_PROTOCOLS
        if any(pkt.get("protocol") == proto for pkt in packets)
    ]
    filter_options = present_protocols or list(SUPPORTED_PROTOCOLS)

    f_proto, f_ip, f_csv = st.columns([2.2, 1.8, 1.0])
    with f_proto:
        selected_protocols = st.multiselect(
            "Filter by Protocol",
            options=filter_options,
            default=[],
            placeholder="All protocols",
            key="protocol_filter_select",
        )
    with f_ip:
        ip_query = st.text_input(
            "Search IP Address (Source or Destination)",
            value="",
            placeholder="e.g. 192.168.1.1 or fe80::",
            key="ip_search_input",
        )

    filtered_packets = filter_packets(
        packets,
        protocols=selected_protocols if selected_protocols else None,
        ip_query=ip_query,
    )

    with f_csv:
        st.markdown("<div style='height: 1.7rem;'></div>", unsafe_allow_html=True)
        csv_bytes = packets_to_csv_bytes(
            filtered_packets,
            include_payload=bool(status_info.get("include_payload", False)),
        )
        export_stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        st.download_button(
            label="Download CSV",
            data=csv_bytes,
            file_name=f"packetscope_capture_{export_stamp}.csv",
            mime="text/csv",
            disabled=len(filtered_packets) == 0,
            width="stretch",
            key="download_csv_btn",
        )

    if not packets:
        st.caption("0 packets in buffer.")
        return

    st.caption(
        f"Showing {len(filtered_packets):,} of {len(packets):,} captured packets. "
        "Click a row in the table or choose a Packet ID below to inspect details."
    )

    if not filtered_packets:
        st.info("No packets match the active protocol or IP address filters.")
        return

    display_columns = [
        "packet_id",
        "timestamp",
        "protocol",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "packet_length",
        "payload_length",
        "info",
    ]
    df_display = pd.DataFrame(filtered_packets)[display_columns].copy()
    df_display["src_port"] = df_display["src_port"].apply(
        lambda v: "-" if pd.isna(v) else str(int(v))
    )
    df_display["dst_port"] = df_display["dst_port"].apply(
        lambda v: "-" if pd.isna(v) else str(int(v))
    )

    table_event = st.dataframe(
        df_display,
        width="stretch",
        height=330,
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key="packet_table_df",
        column_config={
            "packet_id": st.column_config.NumberColumn("ID", width="small"),
            "timestamp": st.column_config.TextColumn("Timestamp", width="medium"),
            "protocol": st.column_config.TextColumn("Protocol", width="small"),
            "src_ip": st.column_config.TextColumn("Source IP", width="medium"),
            "src_port": st.column_config.TextColumn("Src Port", width="small"),
            "dst_ip": st.column_config.TextColumn("Destination IP", width="medium"),
            "dst_port": st.column_config.TextColumn("Dst Port", width="small"),
            "packet_length": st.column_config.NumberColumn("Length (B)", width="small"),
            "payload_length": st.column_config.NumberColumn("Payload (B)", width="small"),
            "info": st.column_config.TextColumn("Summary", width="large"),
        },
    )

    selected_rows = []
    if table_event is not None and hasattr(table_event, "selection"):
        selected_rows = table_event.selection.get("rows", [])

    filtered_ids = [int(pkt["packet_id"]) for pkt in filtered_packets]
    if selected_rows:
        row_idx = selected_rows[0]
        if 0 <= row_idx < len(filtered_ids):
            st.session_state["selected_packet_id"] = filtered_ids[row_idx]

    current_selected_id = st.session_state.get("selected_packet_id")
    if current_selected_id not in filtered_ids:
        current_selected_id = filtered_ids[0]

    chosen_id = st.selectbox(
        "Inspect Packet ID",
        options=filtered_ids,
        index=filtered_ids.index(current_selected_id),
        key="inspector_packet_id_select",
    )
    st.session_state["selected_packet_id"] = chosen_id

    selected_packet = next(
        (pkt for pkt in filtered_packets if int(pkt["packet_id"]) == int(chosen_id)),
        filtered_packets[0],
    )
    _render_packet_details_inspector(selected_packet)


def _render_packet_details_inspector(packet: dict[str, Any]) -> None:
    """Render detailed metadata and optional limited hex payload for one packet."""
    src_port = packet["src_port"] if packet["src_port"] is not None else "-"
    dst_port = packet["dst_port"] if packet["dst_port"] is not None else "-"
    transport = packet["transport_protocol"] or "None"

    with st.container(border=True):
        st.markdown(
            f"**Packet Details Inspector — Packet #{packet['packet_id']} ({packet['protocol']})**"
        )
        d1, d2, d3, d4 = st.columns(4)
        d1.metric("Protocol", packet["protocol"])
        d2.metric("IP Version / Link", packet["ip_version"])
        d3.metric("Packet Length", f"{packet['packet_length']} B")
        d4.metric("Payload Length", f"{packet['payload_length']} B")

        c_left, c_right = st.columns(2)
        with c_left:
            st.markdown(
                f"""
                - **Timestamp:** `{packet['timestamp']}`
                - **Source IP:** `{packet['src_ip']}`
                - **Source Port:** `{src_port}`
                - **Transport Layer:** `{transport}`
                """
            )
        with c_right:
            st.markdown(
                f"""
                - **Destination IP:** `{packet['dst_ip']}`
                - **Destination Port:** `{dst_port}`
                - **Protocol Summary:** `{packet['info']}`
                """
            )

        payload_hex = packet.get("payload_hex", "")
        if payload_hex:
            ascii_preview = _hex_to_ascii_preview(payload_hex)
            st.markdown("**Limited Hexadecimal Payload Preview (Authorized Test Traffic)**")
            st.markdown(
                f'<div class="ps-hex-box"><strong>HEX:</strong> {payload_hex}\n'
                f'<strong>ASCII:</strong> {ascii_preview}</div>',
                unsafe_allow_html=True,
            )
        else:
            st.caption(
                "Payload hex inspection is disabled by default (or packet has 0 payload bytes)."
            )


def _render_telemetry_body(manager: PacketCaptureManager) -> None:
    """Render status indicator, KPIs, charts, packet table, and details inspector."""
    status_info = manager.get_status()
    packets = manager.get_packets()
    summary = summarize_packets(packets)

    _render_status_and_kpis(status_info, summary)
    _render_charts(packets, summary)
    _render_packet_explorer(packets, status_info)


@st.fragment(run_every=1.0)
def _render_live_telemetry_fragment(manager: PacketCaptureManager) -> None:
    """Auto-refresh dashboard telemetry once per second while capture is running."""
    _render_telemetry_body(manager)
    if not manager.is_running and st.session_state.get("_was_running"):
        st.session_state["_was_running"] = False
        st.rerun(scope="app")


def main() -> None:
    """Entry point for the PacketScope Streamlit application."""
    st.set_page_config(
        page_title="PacketScope | SOC Network Packet Analyzer",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    _inject_soc_theme()
    _render_header()

    manager = _get_manager()
    _render_capture_controls(manager)

    if manager.is_running:
        st.session_state["_was_running"] = True
        _render_live_telemetry_fragment(manager)
    else:
        st.session_state["_was_running"] = False
        _render_telemetry_body(manager)


if __name__ == "__main__":
    main()
