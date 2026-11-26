import streamlit as st
import pandas as pd
import plotly.express as px
from report_generator import generate_csv_report, generate_text_report
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP
from collections import Counter
from queue import Queue
from datetime import datetime
from database import init_db, save_packet, get_packets
init_db()

# -------------------------------
# PAGE CONFIGURATION
# -------------------------------

st.set_page_config(
    page_title="Network Traffic Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# -------------------------------
# GLOBAL VARIABLES
# -------------------------------

if "packet_queue" not in st.session_state:
    st.session_state.packet_queue = Queue()

if "packets" not in st.session_state:
    st.session_state.packets = get_packets()

if "sniffer" not in st.session_state:
    st.session_state.sniffer = None

# -------------------------------
# PACKET PROCESSING
# -------------------------------

def process_packet(packet):

    if IP not in packet:
        return

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"
    else:
        protocol = "Other"

    packet_data = {
        "Time": datetime.now().strftime("%H:%M:%S"),
        "Source IP": packet[IP].src,
        "Destination IP": packet[IP].dst,
        "Protocol": protocol,
        "Size (Bytes)": len(packet)
    }

    st.session_state.packets.append(packet_data)
    save_packet(packet_data)

# -------------------------------
# DASHBOARD HEADER
# -------------------------------

st.title("🛡️ Network Traffic Analyzer")

st.caption(
    "Network monitoring and suspicious activity detection dashboard"
)

st.divider()

# -------------------------------
# SIDEBAR
# -------------------------------

st.sidebar.title("Monitoring Controls")

st.sidebar.info("Interface: lo0 (Local Loopback)")
st.sidebar.info("Capture filter: ICMP")

if st.sidebar.button("▶ Start Monitoring", use_container_width=True):

    if (
        st.session_state.sniffer is None
        or not st.session_state.sniffer.running
    ):

        st.session_state.sniffer = AsyncSniffer(
            iface="lo0",
            filter="icmp",
            prn=st.session_state.packet_queue.put,
            store=False
        )

        st.session_state.sniffer.start()
        st.sidebar.success("Monitoring started!")

if st.sidebar.button("■ Stop Monitoring", use_container_width=True):

    if (
        st.session_state.sniffer is not None
        and st.session_state.sniffer.running
    ):

        st.session_state.sniffer.stop()

    st.sidebar.warning("Monitoring stopped.")

if st.sidebar.button("🔄 Refresh Dashboard", use_container_width=True):
    pass

# -------------------------------
# PROCESS QUEUED PACKETS
# -------------------------------

while not st.session_state.packet_queue.empty():

    packet = st.session_state.packet_queue.get()

    process_packet(packet)

# -------------------------------
# CALCULATE STATISTICS
# -------------------------------

packets = st.session_state.packets

total_packets = len(packets)

total_bytes = sum(
    packet["Size (Bytes)"] for packet in packets
)

protocol_counts = Counter(
    packet["Protocol"] for packet in packets
)

source_counts = Counter(
    packet["Source IP"] for packet in packets
)

# -------------------------------
# OVERVIEW
# -------------------------------

st.subheader("Network Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Packets", total_packets)

col2.metric(
    "Total Data",
    f"{total_bytes / 1024:.2f} KB"
)

col3.metric(
    "Unique Source IPs",
    len(source_counts)
)

col4.metric(
    "Protocols Detected",
    len(protocol_counts)
)

st.divider()

# -------------------------------
# PROTOCOL DISTRIBUTION
# -------------------------------

st.subheader("Traffic Analysis")

left, right = st.columns(2)

with left:

    st.markdown("#### Protocol Distribution")

    if protocol_counts:

        protocol_df = pd.DataFrame(
            list(protocol_counts.items()),
            columns=["Protocol", "Packets"]
        )

        fig = px.pie(
            protocol_df,
            names="Protocol",
            values="Packets",
            hole=0.5,
            title="Network Protocol Distribution"
        )

        st.plotly_chart(fig, use_container_width=True)

    else:
        st.info("No packets captured yet.")

with right:

    st.markdown("#### Source IP Activity")

    if source_counts:

        source_df = pd.DataFrame(
            list(source_counts.items()),
            columns=["Source IP", "Packets"]
        )

        fig = px.bar(
            source_df,
            x="Source IP",
            y="Packets",
            title="Packets by Source IP"
        )

        st.plotly_chart(fig, use_container_width=True)

    else:
        st.info("Waiting for network activity.")

st.divider()

# -------------------------------
# SECURITY ALERTS
# -------------------------------

st.subheader("Security Monitoring")

if total_packets > 15:

    st.warning(
        f"High traffic activity: {total_packets} packets captured."
    )

else:

    st.success("No high-volume traffic alert triggered.")

for source, count in source_counts.items():

    if count > 8:

        st.warning(
            f"Repeated packet activity from {source}: {count} packets."
        )

st.divider()

# -------------------------------
# PACKET DETAILS
# -------------------------------

st.subheader("Captured Packet Details")

if packets:

    packet_df = pd.DataFrame(packets)

    st.dataframe(
        packet_df,
        use_container_width=True,
        hide_index=True
    )

else:

    st.info(
        "No packets available. Start monitoring and generate test traffic."
    )

# -------------------------------
# FOOTER
# -------------------------------

st.divider()

st.caption(
    "Network Traffic Analyzer | Educational Cybersecurity Project"
)

st.divider()

st.subheader("📄 Generate Traffic Reports")

report_packets = get_packets()

if report_packets:
    csv_report = generate_csv_report(report_packets)
    text_report = generate_text_report(report_packets)

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            label="Download CSV Report",
            data=csv_report,
            file_name="traffic_analysis.csv",
            mime="text/csv",
            use_container_width=True
        )

    with col2:
        st.download_button(
            label="Download Text Report",
            data=text_report,
            file_name="traffic_analysis_report.txt",
            mime="text/plain",
            use_container_width=True
        )
else:
    st.info("Capture some packets before generating reports.")