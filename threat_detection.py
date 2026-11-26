
from scapy.all import sniff, IP, ICMP
from collections import deque
import time

# Detection settings
TIME_WINDOW = 10
PACKET_THRESHOLD = 15
SOURCE_THRESHOLD = 8

# Store recent packet information
packet_window = deque()

# Prevent duplicate alerts
alerted_sources = set()
high_traffic_alerted = False


def detect_activity(packet):

    global high_traffic_alerted

    if IP not in packet:
        return

    current_time = time.time()

    source = packet[IP].src
    destination = packet[IP].dst
    packet_size = len(packet)

    # Store packet information
    packet_window.append(
        (current_time, source, packet_size)
    )

    # Remove packets older than 10 seconds
    while packet_window and current_time - packet_window[0][0] > TIME_WINDOW:
        packet_window.popleft()

    # Count packets in the current time window
    total_recent_packets = len(packet_window)

    source_packet_count = sum(
        1 for timestamp, ip, size in packet_window
        if ip == source
    )

    print(
        f"Packet: {source} -> {destination} | "
        f"Size: {packet_size} bytes"
    )

    # Rule 1: High traffic detection
    if (
        total_recent_packets > PACKET_THRESHOLD
        and not high_traffic_alerted
    ):

        print("\n[ALERT] HIGH TRAFFIC ACTIVITY DETECTED!")
        print("Recent packets:", total_recent_packets)
        print("Time window:", TIME_WINDOW, "seconds")

        high_traffic_alerted = True

    # Rule 2: Repeated source activity
    if (
        source_packet_count > SOURCE_THRESHOLD
        and source not in alerted_sources
    ):

        print("\n[ALERT] REPEATED PACKET ACTIVITY!")
        print("Source IP:", source)
        print("Recent packets:", source_packet_count)

        alerted_sources.add(source)


print("================================")
print("SUSPICIOUS ACTIVITY DETECTION")
print("================================")

print("Monitoring local ICMP traffic...")
print("Waiting for network activity...\n")

sniff(
    iface="lo0",
    filter="icmp",
    prn=detect_activity,
    timeout=30,
    store=False
)

print("\n================================")
print("DETECTION SUMMARY")
print("================================")

if high_traffic_alerted or alerted_sources:
    print("Potential unusual activity was detected.")

    if high_traffic_alerted:
        print("- High traffic activity")

    for source in alerted_sources:
        print("- Repeated activity from:", source)

else:
    print("No configured detection rules were triggered.")

print("Monitoring completed!")
