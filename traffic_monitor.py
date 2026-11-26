
from scapy.all import sniff, IP, TCP, UDP, ICMP
import time

# Traffic statistics
total_packets = 0
total_bytes = 0

protocol_counts = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "Other": 0
}

start_time = time.time()


def monitor_packet(packet):
    global total_packets, total_bytes

    if IP in packet:

        total_packets += 1

        packet_size = len(packet)
        total_bytes += packet_size

        source = packet[IP].src
        destination = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"

        elif UDP in packet:
            protocol = "UDP"

        elif ICMP in packet:
            protocol = "ICMP"

        else:
            protocol = "Other"

        protocol_counts[protocol] += 1

        print("\nNew Packet Detected")
        print("Source:", source)
        print("Destination:", destination)
        print("Protocol:", protocol)
        print("Size:", packet_size, "bytes")

        print("Total Packets:", total_packets)
        print("Total Data:", total_bytes, "bytes")


print("================================")
print("NETWORK TRAFFIC MONITOR")
print("================================")

print("Monitoring local traffic for 30 seconds...")

sniff(
    iface="lo0",
    filter="ip",
    prn=monitor_packet,
    timeout=30,
    store=False
)

end_time = time.time()

elapsed_time = end_time - start_time

if elapsed_time > 0:
    data_rate = total_bytes / elapsed_time
else:
    data_rate = 0

print("\n================================")
print("TRAFFIC MONITORING SUMMARY")
print("================================")

print("Total Packets:", total_packets)

print("Total Data:", total_bytes, "bytes")

print("Total Data:", round(total_bytes / 1024, 2), "KB")

print("\nProtocol Distribution:")

for protocol, count in protocol_counts.items():
    print(protocol, ":", count)

print("\nAverage Data Rate:", round(data_rate, 2), "bytes/second")

print("Monitoring Completed!")
