
from scapy.all import sniff, IP, TCP, UDP, ICMP

def analyze_packet(packet):

    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst
        protocol = "Other"

        if TCP in packet:
            protocol = "TCP"

        elif UDP in packet:
            protocol = "UDP"

        elif ICMP in packet:
            protocol = "ICMP"

        packet_size = len(packet)

        print("--------------------------------")
        print("NETWORK PACKET DETECTED")
        print("Source IP:", source)
        print("Destination IP:", destination)
        print("Protocol:", protocol)
        print("Packet Size:", packet_size, "bytes")
        print("--------------------------------")


print("Network Traffic Analyzer Started")
print("Monitoring local loopback traffic...")
print("Waiting for packets...")

sniff(
    iface="lo0",
    filter="icmp",
    prn=analyze_packet,
    count=10,
    store=False
)

print("Packet capture completed!")
