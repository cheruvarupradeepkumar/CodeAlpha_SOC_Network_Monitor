
from scapy.all import IP, TCP, UDP, ICMP
from datetime import datetime


def analyze_packet(packet):

    if IP not in packet:
        return None

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    packet_size = len(packet)

    protocol = "OTHER"
    source_port = None
    destination_port = None

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"

    return {
        "timestamp": datetime.fromtimestamp(
            float(packet.time)
        ).isoformat(),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": packet_size
    }

