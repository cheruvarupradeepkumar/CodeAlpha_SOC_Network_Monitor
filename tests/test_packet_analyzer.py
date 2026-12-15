
import unittest

from scapy.all import IP, TCP, UDP, ICMP
from modules.packet_analyzer import analyze_packet


class TestPacketAnalyzer(unittest.TestCase):

    def test_tcp_packet_analysis(self):

        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(sport=12345, dport=80)
        )

        result = analyze_packet(packet)

        self.assertEqual(result["source_ip"], "192.168.1.10")
        self.assertEqual(result["destination_ip"], "192.168.1.20")
        self.assertEqual(result["protocol"], "TCP")
        self.assertEqual(result["source_port"], 12345)
        self.assertEqual(result["destination_port"], 80)
        self.assertEqual(result["packet_size"], len(packet))
        self.assertIn("timestamp", result)

    def test_udp_packet_analysis(self):

        packet = (
            IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=54321, dport=53)
        )

        result = analyze_packet(packet)

        self.assertEqual(result["protocol"], "UDP")
        self.assertEqual(result["source_port"], 54321)
        self.assertEqual(result["destination_port"], 53)

    def test_icmp_packet_analysis(self):

        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / ICMP()
        )

        result = analyze_packet(packet)

        self.assertEqual(result["protocol"], "ICMP")
        self.assertIsNone(result["source_port"])
        self.assertIsNone(result["destination_port"])


if __name__ == "__main__":
    unittest.main()

