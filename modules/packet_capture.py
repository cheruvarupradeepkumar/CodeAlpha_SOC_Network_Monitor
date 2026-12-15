
from scapy.all import sniff
from modules.packet_analyzer import analyze_packet
from modules.packet_logger import log_packet


def packet_callback(packet):

    result = analyze_packet(packet)

    if result is None:
        return

    print("\n" + "=" * 60)
    print("[+] Packet Captured")

    log_packet(result)
    print("[+] Packet saved to CSV")

    for key, value in result.items():
        print(f"{key}: {value}")


def start_capture(interface=None, count=0):

    print("[+] SOC Network Monitor Started")
    print("[+] Listening for network packets...")
    print("[+] Press CTRL+C to stop capture.")

    try:
        sniff(
            iface=interface,
            prn=packet_callback,
            count=count,
            store=False
        )

    except KeyboardInterrupt:
        print("\n[!] Packet capture stopped.")

    except PermissionError:
        print("\n[!] Permission denied. Run with sudo.")

    except OSError as error:
        print(f"\n[!] Network capture error: {error}")

