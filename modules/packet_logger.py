import csv
import os

LOG_FILE = "logs/network_traffic.csv"

FIELDNAMES = [
    "timestamp",
    "source_ip",
    "destination_ip",
    "protocol",
    "source_port",
    "destination_port",
    "packet_size"
]


def log_packet(packet_data):
    os.makedirs("logs", exist_ok=True)

    write_header = (
        not os.path.exists(LOG_FILE)
        or os.path.getsize(LOG_FILE) == 0
    )

    with open(LOG_FILE, "a", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDNAMES)

        if write_header:
            writer.writeheader()

        writer.writerow(packet_data)
