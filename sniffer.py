import argparse
import string
from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, DNS, DNSQR

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


def is_readable(data: bytes) -> bool:
    """Return True if the payload looks like readable text."""
    text = data.decode("utf-8", errors="replace")
    if not text:
        return False
    printable = sum(c in string.printable for c in text)
    return printable / len(text) > 0.9


def clean(text: str, limit: int = 100) -> str:
    """Make text safe for one-line output."""
    return text.replace("\r", " ").replace("\n", " ").strip()[:limit]


def packet_callback(packet):
    if IP not in packet:
        return

    proto = PROTOCOLS.get(packet[IP].proto, "OTHER")
    now = datetime.now().strftime("%H:%M:%S")
    print(f"\n[+] {now} | {packet[IP].src} ---> {packet[IP].dst} "
          f"| Protocol: {proto} | Size: {len(packet)} bytes")

    if TCP in packet:
        print(f"    TCP Ports: {packet[TCP].sport} -> {packet[TCP].dport} "
              f"| Flags: {packet[TCP].flags}")
    elif UDP in packet:
        print(f"    UDP Ports: {packet[UDP].sport} -> {packet[UDP].dport}")
    elif ICMP in packet:
        print(f"    ICMP Type: {packet[ICMP].type} | Code: {packet[ICMP].code}")

    # DNS queries
    if packet.haslayer(DNSQR) and packet[DNS].qr == 0:
        name = packet[DNSQR].qname.decode(errors="ignore")
        print(f"    DNS Query: {name}")

    if Raw in packet:
        data = packet[Raw].load
        if is_readable(data):
            text = data.decode("utf-8", errors="replace")
            print(f"    Payload: {clean(text)}")
        else:
            print(f"    Payload: [binary/encrypted data, {len(data)} bytes]")


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("--http", action="store_true",
                        help="capture only HTTP (port 80) and DNS (port 53)")
    parser.add_argument("--count", type=int, default=25,
                        help="number of packets to capture (default 25)")
    parser.add_argument("--timeout", type=int, default=60,
                        help="stop after this many seconds (default 60)")
    args = parser.parse_args()

    bpf_filter = "tcp port 80 or udp port 53" if args.http else None

    print("=== Starting Basic Network Sniffer ===")
    print(f"Capturing {args.count} packets (press Ctrl+C to stop)...")
    try:
        sniff(filter=bpf_filter, prn=packet_callback, store=False,
              count=args.count, timeout=args.timeout)
    except PermissionError:
        print("[!] Permission denied. Run as Administrator/root.")
        return
    except KeyboardInterrupt:
        print("\n[!] Stopped by user.")
    except (OSError, RuntimeError) as err:
        print(f"[!] Capture error: {err}")
        print("    On Windows make sure Npcap is installed.")
        return
    print("\n=== Capture Complete ===")


if __name__ == "__main__":
    main()