from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
import argparse


def packet_callback(pkt):
    timestamp = datetime.now().strftime("%H:%M:%S")

    src_ip = pkt[IP].src if IP in pkt else "N/A"
    dst_ip = pkt[IP].dst if IP in pkt else "N/A"

    protocol = "OTHER"
    src_port = ""
    dst_port = ""

    if TCP in pkt:
        protocol = "TCP"
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif UDP in pkt:
        protocol = "UDP"
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport

    print(
        f"[{timestamp}] {protocol:5} "
        f"{src_ip:>15}:{str(src_port):<5} -> {dst_ip:>15}:{str(dst_port):<5}")


def parse_args():
    parser = argparse.ArgumentParser(description="simple packet sniffer built with scapy")

    parser.add_argument(
        "-i", "--iface",
        required=True,
        help="network interface to sniff on (e.g. eth0, enp0s3, wlan0)"
    )

    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="number of packets to capture (0 = infinite, default: 0)"
    )

    parser.add_argument(
        "-f", "--filter",
        default="",
        help='BPF filter (e.g. "tcp", "udp port 53", "tcp port 80")'
    )

    return parser.parse_args()  

def main():
    args = parse_args()

    print(f"[*] Sniffing on {args.iface} - Ctrl+C to stop")
    if args.filter:
        print(f"[*] Using filter: {args.filter}")
    if args.count:
        print(f"[*] Will capture {args.count} packets")

    sniff(
        iface=args.iface,
        prn=packet_callback,
        store=False,
        filter=args.filter if args.filter else None,
        count=args.count,
    )


if __name__ == "__main__":
    main()

