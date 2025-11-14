from scapy.all import sniff, IP, TCP, UDP, wrpcap
from datetime import datetime
import argparse


def build_packet_handler(captured_packets):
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
            f"{src_ip:>15}:{str(src_port):<5} -> {dst_ip:>15}:{str(dst_port):<5}"
        )

        captured_packets.append(pkt)

    return packet_callback


def parse_args():
    parser = argparse.ArgumentParser(description="Simple packet sniffer built with Scapy")
    parser.add_argument("-i", "--iface", required=True, help="Network interface")
    parser.add_argument("-c", "--count", type=int, default=0, help="Packet count")
    parser.add_argument("-f", "--filter", default="", help="BPF filter")
    parser.add_argument("--pcap", help="Save output to PCAP file")
    return parser.parse_args()


def main():
    args = parse_args()
    captured_packets = []
    packet_callback = build_packet_handler(captured_packets)

    try:
        sniff(
            iface=args.iface,
            prn=packet_callback,
            store=False,
            filter=args.filter if args.filter else None,
            count=args.count,
        )
    except KeyboardInterrupt:
        pass

    if args.pcap and captured_packets:
        wrpcap(args.pcap, captured_packets)


if __name__ == "__main__":
    main()
