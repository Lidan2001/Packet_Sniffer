

from scapy.all import sniff, IP, TCP, UDP, wrpcap
from datetime import datetime
import argparse
import time

scan_tracker = {}
syn_tracker = {}

def detect_port_scan(src_ip, dst_port):
    now = time.time()
    if src_ip not in scan_tracker:
        scan_tracker[src_ip] = []

    scan_tracker[src_ip].append((now, dst_port))

    scan_tracker[src_ip] = [(t, p) for (t, p) in scan_tracker[src_ip] if now - t <= 5]

    ports = {p for (_, p) in scan_tracker[src_ip]}

    if len(ports) > 20:
        print(f"[ALERT] Port scan detected from {src_ip} ({len(ports)} ports)")

def detect_syn_flood(src_ip, flags):
    if flags == "S":
        now = time.time()
        if src_ip not in syn_tracker:
            syn_tracker[src_ip] = []
        syn_tracker[src_ip].append(now)

        syn_tracker[src_ip] = [t for t in syn_tracker[src_ip] if now - t <= 5]

        if len(syn_tracker[src_ip]) > 50:
            print(f"[ALERT] SYN flood detected from {src_ip} ({len(syn_tracker[src_ip])} SYN packets)")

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
            flags = pkt[TCP].flags

            detect_port_scan(src_ip, dst_port)
            detect_syn_flood(src_ip, flags)

        elif UDP in pkt:
            protocol = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

        print(f"[{timestamp}] {protocol:5} {src_ip:>15}:{str(src_port):<5} -> {dst_ip:>15}:{str(dst_port):<5}")

        captured_packets.append(pkt)

    return packet_callback


def parse_args():
    parser = argparse.ArgumentParser(description="Packet sniffer with basic IDS")
    parser.add_argument("-i", "--iface", required=True)
    parser.add_argument("-c", "--count", type=int, default=0)
    parser.add_argument("-f", "--filter", default="")
    parser.add_argument("--pcap")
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
