

from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime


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


def main():
    iface = input("Enter interface (e.g. eth0, enp0s3, wlan0): ")
    print(f"[*] Sniffing on {iface} - press CTRL+C to stop")

    sniff(
        iface=iface,
        prn=packet_callback,
        store=False
    )


if __name__ == "__main__":
    main()
