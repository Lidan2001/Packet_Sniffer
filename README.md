# Simple Packet Sniffer (Python + Scapy)

A simple packet sniffer written in Python using Scapy, built and tested on Kali Linux.

## Features

- Live packet sniffing on a chosen network interface
- Support for BPF filters (e.g. `tcp`, `udp port 53`, `tcp port 80`)
- Optional packet count limit
- Option to save captured packets to a PCAP file
- Basic IDS-like detections:
  - Simple port-scan detection (many ports from the same source IP in a short time window)
  - Simple SYN-flood detection (many TCP SYN packets from the same source IP)

## Files

- `sniffer.py` – basic live sniffer (interactive interface input)
- `sniffer_v2.py` – sniffer with CLI arguments (iface, count, filter)
- `sniffer_v3.py` – sniffer with PCAP saving support
- `sniffer_v4.py` – sniffer + basic IDS detections (port scan, SYN flood)

## Usage

- `Simlple sniffing` - sudo python3 sniffer_v4.py -i eth0
- `Sniffing with filter and packet count` - sudo python3 sniffer_v4.py -i eth0 -f "tcp" -c 50
- `Save packets to PCAP file` - sudo python3 sniffer_v3.py -i eth0 --pcap capture.pcap
- `Open PCAP in Wireshark` - wireshark capture.pcap &

## Requirement

- `Install scapy` - pip install scapy
- `Install Wireshark (optional)` - sudo apt install -y wireshark


