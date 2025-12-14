#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from scapy.all import Ether, ARP, IP, TCP, UDP, wrpcap, PacketList
import time
import argparse
 
 
def build_sample_packets(
    dst_ip: str = "192.168.1.100",
    src_ip_scan: str = "10.0.0.5",
    tcp_start_port: int = 20,
    tcp_count: int = 40,
    include_udp: bool = True,
    include_arp: bool = True,
) -> PacketList:
     packets = []
     now = time.time()
 
    if include_arp:
        # ARP replies with conflicting MACs for the same IP (simulate poisoning of 192.168.1.1)
        arp1 = Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc="00:11:22:33:44:55", psrc="192.168.1.1", hwdst="ff:ff:ff:ff:ff:ff", pdst="192.168.1.10")
        arp1.time = now
        arp2 = Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.1.1", hwdst="ff:ff:ff:ff:ff:ff", pdst="192.168.1.20")
        arp2.time = now + 0.05

        # Gratuitous ARP from a host (psrc == pdst)
        garp = Ether(src="66:77:88:99:aa:bb", dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc="66:77:88:99:aa:bb", psrc="192.168.1.50", hwdst="00:00:00:00:00:00", pdst="192.168.1.50")
        garp.time = now + 0.1

        packets.extend([arp1, arp2, garp])
 
    # TCP port scan
     t = now + 0.2
    for i, dport in enumerate(range(tcp_start_port, tcp_start_port + tcp_count)):
        pkt = IP(src=src_ip_scan, dst=dst_ip) / TCP(sport=40000 + i, dport=dport, flags="S")
         pkt.time = t + i * 0.05
         packets.append(pkt)
 
    # Some benign UDP traffic
    if include_udp:
        for i, dport in enumerate([53, 123, 500]):
            pkt = IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=55000 + i, dport=dport)
            pkt.time = now + 5 + i * 0.1
            packets.append(pkt)
 
     return PacketList(packets)
 
 
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a sample PCAP containing ARP poisoning indicators and a TCP port scan."
    )
    parser.add_argument("--out", default="sample.pcap", help="Output PCAP path (default: sample.pcap)")
    parser.add_argument("--dst-ip", default="192.168.1.100", help="Destination IP for TCP scan (default: 192.168.1.100)")
    parser.add_argument("--src-ip", default="10.0.0.5", help="Source IP for TCP scan (default: 10.0.0.5)")
    parser.add_argument("--tcp-start-port", type=int, default=20, help="Starting port for TCP scan (default: 20)")
    parser.add_argument("--tcp-count", type=int, default=40, help="Number of TCP destination ports to probe (default: 40)")
    parser.add_argument("--no-udp", action="store_true", help="Do not include benign UDP packets")
    parser.add_argument("--no-arp", action="store_true", help="Do not include ARP poisoning traffic")

    args = parser.parse_args()

    pkts = build_sample_packets(
        dst_ip=args.dst_ip,
        src_ip_scan=args.src_ip,
        tcp_start_port=args.tcp_start_port,
        tcp_count=args.tcp_count,
        include_udp=not args.no_udp,
        include_arp=not args.no_arp,
    )
    wrpcap(args.out, pkts)
    print(
        f"Generated {args.out} with {len(pkts)} packets (ARP poisoning={'on' if not args.no_arp else 'off'}, "
        f"UDP={'on' if not args.no_udp else 'off'}, TCP ports {args.tcp_start_port}-{args.tcp_start_port + args.tcp_count - 1})."
    )
 
 
 if __name__ == "__main__":
     main()

