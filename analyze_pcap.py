 import argparse
 import json
 from collections import defaultdict, deque
 from dataclasses import dataclass
 from typing import Deque, Dict, List, Optional, Set, Tuple
 
 from scapy.all import rdpcap, Packet
 from scapy.layers.l2 import Ether, ARP
 from scapy.layers.inet import IP, TCP, UDP
 
 
 @dataclass
 class PortScanIndicator:
     source_ip: str
     total_unique_ports: int
     max_ports_in_window: int
     windows_exceeding_threshold: int
     protocol: str
 
 
 @dataclass
 class ArpPoisoningIndicator:
     target_ip: str
     mac_addresses_seen: List[str]
     gratuitous_arp_count: int
     conflicting_arp_reply_pairs: int
 
 
 class PcapAnalyzer:
     def __init__(self, time_window_seconds: float = 5.0, scan_threshold_in_window: int = 20, overall_scan_threshold: int = 100):
         self.time_window_seconds = time_window_seconds
         self.scan_threshold_in_window = scan_threshold_in_window
         self.overall_scan_threshold = overall_scan_threshold
 
         self.unique_mac_addresses: Set[str] = set()
         self.unique_ip_addresses: Set[str] = set()
 
         # ARP analysis structures
         self.arp_ip_to_macs: Dict[str, Set[str]] = defaultdict(set)
         self.gratuitous_arp_count_by_sender: Dict[str, int] = defaultdict(int)
         self.arp_reply_pairs_count: Dict[Tuple[str, str], int] = defaultdict(int)  # (ip, mac) -> count
 
         # Port scan analysis structures per protocol
         self.tcp_ports_by_src: Dict[str, Set[int]] = defaultdict(set)
         self.udp_ports_by_src: Dict[str, Set[int]] = defaultdict(set)
         self.tcp_windows_by_src: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)  # (time, dst_port)
         self.udp_windows_by_src: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
         self.tcp_window_unique_counter_by_src: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
         self.udp_window_unique_counter_by_src: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
         self.tcp_max_window_cardinality_by_src: Dict[str, int] = defaultdict(int)
         self.udp_max_window_cardinality_by_src: Dict[str, int] = defaultdict(int)
         self.tcp_windows_exceeded_by_src: Dict[str, int] = defaultdict(int)
         self.udp_windows_exceeded_by_src: Dict[str, int] = defaultdict(int)
 
     def analyze(self, pcap_path: str) -> None:
         packets: List[Packet] = rdpcap(pcap_path)
 
         for pkt in packets:
             self._collect_identities(pkt)
             self._analyze_arp(pkt)
             self._analyze_transport(pkt)
 
     def _collect_identities(self, pkt: Packet) -> None:
         if Ether in pkt:
             src_mac = pkt[Ether].src
             dst_mac = pkt[Ether].dst
             if src_mac:
                 self.unique_mac_addresses.add(src_mac)
             if dst_mac:
                 self.unique_mac_addresses.add(dst_mac)
 
         if IP in pkt:
             src_ip = pkt[IP].src
             dst_ip = pkt[IP].dst
             if src_ip:
                 self.unique_ip_addresses.add(src_ip)
             if dst_ip:
                 self.unique_ip_addresses.add(dst_ip)
 
     def _analyze_arp(self, pkt: Packet) -> None:
         if ARP in pkt:
             arp_layer = pkt[ARP]
             # Track IP->MAC mappings observed in ARP replies
             if arp_layer.op == 2:  # is-at (reply)
                 claimed_ip = arp_layer.psrc
                 claimed_mac = arp_layer.hwsrc
                 if claimed_ip and claimed_mac:
                     self.arp_ip_to_macs[claimed_ip].add(claimed_mac)
                     self.arp_reply_pairs_count[(claimed_ip, claimed_mac)] += 1
 
             # Gratuitous ARP: sender advertises its own IP without being asked (psrc == pdst)
             if arp_layer.psrc and arp_layer.pdst and arp_layer.psrc == arp_layer.pdst:
                 sender_mac = arp_layer.hwsrc or "unknown"
                 self.gratuitous_arp_count_by_sender[sender_mac] += 1
 
     def _analyze_transport(self, pkt: Packet) -> None:
         timestamp: Optional[float] = float(pkt.time) if hasattr(pkt, "time") else None
         if timestamp is None:
             return
 
         if IP in pkt and TCP in pkt:
             src = pkt[IP].src
             dport = int(pkt[TCP].dport)
             self._track_port_activity(
                 protocol="tcp",
                 source_ip=src,
                 dst_port=dport,
                 timestamp=timestamp,
             )
 
         elif IP in pkt and UDP in pkt:
             src = pkt[IP].src
             dport = int(pkt[UDP].dport)
             self._track_port_activity(
                 protocol="udp",
                 source_ip=src,
                 dst_port=dport,
                 timestamp=timestamp,
             )
 
     def _track_port_activity(self, protocol: str, source_ip: str, dst_port: int, timestamp: float) -> None:
         if protocol == "tcp":
             all_ports = self.tcp_ports_by_src[source_ip]
             window_q = self.tcp_windows_by_src[source_ip]
             uniq_counter = self.tcp_window_unique_counter_by_src[source_ip]
             max_card_dict = self.tcp_max_window_cardinality_by_src
             exceed_counter = self.tcp_windows_exceeded_by_src
         else:
             all_ports = self.udp_ports_by_src[source_ip]
             window_q = self.udp_windows_by_src[source_ip]
             uniq_counter = self.udp_window_unique_counter_by_src[source_ip]
             max_card_dict = self.udp_max_window_cardinality_by_src
             exceed_counter = self.udp_windows_exceeded_by_src
 
         all_ports.add(dst_port)
 
         # Slide window: enqueue current, drop older than window
         window_q.append((timestamp, dst_port))
         uniq_counter[dst_port] += 1
 
         cutoff = timestamp - self.time_window_seconds
         while window_q and window_q[0][0] < cutoff:
             _, old_port = window_q.popleft()
             uniq_counter[old_port] -= 1
             if uniq_counter[old_port] <= 0:
                 del uniq_counter[old_port]
 
         current_window_cardinality = len(uniq_counter)
         if current_window_cardinality > max_card_dict[source_ip]:
             max_card_dict[source_ip] = current_window_cardinality
 
         if current_window_cardinality >= self.scan_threshold_in_window:
             exceed_counter[source_ip] += 1
 
     def get_unique_macs(self) -> List[str]:
         return sorted(self.unique_mac_addresses)
 
     def get_unique_ips(self) -> List[str]:
         return sorted(self.unique_ip_addresses)
 
     def detect_arp_poisoning(self) -> List[ArpPoisoningIndicator]:
         indicators: List[ArpPoisoningIndicator] = []
         for ip_addr, macs in self.arp_ip_to_macs.items():
             if len(macs) > 1:
                 # Conflicting ARP replies for the same IP from multiple MACs
                 conflicting_pairs = 0
                 for mac in macs:
                     conflicting_pairs += self.arp_reply_pairs_count.get((ip_addr, mac), 0)
                 gratuitous_count = sum(self.gratuitous_arp_count_by_sender.values())
                 indicators.append(
                     ArpPoisoningIndicator(
                         target_ip=ip_addr,
                         mac_addresses_seen=sorted(macs),
                         gratuitous_arp_count=gratuitous_count,
                         conflicting_arp_reply_pairs=conflicting_pairs,
                     )
                 )
         return indicators
 
     def detect_port_scans(self) -> List[PortScanIndicator]:
         results: List[PortScanIndicator] = []
 
         for src_ip, ports in self.tcp_ports_by_src.items():
             total_unique = len(ports)
             max_in_window = self.tcp_max_window_cardinality_by_src.get(src_ip, 0)
             windows_exceeded = self.tcp_windows_exceeded_by_src.get(src_ip, 0)
             if total_unique >= self.overall_scan_threshold or max_in_window >= self.scan_threshold_in_window:
                 results.append(
                     PortScanIndicator(
                         source_ip=src_ip,
                         total_unique_ports=total_unique,
                         max_ports_in_window=max_in_window,
                         windows_exceeding_threshold=windows_exceeded,
                         protocol="TCP",
                     )
                 )
 
         for src_ip, ports in self.udp_ports_by_src.items():
             total_unique = len(ports)
             max_in_window = self.udp_max_window_cardinality_by_src.get(src_ip, 0)
             windows_exceeded = self.udp_windows_exceeded_by_src.get(src_ip, 0)
             if total_unique >= self.overall_scan_threshold or max_in_window >= self.scan_threshold_in_window:
                 results.append(
                     PortScanIndicator(
                         source_ip=src_ip,
                         total_unique_ports=total_unique,
                         max_ports_in_window=max_in_window,
                         windows_exceeding_threshold=windows_exceeded,
                         protocol="UDP",
                     )
                 )
 
         return results
 
 
 def _print_text(analyzer: PcapAnalyzer) -> None:
     print("Unique MAC addresses:")
     for mac in analyzer.get_unique_macs():
         print(f"  {mac}")
 
     print("\nUnique IP addresses:")
     for ip in analyzer.get_unique_ips():
         print(f"  {ip}")
 
     arp_indicators = analyzer.detect_arp_poisoning()
     if arp_indicators:
         print("\nARP poisoning indicators detected:")
         for ind in arp_indicators:
             print(
                 f"  Target IP: {ind.target_ip} | MACs seen: {', '.join(ind.mac_addresses_seen)} | "
                 f"Gratuitous ARPs: {ind.gratuitous_arp_count} | Conflicting replies: {ind.conflicting_arp_reply_pairs}"
             )
     else:
         print("\nNo ARP poisoning indicators detected.")
 
     scan_indicators = analyzer.detect_port_scans()
     if scan_indicators:
         print("\nPort scan indicators detected:")
         for ind in scan_indicators:
             print(
                 f"  {ind.protocol} scan from {ind.source_ip}: total_unique_ports={ind.total_unique_ports}, "
                 f"max_in_window={ind.max_ports_in_window}, windows_exceeding_threshold={ind.windows_exceeding_threshold}"
             )
     else:
         print("\nNo port scan indicators detected.")
 
 
 def _print_json(analyzer: PcapAnalyzer) -> None:
     output = {
         "unique_mac_addresses": analyzer.get_unique_macs(),
         "unique_ip_addresses": analyzer.get_unique_ips(),
         "arp_poisoning_indicators": [
             {
                 "target_ip": ind.target_ip,
                 "mac_addresses_seen": ind.mac_addresses_seen,
                 "gratuitous_arp_count": ind.gratuitous_arp_count,
                 "conflicting_arp_reply_pairs": ind.conflicting_arp_reply_pairs,
             }
             for ind in analyzer.detect_arp_poisoning()
         ],
         "port_scan_indicators": [
             {
                 "source_ip": ind.source_ip,
                 "total_unique_ports": ind.total_unique_ports,
                 "max_ports_in_window": ind.max_ports_in_window,
                 "windows_exceeding_threshold": ind.windows_exceeding_threshold,
                 "protocol": ind.protocol,
             }
             for ind in analyzer.detect_port_scans()
         ],
     }
     print(json.dumps(output, indent=2))
 
 
 def main() -> None:
     parser = argparse.ArgumentParser(description="Analyze PCAP for identities and anomalies (ARP poisoning, port scans)")
     parser.add_argument("--pcap", required=True, help="Path to the PCAP file to analyze")
     parser.add_argument("--window", type=float, default=5.0, help="Port scan time window in seconds (default: 5.0)")
     parser.add_argument("--threshold", type=int, default=20, help="Ports per window threshold (default: 20)")
     parser.add_argument("--overall", type=int, default=100, help="Overall unique ports threshold (default: 100)")
     parser.add_argument("--json", action="store_true", help="Output results in JSON format")
 
     args = parser.parse_args()
 
     analyzer = PcapAnalyzer(
         time_window_seconds=args.window,
         scan_threshold_in_window=args.threshold,
         overall_scan_threshold=args.overall,
     )
     analyzer.analyze(args.pcap)
 
     if args.json:
         _print_json(analyzer)
     else:
         _print_text(analyzer)
 
 
 if __name__ == "__main__":
     main()



