#on fait entrer les paquets dans la pipeline
#deux sources possible: un fichier pcap, cas principal, reproductible & testable ou une capture live sur une interface

from __future__ import annotations
from typing import Iterator
from scapy.all import packet, PcapReader, sniff

def read_pcap(path: str) -> Iterator[packer]:

    with PcapReader(path) as reader:
        for pakcet in reader:
            yield packet

def sniff_live(interface: str, count: int = 0, timeout: int | None = None) -> Iterator[Packet]:
    #on capture en direct sur une interface ce qui necessite les droits root, None = illimité, pas de timeout.
    packets = sniff(iface=interface, count=count, timeout=timeout)
    yield from packets

