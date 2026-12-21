from __future__ import annotations

from typing import Iterator

from scapy.all import Packet, PcapReader, sniff


def read_pcap(path: str) -> Iterator[Packet]:
    #Lit un fichier pcap et renvoie ses paquets un par un.

    """On utilise ``PcapReader`` (et non ``rdpcap``) pour streamer le fichier :
    les paquets sont lu au fur et à mesure  sans tout charger en mémoire
    C'est indispensable dès que les captures deviennent grosses (plusieurs Go)

    :param path: chemin vers le fichier .pcap / .pcapng
    :yield: chaque paquet, dans l'ordre de capture
    """
    with PcapReader(path) as reader:
        for packet in reader:
            yield packet


def sniff_live(interface: str, count: int = 0, timeout: int | None = None) -> Iterator[Packet]:
    #Capture en direct sur une interface réseau (nécessite les droits root).

    :param interface: nom de l'interface (ex. "eth0", "wlan0")
    :param count: nombre de paquets à capturer (0 = illimité)
    :param timeout: durée maximale de capture en secondes (None = illimité)
    :yield: chaque paquet capturé

    Note : ``sniff`` de scapy renvoie une liste à la fin. Pour garder une
    interface homogène avec ``read_pcap`` (un générateur), on l'enveloppe ici.
    En production on utiliserait le paramètre ``prn`` de sniff pour traiter
    à la volée ; on reste simple pour la semaine 1.
    """
    packets = sniff(iface=interface, count=count, timeout=timeout)
    yield from packets
