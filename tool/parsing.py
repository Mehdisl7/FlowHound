#Ici on va transformer un paquer scapy brut en data exploitable, le paquet reseau est un emilement de couches (osi/tcp-ip)
#ethernet(L2) -> IP(L3) -> tcp/udp(L4) -> DNS/HTTP...(L7)
#On va extraire les champs qui vont nous interesser, dans un format stable, ici une structure packetinfo,
#le reste du programme ne manipule pas d'objet scapy directement, l'avantage de travailler avec packetinfo, est que si
#un jour on change de bibliotheque de capture, seul ce fichier est à modifier ;

from scapy.all import IP, IPv6, TCP, UDP, Packet
from scapy.layers.dns import DNS, DNSQR
from dataclasses import dataclass

@dataclass(frozen=True) #frozen=True, rend l'objet non hashable, une fois créé un packetinfo change plus, ca permet d'eviter
                        #les modifications accidentelles
class PacketInfo:
    
    timestamp: float #horodatage de la capture,
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int]
    dst_port: Optional[int]
    lenght: int
    dns_qname: Optional[str] = None #nom de domaine demandé, requete dns
    tcp_flags: Optional[str] = None #flag tcp, par exemple S pour SYN

def parse_packet(packet: Packet) -> Optional[PacketInfo]:
    #c'est ici qu'on extrait un packetinfo d'un paquet scapy
    #on renvoie None si le paquer n'a pas de couche ip; (on va ignonrer l'ARP pur, les trams ethernet non ip, 
    #ce qui va nous permettre de simplifier tout le reste de la pipeline


    #------- couche 3 IP -> ipv4 || ipv6 -------------#

    if packet.haslayer(IP):
        ip_layer = packet[ip]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
    else:
        return None #pas de couche IP,

    timestamp = float(packet.time) #horodatage, scapy va le stocket dans packet.time, on caste (Edecimal -> float)
    lenght = len(packet)

    protocol = "OTHER"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None
    dns_qname: Optional[str] = None
    #valeur par defaut, qui seront ecraser si on trouve du L4.


    #------------ couche 4 : TCP / UDP ----------------------#




