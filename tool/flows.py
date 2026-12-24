#moteur de flux, le coeur conceptuel de l'analyzer
#ici on va regrouper les miliers de paquets isolés qui ne veulent rien dire, et les regrouper en "conversation"
#on va gerer 5 tuple, par les quels sont identifiés les conversations, on a : ip src, port src, ip destination, port destination, protocole.
#Ce qu'il faut souligner c'est qu'une conversation est bidirectionelle, le paquer de A vers B fait partie du meme echange quedu paquet qui va de B vers A, on va normaliser la clef pour que les deux sens tombe dans le meme flux, tout en garant evidemment le sens associe, (ce qui va nous etre utile lorsqu'on va s'attaquer aux exfiltration, l'upload est anormalement enorme...).

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional, Tuple
from .parsing import Packetinfo

#type de la clef de flux normalisée. On trie donc les deux extrémités pour que les clefs (A, B) && (B, A) donnent la meme clef

FlowKey = Tuple[str, Optional[int], str, Optional[int], str]

def make_flow_key(pkt: Packetinfo) -> Tuple[FlowKey, bool]:
    #on va donc comparer (ip, port)

    endpoint_a = (pkt.src_ip, pkt.src_port)
    endpoint_b = (pkt.dst_ip, pkt.dst_port)

    if endpoint_a <= endpoint_b:
        key: FlowKey = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.protocol)
        is_forward = True
    else:
        key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.protocol)
        is_forward = False
    return key, is_forward #is_forward est true si le paquet va dans le sens de la clef; endpoint1 -> endpoint2, False s'il v                           a dans l'autre sens. ca permet de compter separement les octets montants/descendants.

@dataclass
class Flow:
    #les statistiques de la conversation reseau,

    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    protocol: str

    packets: int = 0
    bytes_total: int = 0 #bytes totaux, prend en compte les deux sens
    bytes_forward: int = 0 #octets de endpointA -> endpointB
    bytes_backward: int = 0 # // b -> A
    first_seen: float = field(default=0.0) #timestamp du premier packet
    last_seen: float = field(default=0.0) #timestamps du dernier packet

    #horodatage de tous les paquets, ce qui va surtout nous etre utile lorsqu'on va traiter ke beaconing,
    #on va detecter les regulatité temporelle, (on les gardes dans l'ordre d'arrivé).

    timestamps: list[float] = field(default_factory=list)
    dns_qnames: list[str] = field(default_factory=list) #nom de domaine, necessaire pour l'outil de detection dns tunneling

    def add(self, pkt: PacketInfo, is_forward: bool) -> None:
        #on integre un paquet dans les stats du flux
        
        if self.packets == 0:
            self.first_seen = pkt.timestamp
        self.packets += 1
        self.bytes_total = pkt.lenght
        if is_forward:
            self.bytes_forward += pkt.lenght
        else:
            self.bytes_backward += pkt.lenght
        self.last_seen = pkt.timestamp
        self.timestamps.append(pkt.timestamp)
        if pkt.dns_qname:
            self.dns_qnames.append(pkt.dns_qname)

    @property
    def duration(self) -> float:
        #on calcul la duree de la conversation, en secondes
        return self.last_seen - self.first_seen
    
    def to_dict(self) -> dict:
         return {
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packets": self.packets,
            "bytes_total": self.bytes_total,
            "bytes_forward": self.bytes_forward,
            "bytes_backward": self.bytes_backward,
            "duration": round(self.duration, 6),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        } #aide pour la sortie json;

class FlowTable:
    #collection des fluxs, dictionnaire : on donne des packetinfos, on range dans le bon flux

    def __init__(self) -> None:
        self.flows: Dict[FlowKey, Flow] = {}

    def add_packet(self, pkt: PacketInfo) -> None:
            #range le paquet dans le flux correspondant,

        key, is_forward = make_flow_key(pkt)
        flow = self._flows.get(key)
        if flow is None:
            e1_ip, e1_port, e2_ip, e2_port, proto = key #premier paquet de la conversation, on crée le flux, 
            flow = Flow(
                src_ip=e1_ip,
                src_port=e1_port,
                dst_ip=e2_ip,
                dst_port=e2_port,
                protocol=proto,
            )
            self._flows[key] = flow
        flow.add(pkt, is_forward)

    def flows(self) -> Iterable[flow]:
            #renvoie tous les flux, (l'ordre est pas garanti ici);
        return self._flows.values()
        
    def __len__(self) -> int:
        return len(self._flows)

def build_flows(packets: Iterable[PacketInfo]) -> FlowTable:
    #on passe les paquets parsés a CLI, elle renvoie la table de flux complete

    table = FlowTable()
    for pkt in packets:
        table.add_packet(pkt)
    return table
