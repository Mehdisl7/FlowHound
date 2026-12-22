#moteur de flux, le coeur conceptuel de l'analyzer
#ici on va regrouper les miliers de paquets isolés qui ne veulent rien dire, et les regrouper en "conversation"
#on va gerer 5 tuple, par les quels sont identifiés les conversations, on a : ip src, port src, ip destination, port destination, protocole.
#Ce qu'il faut souligner c'est qu'une conversation est bidirectionelle, le paquer de A vers B fait partie du meme echange quedu paquet qui va de B vers A, on va normaliser la clef pour que les deux sens tombe dans le meme flux, tout en garant evidemment le sens associe, (ce qui va nous etre utile lorsqu'on va s'attaquer aux exfiltration, l'upload est anormalement enorme...).

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional, Tuple
from .parsing import Packetinfo

#type de la clef de flux normalisée. On trie donc les deux extrémités pour que les clefs (A, B) && (B, A) donnent la meme clef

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




