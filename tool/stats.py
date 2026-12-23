#statistiques sur l'ensemble des flux, 1)repartition des protocoles, 2)"top talkers" -> les ips qui echangent le plus,
#3) stats total -> nombre de flux, de paquets, d'octets.

from __future__ import annotations
from collections import Counter, defaultdict
from typing import Iterable
from .flows import Flow

def summarize(flows: Iterable[Flow]) -> dict: #dictionnaire de statistiques (peut etre affiché ou exporté)

    flows = list(flows)

    total_packets = sum(f.packets for f in flows)
    total_bytes = sum(f.bytes_total for f in flows)

    proto_flows: Counter = Counter()
    proto_bytes: Counter = Counter()
    for f in flows:
        proto_flows[f.protocol] +=1
        proto_bytes[f.protocol] += f.bytes_total

    bytes_per_ip: defaultdict[str, int] = defaultdict(int)
    for f in flows:
        bytes_per_ip[f.src_ip] += f.bytes_total
        bytes_per_ip[f.dst_ip] += f.bytes_total
    top_talkers = sorted(bytes_per_ip.items(), key=lambda kv: kv[1], reverse=True)[:10]

    return {
        "total_flows": len(flows),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocol": {
         proto: {"flows": proto_flows[proto], "bytes": proto_bytes[proto]}
         for proto in proto_flows
         },
         "top_talkers": [{"ip": ip, "bytes": b} for ip, b in top_talkers],
    }



