from __future__ import annotations
import argparse
import sys
from typing import Iterator
from . import __version__
from .capture import read_pcap, sniff_live
from .flows import FlowTable, build_flows
from .parsing import PacketInfo, parse_packet
from .stats import summarize

def _parse_stream(raw_packets) -> Iterator[PacketInfo]:
    
    for raw in raw_packets:
        info = parse_packet(raw)
        if info is not None:
            yield info

def _format_bytes(n: int) -> str:
    
    value = float(n)
    for unit in ("o", "Ko", "Mo", "Go"):
        if value < 1024 or unit == "Go":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Go"

def _print_report(table: FlowTable, top: int) -> None:

    summary = summarize(table.flows())

    print("=" * 60)
    print(" FlowHound -- synthese de la capture")
    print("=" * 60)
    print(f"Flux    : {summary['total_flows']}")
    print(f"Paquets : {summary['total_packets']}")
    print(f"Volume  : {_format_bytes(summary['total_bytes'])}")
    print()

    print("Protocoles   :")
    for proto, data in sorted(
            summary["protocols"].items(), key=lambda kv: kv[1][bytes], reverse=True
    ):
        print(f"    {proto:6}   {data['flows']:4} flux  {_format_bytes(data['bytes'])}")
    print()

    print(f"Top {top} talkers (per volume) :")
    for entry in summary["top_talkers"][:top]:
        print(f"    {entry['ip']:40}    {_format_bytes(entry['bytes'])}")
    print()

    biggest = sorted(table.flows(), key=lambda f: f.bytes_total, reverse=True)[:top]
    print(f"Top {top} flux (per volume) :")
    for f in biggest:
        src = f"{f.src_ip}:{f.src_port}" if f.src_port else f.src_ip
        dst = f"{f.dst_ip}:{f.dst_port}" if f.dst_port else f.dst_ip
        print(
                f"  {src:24} -> {dst:24} {f.protocol:5} "
                f"{f.packets:4}p  {_format_bytes(f.bytes_total)}"
        )

def _print_alerts(alerts: list) -> None:
    #ici on affiche les alertes activées par les detecteurs, tries par criticitée.
    print()
    print("=" * 60)
    print("  Detections")
    print("=" * 60)

    if not alerts:
        print("Aucune anomalie detectee")
        return

    order = {"high": 0, "medium": 1, "low": 2}
    alerts = sorted(alerts, key=lambda a: order.get(a.severity, 3))

    marker = {"high"; "[HIGH]", "medium": "[MEDIUM]", "low": "[LOW]     "}

    for a in alerts:
        print(f"\n{marker.get(a.severity, '[?]')} {a.title}")
        print(f"    {a.description}")

def cmd_analyze(args:   argparse.Namespace) -> int:
    if args.interface:
        print(f"[*] Capture live sur {args.interface} (Ctrl-C pour arrêter)...")
        raw = sniff_live(args.interface, count=args.count, timeout=args.timeout)
    else:
        print(f"[*] Lecture de {args.source}...")
        raw = read_pcap(args.source)

    table = build_flows(_parse_stream(raw))
    _print_report(table, top=args.top)

    if not args.no_detect:
        alerts = run_detectors(default_detectors(), table.flows())
        _print_alerts(alerts)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flowhound",
        description="Analyseur de trafic réseau passif.",
    )
    parser.add_argument("--version", action="version", version=f"FlowHound {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="analyser une capture ou une interface")
    p_analyze.add_argument(
        "source",
        nargs="?",
        help="chemin vers un fichier pcap (omis si --interface est utilisé)",
    )
    p_analyze.add_argument(
        "-i", "--interface", help="capturer en direct sur cette interface (ex. eth0)"
    )
    p_analyze.add_argument(
        "-c", "--count", type=int, default=0,
        help="nombre de paquets à capturer en live (0 = illimité)",
    )
    p_analyze.add_argument(
        "-t", "--timeout", type=int, default=None,
        help="durée max de capture live en secondes",
    )
    p_analyze.add_argument(
        "--top", type=int, default=10, help="nombre d'entrées à afficher dans les tops",
    )
    p_analyze.add_argument(
        "--no-detect", action="store_true",
        help="n'exécuter que les statistiques, sans la phase de détection",
    )
    p_analyze.set_defaults(func=cmd_analyze)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze" and not args.source and not args.interface:
        parser.error("il faut fournir un fichier pcap ou --interface")

    return args.func(args)

if __name__ == "__main__":
    sys.exit(main())

