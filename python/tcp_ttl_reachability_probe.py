#!/usr/bin/env python3
"""
TCP TTL reachability probe for Windows.

This script improves stability by correlating ICMP replies with the exact probe
packet (inner dst/src ports + destination IP), which helps when routers attach
extra information.

Requires:
  - Python 3.10+
  - scapy

Run as Administrator when packet capture requires elevated privileges.
"""

from __future__ import annotations

import argparse
import json
import random
import socket
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from scapy.all import ICMP, IP, IPerror, TCP, TCPerror, conf, sr1  # type: ignore


@dataclass
class ProbeResult:
    kind: str
    hop_ip: Optional[str] = None
    detail: str = ""


def load_config_file(config_path: str) -> dict:
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError("Config root must be a JSON object")

    return data


def resolve_args(args: argparse.Namespace) -> argparse.Namespace:
    cfg = {}
    if args.config:
        cfg = load_config_file(args.config)

    # CLI values take precedence over config file values.
    args.name = args.name if args.name is not None else cfg.get("name", "Target")
    args.ip = args.ip if args.ip is not None else cfg.get("ip")
    args.port = args.port if args.port is not None else cfg.get("port")

    args.max_ttl = args.max_ttl if args.max_ttl is not None else cfg.get("max_ttl", 20)
    args.timeout = args.timeout if args.timeout is not None else cfg.get("timeout", 3.0)
    args.retries = args.retries if args.retries is not None else cfg.get("retries", 2)
    args.rescue_retries = args.rescue_retries if args.rescue_retries is not None else cfg.get("rescue_retries", 3)
    args.rescue_timeout_multiplier = (
        args.rescue_timeout_multiplier
        if args.rescue_timeout_multiplier is not None
        else cfg.get("rescue_timeout_multiplier", 1.8)
    )

    return args


def build_target_runs(args: argparse.Namespace) -> list[dict[str, Any]]:
    cfg: dict[str, Any] = {}
    if args.config:
        cfg = load_config_file(args.config)

    defaults = cfg.get("defaults", {}) if isinstance(cfg.get("defaults"), dict) else {}

    # Backward-compatible single target values from top-level config.
    fallback_name = cfg.get("name", "Target")
    fallback_ip = cfg.get("ip")
    fallback_port = cfg.get("port")
    fallback_max_ttl = cfg.get("max_ttl", 20)
    fallback_timeout = cfg.get("timeout", 3.0)
    fallback_retries = cfg.get("retries", 2)
    fallback_rescue_retries = cfg.get("rescue_retries", 3)
    fallback_rescue_timeout_multiplier = cfg.get("rescue_timeout_multiplier", 1.8)

    def take(cli_value, default_value):
        return cli_value if cli_value is not None else default_value

    cli_has_single_target_fields = args.ip is not None or args.port is not None or args.name is not None
    cfg_targets = cfg.get("targets")

    # If CLI target fields are specified, force single target mode.
    if cli_has_single_target_fields or not isinstance(cfg_targets, list) or len(cfg_targets) == 0:
        run = {
            "name": take(args.name, fallback_name),
            "ip": take(args.ip, fallback_ip),
            "port": take(args.port, fallback_port),
            "max_ttl": take(args.max_ttl, take(defaults.get("max_ttl"), fallback_max_ttl)),
            "timeout": take(args.timeout, take(defaults.get("timeout"), fallback_timeout)),
            "retries": take(args.retries, take(defaults.get("retries"), fallback_retries)),
            "rescue_retries": take(
                args.rescue_retries,
                take(defaults.get("rescue_retries"), fallback_rescue_retries),
            ),
            "rescue_timeout_multiplier": take(
                args.rescue_timeout_multiplier,
                take(defaults.get("rescue_timeout_multiplier"), fallback_rescue_timeout_multiplier),
            ),
        }
        return [run]

    runs: list[dict[str, Any]] = []
    for idx, target in enumerate(cfg_targets, start=1):
        if not isinstance(target, dict):
            raise ValueError(f"targets[{idx}] must be an object")

        run = {
            "name": target.get("name", f"Target-{idx}"),
            "ip": target.get("ip"),
            "port": target.get("port"),
            "max_ttl": take(args.max_ttl, target.get("max_ttl", take(defaults.get("max_ttl"), fallback_max_ttl))),
            "timeout": take(args.timeout, target.get("timeout", take(defaults.get("timeout"), fallback_timeout))),
            "retries": take(args.retries, target.get("retries", take(defaults.get("retries"), fallback_retries))),
            "rescue_retries": take(
                args.rescue_retries,
                target.get("rescue_retries", take(defaults.get("rescue_retries"), fallback_rescue_retries)),
            ),
            "rescue_timeout_multiplier": take(
                args.rescue_timeout_multiplier,
                target.get(
                    "rescue_timeout_multiplier",
                    take(defaults.get("rescue_timeout_multiplier"), fallback_rescue_timeout_multiplier),
                ),
            ),
        }
        runs.append(run)

    return runs


def validate_run(run: dict[str, Any], index: int) -> None:
    prefix = f"targets[{index}]"

    if run.get("ip") is None:
        raise ValueError(f"{prefix}: target IP is required")
    if run.get("port") is None:
        raise ValueError(f"{prefix}: target port is required")

    try:
        socket.inet_aton(str(run["ip"]))
    except OSError:
        raise ValueError(f"{prefix}: ip must be an IPv4 address")

    if not (1 <= int(run["port"]) <= 65535):
        raise ValueError(f"{prefix}: port must be in range 1-65535")

    if int(run["max_ttl"]) < 1:
        raise ValueError(f"{prefix}: max_ttl must be >= 1")

    if float(run["timeout"]) <= 0:
        raise ValueError(f"{prefix}: timeout must be > 0")

    if int(run["retries"]) < 1:
        raise ValueError(f"{prefix}: retries must be >= 1")

    if int(run["rescue_retries"]) < 0:
        raise ValueError(f"{prefix}: rescue_retries must be >= 0")

    if float(run["rescue_timeout_multiplier"]) <= 0:
        raise ValueError(f"{prefix}: rescue_timeout_multiplier must be > 0")


def tcp_connect_with_ttl(target_ip: str, target_port: int, ttl: int, timeout: float) -> tuple[bool, str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    s.settimeout(timeout)
    try:
        s.connect((target_ip, target_port))
        return True, "Connected"
    except socket.timeout:
        return False, "Timeout"
    except OSError as ex:
        return False, f"SocketError: {ex}"
    finally:
        s.close()


def parse_probe_packet(
    reply,
    target_ip: str,
    target_port: int,
    src_port: int,
) -> Optional[ProbeResult]:
    if IP not in reply:
        return None

    # ICMP Time Exceeded / Destination Unreachable with quoted inner packet.
    if ICMP in reply and reply[ICMP].type in (11, 3):
        inner_ip = None
        inner_tcp = None

        # Depending on Scapy dissection, quoted headers can appear as IP/TCP or IPerror/TCPerror.
        if IPerror in reply and TCPerror in reply:
            inner_ip = reply[IPerror]
            inner_tcp = reply[TCPerror]
        else:
            inner = reply[ICMP].payload
            if IP in inner and TCP in inner:
                inner_ip = inner[IP]
                inner_tcp = inner[TCP]

        if inner_ip is not None and inner_tcp is not None:
            if inner_ip.dst == target_ip and inner_tcp.dport == target_port and inner_tcp.sport == src_port:
                if reply[ICMP].type == 11 and reply[ICMP].code == 0:
                    return ProbeResult("ttl_exceeded", hop_ip=reply[IP].src, detail="ICMP TTL exceeded")
                return ProbeResult("icmp_unreachable", hop_ip=reply[IP].src, detail="ICMP destination unreachable")

    # TCP from target to our ephemeral src_port means packet reached target side.
    if TCP in reply:
        ip = reply[IP]
        tcp = reply[TCP]
        if ip.src == target_ip and tcp.dport == src_port and tcp.sport == target_port:
            flags = int(tcp.flags)
            if flags & 0x12 == 0x12:
                return ProbeResult("tcp_synack", hop_ip=ip.src, detail="SYN-ACK")
            if flags & 0x04:
                return ProbeResult("tcp_rst", hop_ip=ip.src, detail="RST")

    return None


def probe_once(
    target_ip: str,
    target_port: int,
    ttl: int,
    timeout: float,
) -> ProbeResult:
    src_port = random.randint(30000, 60000)
    seq = random.randint(1, 0x7FFFFFFF)
    packet = IP(dst=target_ip, ttl=ttl) / TCP(sport=src_port, dport=target_port, flags="S", seq=seq)

    reply = sr1(packet, timeout=timeout, verbose=False)
    if reply is None:
        return ProbeResult("no_reply", detail="No matching ICMP/TCP reply")

    parsed = parse_probe_packet(reply, target_ip=target_ip, target_port=target_port, src_port=src_port)
    if parsed is not None:
        return parsed

    return ProbeResult("unknown", hop_ip=reply[IP].src if IP in reply else None, detail=reply.summary())


def pick_best_result(results: list[ProbeResult]) -> Optional[ProbeResult]:
    if not results:
        return None

    ttl_exceeded = [r for r in results if r.kind == "ttl_exceeded"]
    if ttl_exceeded:
        counter = Counter(r.hop_ip for r in ttl_exceeded if r.hop_ip)
        if counter:
            hop_ip, votes = counter.most_common(1)[0]
            return ProbeResult("ttl_exceeded", hop_ip=hop_ip, detail=f"majority {votes}/{len(results)}")
        return ttl_exceeded[0]

    icmp_unreach = [r for r in results if r.kind == "icmp_unreachable"]
    if icmp_unreach:
        counter = Counter(r.hop_ip for r in icmp_unreach if r.hop_ip)
        if counter:
            hop_ip, votes = counter.most_common(1)[0]
            return ProbeResult("icmp_unreachable", hop_ip=hop_ip, detail=f"majority {votes}/{len(results)}")
        return icmp_unreach[0]

    for kind in ("tcp_synack", "tcp_rst", "unknown", "no_reply"):
        for result in results:
            if result.kind == kind:
                return result

    return results[0]


def run_probe(
    name: str,
    target_ip: str,
    target_port: int,
    max_ttl: int,
    timeout: float,
    retries: int,
    rescue_retries: int,
    rescue_timeout_multiplier: float,
) -> int:
    print(f"\n=== Target: {name}:{target_ip}:{target_port} ===")
    print(f"=== TCP TTL Probe (max_ttl={max_ttl}, timeout={timeout}s, retries={retries}) ===")

    # Use libpcap mode on Windows for better sniff stability.
    conf.use_pcap = True

    for ttl in range(1, max_ttl + 1):
        ttl_results: list[ProbeResult] = []

        for _ in range(retries):
            probe_result = probe_once(
                target_ip=target_ip,
                target_port=target_port,
                ttl=ttl,
                timeout=timeout,
            )
            ttl_results.append(probe_result)
            time.sleep(0.05)

        # Rescue phase: if all regular probes missed, retry with longer timeout.
        if all(r.kind == "no_reply" for r in ttl_results):
            rescue_timeout = timeout * rescue_timeout_multiplier
            for _ in range(rescue_retries):
                probe_result = probe_once(
                    target_ip=target_ip,
                    target_port=target_port,
                    ttl=ttl,
                    timeout=rescue_timeout,
                )
                ttl_results.append(probe_result)
                time.sleep(0.05)

        best = pick_best_result(ttl_results)

        connected, connect_detail = tcp_connect_with_ttl(
            target_ip=target_ip,
            target_port=target_port,
            ttl=ttl,
            timeout=timeout,
        )

        if connected:
            print(f"TTL {ttl:2d} -> Success (Reached Target)")
            return 0

        if best is None or best.kind == "no_reply":
            print(f"TTL {ttl:2d} -> No ICMP/TCP reply (possibly filtered)")
            continue

        if best.kind == "ttl_exceeded":
            print(f"TTL {ttl:2d} -> TTL Exceeded at hop: {best.hop_ip} ({best.detail})")
            continue

        if best.kind == "icmp_unreachable":
            print(f"TTL {ttl:2d} -> ICMP Unreachable from: {best.hop_ip} ({best.detail})")
            continue

        if best.kind in ("tcp_synack", "tcp_rst"):
            print(f"TTL {ttl:2d} -> Reached target network ({best.detail}), connect result: {connect_detail}")
            continue

        print(f"TTL {ttl:2d} -> Unknown probe result: {best.detail}")

    print("Result: Target was not connected within max TTL.")
    return 1


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="TCP TTL reachability probe with strict ICMP correlation")
    p.add_argument("--config", help="Path to JSON config file")
    p.add_argument("--name", help="Target display name")
    p.add_argument("--ip", help="Target IPv4 address")
    p.add_argument("--port", type=int, help="Target TCP port")
    p.add_argument("--max-ttl", type=int)
    p.add_argument("--timeout", type=float, help="Timeout per probe in seconds")
    p.add_argument("--retries", type=int, help="Retries per TTL")
    p.add_argument("--rescue-retries", type=int, help="Extra retries when a TTL gets only no-reply")
    p.add_argument("--rescue-timeout-multiplier", type=float, help="Timeout multiplier for rescue probes")
    return p.parse_args()


def main() -> int:
    try:
        args = parse_args()
        runs = build_target_runs(args)
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as ex:
        print(f"Error: {ex}", file=sys.stderr)
        return 2

    try:
        for idx, run in enumerate(runs, start=1):
            validate_run(run, idx)
    except ValueError as ex:
        print(f"Error: {ex}", file=sys.stderr)
        return 2

    exit_code = 0
    for run in runs:
        rc = run_probe(
            name=str(run["name"]),
            target_ip=str(run["ip"]),
            target_port=int(run["port"]),
            max_ttl=int(run["max_ttl"]),
            timeout=float(run["timeout"]),
            retries=int(run["retries"]),
            rescue_retries=int(run["rescue_retries"]),
            rescue_timeout_multiplier=float(run["rescue_timeout_multiplier"]),
        )
        if rc != 0:
            exit_code = rc

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
