#!/usr/bin/env python3
"""Generate a Docker deployment for one chain profile.

Writes deploy/<chain>/ with
  peers.txt            all addresses, read by every node
  tc/<region>.sh       egress shaping for a node in <region>: one netem delay per destination region
  docker-compose.yml   one container per validator, plus the client and the provider

Validators are spread over regions by a weight column of config/regions.csv (sources in
config/regions.md). Delays come from config/owd.csv (source in its header). Each region gets its own
/22 of 10.100.0.0/16, so one u32 filter per region selects the delay towards it.

CPU pinning: the first --system-cores CPUs are left to the system and Docker, the next --client-cores
are shared by the clients and providers, and the validators take the rest, --per-core to a CPU.
"""

import argparse
import csv
import math
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PORT = 7000


def read_csv(name):
    with open(ROOT / "config" / name) as f:
        return list(csv.DictReader(l for l in f if not l.startswith("#")))


def spread(n, weights):
    """Largest-remainder split of n validators over regions."""
    total = sum(weights.values())
    exact = {r: n * w / total for r, w in weights.items()}
    counts = {r: int(x) for r, x in exact.items()}
    for r in sorted(exact, key=lambda r: exact[r] - counts[r], reverse=True)[: n - sum(counts.values())]:
        counts[r] += 1
    return counts


def ip(k, j):
    """Address j in region k: 10.100.(4k + j // 240).(10 + j % 240). Validators use j < 720,
    clients and providers j >= 720."""
    return f"10.100.{4 * k + j // 240}.{10 + j % 240}"


def tc_script(src, regions, owd, jitter):
    # One link of $BW per node, in each direction.
    # Upload: everything the node sends shares one $BW limit (class 1:1); the region classes under it
    #   only add the one-way delay to that region (each is guaranteed 1mbit and borrows up to $BW).
    # Download: everything the node receives is redirected through ifb0 and limited to $BW there.
    cls = "htb rate 1mbit ceil $BW quantum 60000"
    lines = [
        "#!/bin/sh",
        f"# Network of a node in {src}: $BW up, $BW down, one-way delay per destination region.",
        "set -e",
        'BW="${BW:-100mbit}"',
        "# upload",
        "tc qdisc add dev eth0 root handle 1: htb default 99",
        "tc class add dev eth0 parent 1: classid 1:1 htb rate $BW",
        f"tc class add dev eth0 parent 1:1 classid 1:99 {cls}",
    ]
    for k, dst in enumerate(regions):
        d = owd[src][dst]
        jit = f" {jitter}ms distribution normal" if jitter > 0 else ""
        c = 10 + k
        lines += [
            f"# to {dst}",
            f"tc class add dev eth0 parent 1:1 classid 1:{c} {cls}",
            f"tc qdisc add dev eth0 parent 1:{c} handle {c}: netem delay {d}ms{jit} limit 1000000",
            f"tc filter add dev eth0 parent 1: protocol ip prio 1 u32 match ip dst 10.100.{4 * k}.0/22 flowid 1:{c}",
        ]
    lines += [
        "# download",
        "ip link add ifb0 type ifb",
        "ip link set ifb0 up",
        "tc qdisc add dev eth0 handle ffff: ingress",
        "tc filter add dev eth0 parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev ifb0",
        "tc qdisc add dev ifb0 root handle 1: htb default 1",
        "tc class add dev ifb0 parent 1: classid 1:1 htb rate $BW quantum 60000",
        "tc qdisc add dev ifb0 parent 1:1 pfifo limit 100000",
    ]
    return "\n".join(lines) + "\n"

def service(name, role, region, addr, extra="", cpuset=None):
    pin = f'\n    cpuset: "{cpuset}"' if cpuset else ""
    return f"""  {name}:
    <<: *node
    command: ["{role}"]{pin}
    environment:
      <<: *env
      REGION: {region}{extra}
    networks:
      sim:
        ipv4_address: {addr}
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("chain")
    ap.add_argument("--weights", default="eth", help="weight column of config/regions.csv (eth or sol)")
    ap.add_argument("--client-region", default="eu-central-1")
    ap.add_argument("--provider-region", default="us-east-1")
    ap.add_argument("--jitter-ms", type=float, default=0, help="netem jitter, reorders packets if > 0")
    ap.add_argument("--n", type=int, help="override the chain's validator count")
    ap.add_argument("--pairs", type=int, default=1, help="number of client/provider pairs (at most 120)")
    ap.add_argument("--per-core", default="auto", help="validators per CPU: auto (the smallest number that "
                    "fits the largest committee in chains.csv on this machine), a number, or 0 for no pinning")
    ap.add_argument("--client-cores", type=int, default=8, help="CPUs shared by the clients and providers")
    ap.add_argument("--system-cores", type=int, default=2, help="CPUs left to the system and Docker")
    args = ap.parse_args()

    chain = {c["name"]: c for c in read_csv("chains.csv")}[args.chain]
    n = args.n or int(chain["n"])
    weights = {r["region"]: float(r[args.weights]) for r in read_csv("regions.csv")}
    regions = list(weights)
    owd = {row["from"]: row for row in read_csv("owd.csv")}
    counts = spread(n, weights)

    out = ROOT / "deploy" / args.chain
    (out / "tc").mkdir(parents=True, exist_ok=True)
    (ROOT / "results").mkdir(exist_ok=True)

    nodes = []  # (service, role, region, ip)
    for k, r in enumerate(regions):
        for j in range(counts[r]):
            nodes.append((f"v{len(nodes)}", "validator", r, ip(k, j)))
    assert max(counts.values()) <= 720 and args.pairs <= 120
    for p in range(args.pairs):
        for role, r, j in [("client", args.client_region, 720 + 2 * p), ("provider", args.provider_region, 721 + 2 * p)]:
            nodes.append((f"{role}{p}", role, r, ip(regions.index(r), j)))

    reserved = args.system_cores + args.client_cores
    free = os.cpu_count() - reserved
    if args.per_core == "auto" and free < 1:
        sys.exit(f"{os.cpu_count()} CPUs leave none for validators after {reserved} reserved")
    largest = max(int(c["n"]) for c in read_csv("chains.csv"))
    per_core = math.ceil(largest / free) if args.per_core == "auto" else int(args.per_core)
    cpuset = {}
    if per_core > 0:
        if n > free * per_core:
            sys.exit(f"{n} validators at {per_core} per CPU need {math.ceil(n / per_core)} CPUs, {free} are free")
        for i, (name, role, _, _) in enumerate(nodes):  # validators come first in nodes
            cpuset[name] = str(reserved + i // per_core) if role == "validator" else f"{args.system_cores}-{reserved - 1}"

    with open(out / "peers.txt", "w") as f:
        f.writelines(f"{role} {addr}:{PORT}\n" for _, role, _, addr in nodes)
    for r in regions:
        (out / "tc" / f"{r}.sh").write_text(tc_script(r, regions, owd, args.jitter_ms))

    compose = f"""# Generated by gen.py for {args.chain}: {n} validators {counts}
name: fastsim-{args.chain}
x-env: &env
  PEERS: /config/peers.txt
  RESULTS: /results/${{OUT:-}}
  RUN: ${{RUN:-}}
  NETEM: ${{NETEM:-1}}
  BW: ${{BW:-100mbit}}
  WORKERS: ${{WORKERS:-1}}
  OPTION: ${{OPTION:-A}}
  TASKS: ${{TASKS:-200}}
  CONCURRENCY: ${{CONCURRENCY:-1}}
  WARMUP_S: ${{WARMUP_S:-5}}
  Y_BYTES: ${{Y_BYTES:-4096}}
  PROOF_BYTES: ${{PROOF_BYTES:-8192}}
  FORWARD: ${{FORWARD:-1}}
x-node: &node
  image: ${{IMAGE:-fastsim}}
  cap_add: [NET_ADMIN]
  volumes:
    - ./:/config:ro
    - ../../results:/results
networks:
  sim:
    driver: bridge
    ipam:
      config:
        - subnet: 10.100.0.0/16
services:
"""
    for i, (name, role, r, addr) in enumerate(nodes):
        extra = f'\n      ID: "{i}"' if role == "validator" else f'\n      PAIR: "{name[len(role):]}"'
        compose += service(name, role, r, addr, extra, cpuset.get(name))
    (out / "docker-compose.yml").write_text(compose)
    print(f"{args.chain}: {n} validators, {args.pairs} pairs, {per_core} validators per CPU, {args.weights} weights {({r: c for r, c in counts.items() if c})} -> {out}")


if __name__ == "__main__":
    main()