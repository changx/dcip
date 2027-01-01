#!/usr/bin/env python3
"""Refuse to publish a rebuild whose lists changed too much.

Compares every out/*-ipv4.txt / *-ipv6.txt in the working tree with the same file
at a Git ref (default HEAD). Size is measured as address space, not line count,
because collapsing can merge many lines into one:
IPv4 in /24 equivalents, IPv6 in /48 equivalents.

Fails (exit 1) when a consumer list (combined, meta, china-*, relay, vpn, hosting,
country) is missing, new, empty, or its size changed by more than --max-change
(default 0.15). --allow-new STEM[,STEM] accepts the first publication of a new list.

China lists (china-*) can grow by a whole new carrier block (IPv6 /18-/20) in one day.
Growth there is "explained" when the added space lies inside the published
china-registered list at the base ref, or inside a CN/HK/MO NRO delegation dated within
--recent-days (default 90). Explained space is left out of the change rate, so the
first NRO listing and DB-IP catching up a month later both pass without an override.
Shrinking and unexplained growth still fail. The
intermediate tiers that only feed combined are reported but never fail: their
IPv6 size is dominated by a few /29 leases and swings far more than combined.
Prints one line per list.

Usage: python3 guard.py [--base REF] [--max-change 0.15] [--allow-new relay,vpn]
"""
import argparse, datetime, ipaddress, subprocess, sys
from pathlib import Path

R = Path(__file__).resolve().parent
INFO_ONLY = ("datacenter-core", "hosting-downstream", "china-adjacent", "whois-hosting",
             "mixed-isp-hosting", "review")


def size(text, v):
    # .txt lists hold one CIDR per line; country-*.csv lines are "cidr,CC".
    nets = ipaddress.collapse_addresses(ipaddress.ip_network(x.split(",")[0]) for x in text.split())
    unit = 8 if v == 4 else 80
    return sum(n.num_addresses for n in nets) / (1 << unit)


def intervals(nets):
    """Sorted, merged [lo, hi] integer intervals of the networks."""
    out = []
    for n in sorted(ipaddress.collapse_addresses(nets)):
        lo, hi = int(n.network_address), int(n.broadcast_address)
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out


def subtract(a, b):
    """Intervals of a that are not in b (both sorted and merged)."""
    res, i = [], 0
    for lo, hi in a:
        cur = lo
        while i < len(b) and b[i][1] < cur:
            i += 1
        k = i
        while k < len(b) and b[k][0] <= hi:
            if b[k][0] > cur:
                res.append([cur, b[k][0] - 1])
            cur = max(cur, b[k][1] + 1)
            k += 1
        if cur <= hi:
            res.append([cur, hi])
    return res


def span(iv, v):
    return sum(hi - lo + 1 for lo, hi in iv) / (1 << (8 if v == 4 else 80))


def parse(text):
    return [ipaddress.ip_network(x.split(",")[0]) for x in text.split()]


def china_reference(base, days):
    """Per family: intervals of china-registered at base ∪ recent CN/HK/MO NRO delegations."""
    since = (datetime.date.today() - datetime.timedelta(days=days)).strftime("%Y%m%d")
    nets = {4: [], 6: []}
    for v in (4, 6):
        try:
            nets[v] += parse(subprocess.check_output(
                ["git", "-C", str(R), "show", f"{base}:out/china-registered-ipv{v}.txt"], text=True))
        except subprocess.CalledProcessError:
            pass
    try:
        with open(R / "data" / "nro-delegated-stats") as f:
            for line in f:
                p = line.split("|")
                if len(p) < 7 or p[1] not in ("CN", "HK", "MO") or p[6] not in ("allocated", "assigned") \
                        or not p[5].isdigit() or p[5] < since:
                    continue
                if p[2] == "ipv4":
                    lo = ipaddress.IPv4Address(p[3])
                    nets[4] += ipaddress.summarize_address_range(lo, lo + int(p[4]) - 1)
                elif p[2] == "ipv6":
                    nets[6].append(ipaddress.ip_network(f"{p[3]}/{p[4]}"))
    except FileNotFoundError:
        pass
    return {v: intervals(n) for v, n in nets.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="HEAD")
    ap.add_argument("--max-change", type=float, default=0.15)
    ap.add_argument("--allow-new", default="", help="comma-separated list stems that may be new")
    ap.add_argument("--recent-days", type=int, default=90, help="NRO delegations this new explain china-* growth")
    a = ap.parse_args()
    ref = None
    allow_new = {x for x in a.allow_new.split(",") if x}
    old_names = set(subprocess.check_output(
        ["git", "-C", str(R), "ls-tree", "--name-only", a.base, "out/"], text=True).split())
    old_names = {Path(n).name for n in old_names if n.endswith((".txt", ".csv")) and "-ipv" in n}
    new_names = {p.name for p in (R / "out").glob("*-ipv[46].txt")} | \
        {p.name for p in (R / "out").glob("country-ipv[46].csv")}
    bad = 0
    for name in sorted(old_names | new_names):
        stem = name.rsplit("-ipv", 1)[0]
        if name in new_names and name not in old_names and stem in allow_new:
            n = size((R / "out" / name).read_text(), 4 if "-ipv4." in name else 6)
            print(f"{'ok ' if n else 'BAD'} {name}: new list, {n:,.0f}")
            bad += not n
            continue
        if name not in new_names or name not in old_names:
            print(f"BAD {name}: {'missing' if name not in new_names else 'new'} list")
            bad += 1
            continue
        v = 4 if "-ipv4." in name else 6
        new = (R / "out" / name).read_text()
        old = subprocess.check_output(["git", "-C", str(R), "show", f"{a.base}:out/{name}"], text=True)
        s_new, s_old = size(new, v), size(old, v)
        if s_new == 0:
            print(f"BAD {name}: empty")
            bad += 1
            continue
        change = (s_new - s_old) / s_old if s_old else 1.0
        info = stem in INFO_ONLY
        ok = abs(change) <= a.max_change
        note = ""
        if not ok and not info and stem.startswith("china-") and s_new > s_old and s_old:
            ref = ref or china_reference(a.base, a.recent_days)
            added = subtract(intervals(parse(new)), intervals(parse(old)))
            explained = span(added, v) - span(subtract(added, ref[v]), v)
            rest = (s_new - explained - s_old) / s_old
            if abs(rest) <= a.max_change:
                ok = True
                note = f"; {explained:,.0f} explained by China registration, rest {rest:+.1%}"
        if info:
            tag = "ok " if ok else "info"
        else:
            bad += not ok
            tag = "ok " if ok else "BAD"
        print(f"{tag} {name}: {s_old:,.0f} -> {s_new:,.0f} ({change:+.1%}{note})")
    print(f"guard: {bad} list(s) outside ±{a.max_change:.0%}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
