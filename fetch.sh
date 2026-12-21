#!/usr/bin/env bash
# Download all inputs into data/. bgp.tools tag CSVs need a non-blocked egress;
# set BGPT_VIA=<ssh-host> to fetch them through another SSH host.
# bgp.tools asks for a contact in the User-Agent: set BGPT_UA.
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p data; cd data
UA="${BGPT_UA:-dcip-ip-list - set BGPT_UA to 'project - you@example.com'}"
C=https://publicdata.caida.org/datasets

# Every download retries all errors (CAIDA resets connections; 2026-12-05 and 12-21 failed on one
# reset). When a source still fails, fetch keeps the previous file while it is younger than the
# source's limit, and prints "warning: ... keeping ..." (update-dcip.sh lists these in the release).
CURL=(curl -sSfL --retry 5 --retry-delay 30 --retry-all-errors --connect-timeout 30)

# keep_recent FILE DAYS WHAT: after a failed download, keep FILE if its mtime is less than DAYS old.
keep_recent() {
  local f=$1 days=$2 what=$3
  rm -f "$f.tmp"
  if [ -s "$f" ] && [ $(( $(date +%s) - $(stat -c %Y "$f") )) -lt $(( days * 86400 )) ]; then
    echo "warning: $what download failed; keeping $f from $(date -u -r "$f" +%FT%TZ)" >&2
  else
    echo "$what download failed and no $f newer than $days days" >&2; return 1
  fi
}
# fetch_keep FILE DAYS WHAT CURL-ARGS...: download to FILE.tmp, then replace FILE; else keep_recent.
fetch_keep() {
  local f=$1 days=$2 what=$3; shift 3
  if "${CURL[@]}" -o "$f.tmp" "$@" && [ -s "$f.tmp" ]; then mv "$f.tmp" "$f"
  else keep_recent "$f" "$days" "$what"; fi
}

fetch_keep asns.csv 3 "bgp.tools asns" -A "$UA" https://bgp.tools/asns.csv

TAGS="vpsh vpn cdn dsl mobile ddosm"
bgpt_fetch() {
  local t
  if [ -n "${BGPT_VIA:-}" ]; then
    ssh -o ConnectTimeout=30 "$BGPT_VIA" "cd /tmp && for t in $TAGS; do curl -sSfL --retry 5 --retry-delay 30 --retry-all-errors -A '$UA' -o bgpt_\$t.csv https://bgp.tools/tags/\$t.csv || exit 1; done" || return 1
    for t in $TAGS; do scp -q -o ConnectTimeout=30 "$BGPT_VIA:/tmp/bgpt_$t.csv" "bgpt_$t.csv.tmp" || return 1; done
  else
    for t in $TAGS; do "${CURL[@]}" -A "$UA" -o "bgpt_$t.csv.tmp" "https://bgp.tools/tags/$t.csv" || return 1; done
  fi
}
bgpt_ok=
for try in 1 2 3; do
  if bgpt_fetch; then bgpt_ok=1; break; fi
  [ "$try" = 3 ] || { echo "warning: bgp.tools tags attempt $try failed; retrying in 120 s" >&2; sleep 120; }
done
for t in $TAGS; do
  if [ -n "$bgpt_ok" ] && [ -s "bgpt_$t.csv.tmp" ]; then mv "bgpt_$t.csv.tmp" "bgpt_$t.csv"
  else keep_recent "bgpt_$t.csv" 3 "bgp.tools tag $t"; fi
done

fetch_keep asdb.csv 90 "ASdb" https://asdb.stanford.edu/static-website/data/2026-03_categorized_ases.csv
# PeeringDB throttles anonymous bulk queries (HTTP 429). Its data changes slowly.
fetch_keep pdb_net.json 7 "PeeringDB" --retry-max-time 180 --max-time 120 \
  'https://www.peeringdb.com/api/net?fields=asn,name,info_type,info_types,website'

# CAIDA serial-2: the newest month is the relationship graph. The two months before it are kept as
# as-rel2-<date>.txt; china.py adds only their China carrier links, because CAIDA misses some of
# those links in a given month (2026-12: AS906-AS23764 and AS35916-AS58453 vanished).
# Monthly data: on failure keep the current files while as-rel2.txt is less than 45 days old.
bz_get() {  # bz_get URL FILE: download and decompress to FILE.tmp, then replace FILE
  "${CURL[@]}" "$1" | bunzip2 > "$2.tmp" && [ -s "$2.tmp" ] && mv "$2.tmp" "$2"
}
caida_rel() {
  local rels rel keep="" r f
  rels=$("${CURL[@]}" $C/as-relationships/serial-2/ | grep -o '[0-9]\{8\}.as-rel2.txt.bz2' | sort -u | tail -3) || return 1
  [ -n "$rels" ] || return 1
  rel=$(tail -1 <<<"$rels")
  bz_get $C/as-relationships/serial-2/$rel as-rel2.txt || return 1
  for r in $(head -n -1 <<<"$rels"); do
    f=as-rel2-${r%%.*}.txt; keep="$keep $f"
    [ -s "$f" ] || bz_get $C/as-relationships/serial-2/$r "$f" || return 1
  done
  for f in as-rel2-*.txt; do [[ " $keep " == *" $f "* ]] || rm -f "$f"; done
}
caida_rel || { rm -f as-rel2*.tmp; keep_recent as-rel2.txt 45 "CAIDA as-rel2"; }

# RouteViews: newest snapshot of the current UTC month, else of the previous month
# (the new month's directory is missing for the first day or two). Daily snapshots: on failure
# keep the previous file while it is less than 5 days old.
ym_now=${RV_YM:-$(date -u +%Y/%m)}
ym_prev=$(date -u -d "${ym_now/\//-}-01 -1 month" +%Y/%m)
for v in 2:rv2:routeviews-prefix2as 6:rv6:routeviews6-prefix2as; do
  IFS=: read n tag dir <<<"$v"
  out="rv${n/2/4}.pfx2as.gz"; got=
  for ym in "$ym_now" "$ym_prev"; do
    f=$({ "${CURL[@]}" $C/routing/$dir/$ym/ 2>/dev/null || true; } \
        | grep -o "routeviews-$tag-[0-9-]*.pfx2as.gz" | sort -u | tail -1 || true)
    [ -n "$f" ] || continue
    if "${CURL[@]}" -o "$out.tmp" $C/routing/$dir/$ym/$f && gzip -t "$out.tmp"; then
      mv "$out.tmp" "$out"; got=$ym/$f; break
    fi
  done
  if [ -n "$got" ]; then echo "RouteViews $dir: $got"
  else keep_recent "$out" 5 "RouteViews $dir ($ym_now or $ym_prev)"; fi
done

if [ -d lists_vpn/.git ]; then
  git -C lists_vpn pull -q --ff-only \
    || echo "warning: lists_vpn git pull failed; keeping lists_vpn at $(git -C lists_vpn log -1 --format=%cI)" >&2
else git clone -q --depth 1 https://github.com/X4BNet/lists_vpn.git; fi

# RIR whois bulk data (no personal data). ARIN/LACNIC/AFRINIC bulk needs an agreement.
# -R gives the file the server's mtime, so the 7-day limit counts from the RIR's own export date.
for u in https://ftp.apnic.net/apnic/whois/apnic.db.inetnum.gz \
         https://ftp.apnic.net/apnic/whois/apnic.db.inet6num.gz \
         https://ftp.ripe.net/ripe/dbase/split/ripe.db.inetnum.gz \
         https://ftp.ripe.net/ripe/dbase/split/ripe.db.inet6num.gz; do
  f=$(basename "$u"); rm -f "$f.tmp"
  if "${CURL[@]}" -m 1200 -R -z "$f" -o "$f.tmp" "$u"; then
    if [ -s "$f.tmp" ]; then
      if gzip -t "$f.tmp"; then mv "$f.tmp" "$f"; else keep_recent "$f" 7 "$f (bad gzip)"; fi
    else rm -f "$f.tmp"; fi  # 304: local copy is current
  else keep_recent "$f" 7 "$f"; fi
done

# China labels: NRO combined delegation stats (all RIRs) and DB-IP Lite country geolocation.
# DB-IP Lite is CC BY 4.0: show "IP Geolocation by DB-IP" (https://db-ip.com) where it is used.
fetch_keep nro-delegated-stats 7 "NRO delegated stats" -m 600 \
  https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats
if { "${CURL[@]}" -m 600 -o dbip-country-lite.csv.gz.tmp \
       "https://download.db-ip.com/free/dbip-country-lite-$(date -u +%Y-%m).csv.gz" \
     || "${CURL[@]}" -m 600 -o dbip-country-lite.csv.gz.tmp \
       "https://download.db-ip.com/free/dbip-country-lite-$(date -u -d '-1 month' +%Y-%m).csv.gz"; } \
   && gzip -t dbip-country-lite.csv.gz.tmp; then
  mv dbip-country-lite.csv.gz.tmp dbip-country-lite.csv.gz
else keep_recent dbip-country-lite.csv.gz 45 "DB-IP country lite"; fi

# Meta's registered routes (RADB AS-FACEBOOK), merged into out/meta-* by build.py.
# radb.py writes atomically, so a failed run leaves the previous file in place.
radb_ok=
for try in 1 2 3; do
  if python3 ../radb.py radb-meta.json; then radb_ok=1; break; fi
  [ "$try" = 3 ] || sleep 60
done
[ -n "$radb_ok" ] || keep_recent radb-meta.json 7 "RADB AS-FACEBOOK"

# iCloud Private Relay egress ranges (Apple), for out/relay-*.
fetch_keep apple-private-relay.csv 3 "Private Relay" -m 300 https://mask-api.icloud.com/egress-ip-ranges.csv
echo "fetch ok"
