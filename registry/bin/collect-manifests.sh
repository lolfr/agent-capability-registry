#!/usr/bin/env bash
# Host-side collector (cron */5): copies <SERVICES_ROOT>/*/kanaloa.yml -> <DEST>/<folder>.yml + index.json
# Why: the Kanaloa container does NOT mount the services tree (it holds .env files and secrets).
# It only reads this one directory of copied manifests.
#
#   SERVICES_ROOT=/srv/services DEST=/srv/kanaloa/data/declared ./collect-manifests.sh
set -euo pipefail
SRC=${SERVICES_ROOT:?set SERVICES_ROOT}; DST=${DEST:?set DEST}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
idx="{"; sep=""
for f in "$SRC"/*/kanaloa.yml; do
  [ -f "$f" ] || continue
  d=$(basename "$(dirname "$f")"); cp -p "$f" "$TMP/$d.yml"
  idx="$idx$sep\"$d.yml\": \"$f\""; sep=", "
done
echo "$idx}" > "$TMP/index.json"
mkdir -p "$DST"; rsync -a --delete "$TMP/" "$DST/"
