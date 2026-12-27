#!/bin/sh
# Entry point of the enforcer container. The addon is copied out of the checkout, so an edit
# cannot hot-reload a broken file, and it must load before mitmdump starts: mitmdump forwards
# everything when its script fails.
set -eu
export PYTHONUNBUFFERED=1  # config problems must show up in `docker logs` at once
src=$(dirname "$0")
dst=$(mktemp -d)
cp "$src"/*.py "$dst"/
PYTHONDONTWRITEBYTECODE=1 python3 "$dst/enforcer.py"
exec mitmdump --set=rawtcp=false --set=connection_strategy=lazy --flow-detail=0 -s "$dst/enforcer.py" "$@"
