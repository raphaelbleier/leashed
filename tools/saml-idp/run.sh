#!/usr/bin/env bash
# Start the local SAML test IdP inside bb-toolbox (foreground; Ctrl-C stops it).
# All arguments go to idp.py. Example:
#   tools/saml-idp/run.sh --port 9444 --state "$PWD/engagements/<slug>/work/saml-idp"
# --state must be a path the toolbox can see: the engagements tree (same path
# inside and outside) or a container path such as /home/pentester/.saml-idp.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
docker exec -i bb-toolbox sh -c 'cat > /home/pentester/saml-idp.py' < "$here/idp.py"
exec docker exec bb-toolbox python3 /home/pentester/saml-idp.py "$@"
