#!/bin/sh
# Run every Samba Guard tier in the order a build runs them. Stops at the first
# failure. The lab needs root for network namespaces; the rest do not.
set -e
cd "$(dirname "$0")"
echo "== self-test";   python3 sambaguard_selftest.py
echo "== cross-check"; python3 sambaguard_xcheck.py
echo "== replay";      python3 sambaguard_replay.py
echo "== verifier";    python3 sambaguard_verify.py "$@"
if [ "$(id -u)" = 0 ]; then
  echo "== lab";       python3 sambaguard_lab.py
else
  echo "== lab        SKIPPED (needs root for network namespaces)"
fi
echo "== bite";        python3 sambaguard_bite.py --refresh
