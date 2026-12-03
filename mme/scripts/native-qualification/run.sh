#!/usr/bin/env bash
# Run from a saved candidate checkout. All peer processes and TUN devices live
# inside the new network namespace. The parent shell only builds and hashes files.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
mode=${1:?Use gateway-open, gateway-closed, or location}
peers=$(realpath "${2:?Supply the directory containing the exact peer binaries}")
case "$mode" in
  gateway-open|gateway-closed) binaries=(sgw-c sgw-u pgw-c pgw-u) ;;
  location) binaries=(gmlc esmlc) ;;
  *) echo "Unknown qualification case $mode" >&2; exit 2 ;;
esac

for name in "${binaries[@]}"; do
  (cd "$peers" && awk -v bin="$name" '$2==bin {print}' "$here/peer-binaries.sha256" | sha256sum --strict --check)
done
lab=$(mktemp -d "${TMPDIR:-/tmp}/hyperion-native-XXXXXX")
echo "Private run evidence $lab"
cd "$root"
goexe=${GO:-go}
mkdir -p "$lab/bin" "$lab/mme-state"
"$goexe" build -o "$lab/bin/mme" ./cmd/hyperion-mme
"$goexe" build -o "$lab/bin/sim" ./cmd/hyperion-sim
"$goexe" test -c -o "$lab/bin/scenarios" ./cmd/hyperion-sim
exec unshare -Urnm "$here/inside.sh" "$mode" "$peers" "$lab"
