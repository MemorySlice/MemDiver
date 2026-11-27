#!/usr/bin/env bash
# Usage: bash tests/fixtures/capture_rust_system_heap.sh [new-output-directory]
set -euo pipefail
umask 077

fixture_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
for command in rustc memslicer; do
    command -v "$command" >/dev/null || { printf '%s is required\n' "$command" >&2; exit 1; }
done

if [[ $# -gt 1 ]]; then
    printf 'Usage: %s [new-output-directory]\n' "$0" >&2
    exit 2
fi
if [[ $# -eq 1 ]]; then
    mkdir -- "$1"
    output=$(cd -- "$1" && pwd)
else
    output=$(mktemp -d "${TMPDIR:-/tmp}/memdiver-rust-heap.XXXXXX")
fi

child=
cleanup() {
    if [[ -n "$child" ]]; then
        kill "$child" 2>/dev/null || true
        wait "$child" 2>/dev/null || true
    fi
    rm -f -- "$output/stdin"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

rustc "$fixture_dir/rust_system_heap.rs" -o "$output/rust-system-heap"
mkfifo "$output/stdin"
exec 3<>"$output/stdin"
"$output/rust-system-heap" <&3 3>&- >"$output/markers.txt" &
child=$!

for (( attempt = 0; attempt < 100; attempt++ )); do
    if grep -qx "READY $child" "$output/markers.txt"; then
        break
    fi
    kill -0 "$child" 2>/dev/null || break
    sleep 0.1
done
if ! grep -qx "READY $child" "$output/markers.txt"; then
    printf 'The Rust fixture did not reach READY. Output is in %s\n' "$output" >&2
    exit 1
fi

if command -v vmmap >/dev/null; then
    vmmap -w "$child" >"$output/vmmap.txt" 2>"$output/vmmap.log" || true
fi
if [[ $(uname -s) == Darwin ]] && [[ -x /usr/bin/heap ]]; then
    if /usr/bin/heap --addresses=all --noContent "$child" \
        >"$output/heap.tmp" 2>"$output/heap.log"; then
        mv -- "$output/heap.tmp" "$output/rust-system-heap.msl.heap.txt"
    fi
fi
memslicer acquire "$child" --compress zstd --scope "${MEMDIVER_CAPTURE_SCOPE:-app}" \
    -o "$output/rust-system-heap.msl"
test -s "$output/rust-system-heap.msl"
printf 'Dump: %s\nMarker addresses: %s\n' "$output/rust-system-heap.msl" "$output/markers.txt"
if [[ -f "$output/rust-system-heap.msl.heap.txt" ]]; then
    printf 'Apple heap report: %s\n' "$output/rust-system-heap.msl.heap.txt"
fi
