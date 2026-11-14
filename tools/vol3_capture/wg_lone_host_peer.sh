#!/usr/bin/env bash
# wg_lone_host_peer.sh -- HOST side of the WireGuard "lone host" capture case
#
# Runs on the capture HOST (not in the guest). It starts a WireGuard peer
# OUTSIDE the VM so that the guest's lone-host interface (secrets_stage.sh,
# item 4b) has a real remote peer: the guest then both sends and receives
# data packets whose other end is not in the captured memory.
#
# Usage: wg_lone_host_peer.sh detect
#        wg_lone_host_peer.sh up DIR
#        wg_lone_host_peer.sh add-guest DIR GUEST_PUBKEY
#        wg_lone_host_peer.sh status DIR
#        wg_lone_host_peer.sh dump DIR OUTFILE
#        wg_lone_host_peer.sh down DIR
#   detect     print the runner that would be used (docker | host) or fail
#   up         start the peer, write DIR/wg_lone_host.peer (copy it into the
#              guest's secrets_stage --state dir) and DIR/runner.env
#   add-guest  register the guest's public key and start peer->guest pings
#   status     `wg show` of the peer (human readable)
#   dump       `wg show all dump` of the peer (incl. its private key) -> OUTFILE
#   down       stop and remove the peer
#
# Runner auto-detection: Docker when `docker info` works (no root needed;
# kernel WireGuard in Docker's VM, else userspace wireguard-go); else a host
# `wg-quick` (every root command is printed before it runs under sudo).
# The peer listens on a free UDP port of 127.0.0.1, which QEMU user-mode
# networking exposes to the guest as 10.0.2.2.
#
# Environment overrides (defaults in brackets):
#   WG_LONE_HOST_ENDPOINT_IP   guest-side address of the host   [10.0.2.2]
#   WG_LONE_HOST_RUNNER        force docker | host               [auto]
#   WG_LONE_HOST_IMAGE         Docker image tag                  [memdiver-wg-lone-host:1]

set -euo pipefail

ENDPOINT_IP="${WG_LONE_HOST_ENDPOINT_IP:-10.0.2.2}"
IMAGE="${WG_LONE_HOST_IMAGE:-memdiver-wg-lone-host:1}"
GUEST_ADDRESS="10.201.0.1/24"
GUEST_IP="10.201.0.1"
PEER_ADDRESS="10.201.0.2"
GUEST_LISTEN_PORT=51821
PEER_FILE_NAME="wg_lone_host.peer"
HOST_IFACE="wglh0"
PUBKEY_RE='^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$'

log() { printf '[wg_lone_host %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# Value of KEY in a KEY=VALUE file (no `source`: the file is data, not code).
# Split on the first '=' by hand: `IFS='=' read k v` drops the trailing '=' of
# a base64 WireGuard key.
env_get() {   # FILE KEY
    local line
    while IFS= read -r line; do
        if [[ "${line%%=*}" == "$2" && "${line}" == *=* ]]; then
            printf '%s\n' "${line#*=}"
            return 0
        fi
    done < "$1"
    return 1
}

is_pubkey() { [[ "$1" =~ ${PUBKEY_RE} ]]; }

# A UDP port that is free on 127.0.0.1 right now.
free_udp_port() {
    python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])'
}

detect_runner() {
    if [[ -n "${WG_LONE_HOST_RUNNER:-}" ]]; then
        echo "${WG_LONE_HOST_RUNNER}"
    elif command -v docker >/dev/null && docker info >/dev/null 2>&1; then
        echo docker
    elif command -v wg-quick >/dev/null && command -v wg >/dev/null; then
        echo host
    else
        return 1
    fi
}

write_peer_file() {   # DIR RUNNER PEER_PUBKEY PORT
    cat > "$1/${PEER_FILE_NAME}" <<EOF
# memdiver WireGuard lone-host peer (written on the host by wg_lone_host_peer.sh)
RUNNER=$2
PEER_PUBLIC_KEY=$3
PEER_ENDPOINT=${ENDPOINT_IP}:$4
GUEST_ADDRESS=${GUEST_ADDRESS}
PEER_ADDRESS=${PEER_ADDRESS}
GUEST_LISTEN_PORT=${GUEST_LISTEN_PORT}
EOF
}

# --------------------------------------------------------------------------
# Docker runner
# --------------------------------------------------------------------------

docker_build_image() {
    docker image inspect "${IMAGE}" >/dev/null 2>&1 && return 0
    log "building ${IMAGE} (alpine + wireguard-tools)"
    printf '%s\n' 'FROM alpine:3.20' \
        'RUN apk add --no-cache wireguard-tools-wg iproute2 iputils' \
        | docker build -q -t "${IMAGE}" - >/dev/null
}

# Userspace fallback image: wireguard-go built from source (alpine 3.20 does
# not package it). Built only when Docker's kernel lacks WireGuard.
docker_build_userspace_image() {
    local tag="${IMAGE}-go"
    docker image inspect "${tag}" >/dev/null 2>&1 || {
        log "building ${tag} (wireguard-go from source)"
        printf '%s\n' 'FROM golang:1.22-alpine AS go' \
            'RUN apk add --no-cache git make && git clone --depth 1 --branch 0.0.20231211 https://git.zx2c4.com/wireguard-go /src && make -C /src' \
            "FROM ${IMAGE}" 'COPY --from=go /src/wireguard-go /usr/local/bin/wireguard-go' \
            | docker build -q -t "${tag}" - >/dev/null
    }
    echo "${tag}"
}

docker_start() {   # NAME IMAGE PORT
    docker run -d --rm --name "$1" --label memdiver.wg-lone-host=1 \
        --cap-add NET_ADMIN --device /dev/net/tun \
        -p "127.0.0.1:$3:$3/udp" "$2" sleep infinity >/dev/null
}

# Inside the container: key, interface (kernel, else wireguard-go), address.
# Prints "MODE PUBKEY".
docker_setup_wg() {   # NAME PORT
    docker exec "$1" sh -euc '
        umask 077
        [ -s /etc/wg.key ] || wg genkey > /etc/wg.key
        if ip link add wg0 type wireguard 2>/dev/null; then mode=kernel
        elif command -v wireguard-go >/dev/null && wireguard-go wg0; then mode=userspace
        else echo "no-wireguard"; exit 3; fi
        wg set wg0 private-key /etc/wg.key listen-port "$1"
        ip addr add "$2/24" dev wg0
        ip link set wg0 up
        echo "${mode} $(wg pubkey < /etc/wg.key)"
    ' sh "$2" "${PEER_ADDRESS}"
}

docker_up() {   # DIR PORT -> prints "MODE PUBKEY"
    local name="memdiver-wg-lone-host-$2" image="${IMAGE}" out
    docker_build_image
    docker_start "${name}" "${image}" "$2"
    printf 'CONTAINER=%s\n' "${name}" >> "$1/runner.env"
    if ! out="$(docker_setup_wg "${name}" "$2")"; then
        log "kernel WireGuard unavailable in Docker's VM; retrying with wireguard-go"
        docker rm -f "${name}" >/dev/null
        image="$(docker_build_userspace_image)"
        docker_start "${name}" "${image}" "$2"
        out="$(docker_setup_wg "${name}" "$2")"
    fi
    printf 'IMAGE=%s\n' "${image}" >> "$1/runner.env"
    echo "${out}"
}

docker_add_guest() {   # CONTAINER PUBKEY
    docker exec "$1" wg set wg0 peer "$2" allowed-ips "${GUEST_IP}/32"
    # Endpoint is learned from the guest's first handshake; until then (and
    # after any ping exit) the loop simply retries.
    docker exec -d "$1" sh -c \
        "while :; do ping -i 1 ${GUEST_IP} >/dev/null 2>&1; sleep 1; done"
}

# --------------------------------------------------------------------------
# Host runner (wg-quick); needs root, every root command is printed first
# --------------------------------------------------------------------------

as_root() { log "needs root: sudo $*"; sudo "$@"; }

host_up() {   # DIR PORT -> prints "MODE PUBKEY"
    local conf="$1/${HOST_IFACE}.conf" key
    key="$(wg genkey)"
    (umask 077; printf '[Interface]\nPrivateKey = %s\nListenPort = %s\nAddress = %s/24\n' \
        "${key}" "$2" "${PEER_ADDRESS}" > "${conf}")
    printf 'CONF=%s\n' "${conf}" >> "$1/runner.env"
    echo "wg-quick $(printf '%s' "${key}" | wg pubkey)"
}

host_add_guest() {   # DIR PUBKEY
    local conf
    conf="$(env_get "$1/runner.env" CONF)"
    printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$2" "${GUEST_IP}" >> "${conf}"
    as_root wg-quick up "${conf}"
    nohup sh -c "while :; do ping -i 1 ${GUEST_IP} >/dev/null 2>&1; sleep 1; done" \
        >/dev/null 2>&1 &
    printf 'PING_PID=%s\n' "$!" >> "$1/runner.env"
}

# --------------------------------------------------------------------------
# Subcommands
# --------------------------------------------------------------------------

cmd_detect() {
    detect_runner || die "no WireGuard peer runner: start Docker (preferred, no root) or install wireguard-tools (wg-quick)"
}

cmd_up() {   # DIR
    local dir="$1" runner port mode_pub
    runner="$(cmd_detect)"
    mkdir -p "${dir}"
    port="$(free_udp_port)"
    printf 'RUNNER=%s\nPORT=%s\n' "${runner}" "${port}" > "${dir}/runner.env"
    case "${runner}" in
        docker) mode_pub="$(docker_up "${dir}" "${port}")" ;;
        host) mode_pub="$(host_up "${dir}" "${port}")" ;;
        *) die "unknown runner: ${runner}" ;;
    esac
    is_pubkey "${mode_pub#* }" || die "peer setup returned no public key: ${mode_pub}"
    printf 'MODE=%s\nPEER_PUBLIC_KEY=%s\n' "${mode_pub%% *}" "${mode_pub#* }" >> "${dir}/runner.env"
    write_peer_file "${dir}" "${runner}" "${mode_pub#* }" "${port}"
    log "peer up: runner=${runner} wg=${mode_pub%% *} endpoint(guest view)=${ENDPOINT_IP}:${port}"
    echo "${dir}/${PEER_FILE_NAME}"
}

cmd_add_guest() {   # DIR PUBKEY
    is_pubkey "$2" || die "not a WireGuard public key: $2"
    case "$(env_get "$1/runner.env" RUNNER)" in
        docker) docker_add_guest "$(env_get "$1/runner.env" CONTAINER)" "$2" ;;
        host) host_add_guest "$1" "$2" ;;
    esac
    printf 'GUEST_PUBLIC_KEY=%s\n' "$2" >> "$1/runner.env"
    log "guest peer registered: $2"
}

peer_wg() {   # DIR WG_ARGS...
    local dir="$1"; shift
    case "$(env_get "${dir}/runner.env" RUNNER)" in
        docker) docker exec "$(env_get "${dir}/runner.env" CONTAINER)" wg "$@" ;;
        host) as_root wg "$@" ;;
    esac
}

cmd_status() { peer_wg "$1" show; }

cmd_dump() { peer_wg "$1" show all dump > "$2"; }

cmd_down() {   # DIR
    local dir="$1" pid
    [[ -s "${dir}/runner.env" ]] || return 0
    case "$(env_get "${dir}/runner.env" RUNNER)" in
        docker)
            docker rm -f "$(env_get "${dir}/runner.env" CONTAINER)" >/dev/null 2>&1 || true ;;
        host)
            pid="$(env_get "${dir}/runner.env" PING_PID || true)"
            [[ -n "${pid}" ]] && kill "${pid}" 2>/dev/null || true
            as_root wg-quick down "$(env_get "${dir}/runner.env" CONF)" || true ;;
    esac
    log "peer down"
}

main() {
    local cmd="${1:-}"
    shift || true
    case "${cmd}" in
        detect) cmd_detect ;;
        up) cmd_up "$@" ;;
        add-guest) cmd_add_guest "$@" ;;
        status) cmd_status "$@" ;;
        dump) cmd_dump "$@" ;;
        down) cmd_down "$@" ;;
        *) sed -n '2,32p' "$0" >&2; exit 2 ;;
    esac
}

# Sourcing (tests) defines the functions without running anything.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
