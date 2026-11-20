#!/usr/bin/env bash
# traffic_capture.sh -- in-guest packet capture of the planted sessions
#
# DEMONSTRATION ONLY. The pcaps let a reader decrypt captured traffic with keys
# MemDiver exported from the memory image. No plugin, oracle or gate reads them.
# Started by secrets_stage.sh --capture-traffic; stopped after the dump
# (by the capture rig's --secrets-capture-traffic, or by hand).
#
#   traffic_capture.sh start DIR NAME NETNS IFACE [FILTER...]
#       start one detached tcpdump (NETNS "-" = root netns) writing DIR/NAME.pcap
#       and return once it is listening
#   traffic_capture.sh stop DIR
#       SIGINT every capture in DIR, log its packet/drop counts to DIR/stopped.tsv,
#       write DIR/SHA256SUMS. Writes nothing to stdout.
#
# -U: packet-buffered, so SIGINT leaves a complete file. -Z root: DIR is
# root-owned. Names end in .pcap: Ubuntu's tcpdump AppArmor profile only lets
# tcpdump write *.pcap / *.pcapng (and $HOME).
set -euo pipefail

usage() { echo "usage: $0 start DIR NAME NETNS IFACE [FILTER...] | stop DIR" >&2; exit 2; }

start() {   # DIR NAME NETNS IFACE [FILTER...]
    (( $# >= 4 )) || usage
    local dir="$1" name="$2" netns="$3" iface="$4" i
    shift 4
    local pidfile="${dir}/${name}.pid" log="${dir}/${name}.tcpdump.log"
    local -a cmd=(tcpdump -i "${iface}" -n -U -s 0 -Z root -w "${dir}/${name}.pcap" "$@")
    [[ "${netns}" == "-" ]] || cmd=(ip netns exec "${netns}" "${cmd[@]}")
    mkdir -p "${dir}"
    if [[ -s "${pidfile}" ]] && kill -0 "$(cat "${pidfile}")" 2>/dev/null; then
        return 0
    fi
    setsid nohup "${cmd[@]}" </dev/null >"${log}" 2>&1 &
    echo $! > "${pidfile}"
    printf '%s\t%s\t%s\t%s\t%s\n' "${name}" "${netns}" "${iface}" "$(date -u +%FT%TZ)" "$*" \
        >> "${dir}/started.tsv"
    for i in $(seq 1 30); do
        grep -q 'listening on' "${log}" 2>/dev/null && return 0
        sleep 1
    done
    echo "tcpdump ${name} did not start:" >&2
    cat "${log}" >&2
    return 1
}

stop() {   # DIR
    (( $# == 1 )) || usage
    local dir="$1" pidfile name pid i
    for pidfile in "${dir}"/*.pid; do
        [[ -e "${pidfile}" ]] || continue
        name="$(basename "${pidfile}" .pid)"
        pid="$(cat "${pidfile}")"
        kill -INT "${pid}" 2>/dev/null || true
        for i in $(seq 1 20); do kill -0 "${pid}" 2>/dev/null || break; sleep 0.5; done
        printf '%s\t%s\t%s\n' "${name}" "$(date -u +%FT%TZ)" \
            "$(grep -E 'packets? (captured|received by filter|dropped by kernel)' \
                "${dir}/${name}.tcpdump.log" | tr '\n' ' ')" >> "${dir}/stopped.tsv"
        rm -f "${pidfile}"
    done
    compgen -G "${dir}/*.pcap" >/dev/null || { echo "no pcap in ${dir}" >&2; return 1; }
    (cd "${dir}" && sha256sum -- *.pcap > SHA256SUMS)
}

case "${1:-}" in
    start) shift; start "$@" ;;
    stop) shift; stop "$@" ;;
    *) usage ;;
esac
