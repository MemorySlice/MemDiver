#!/usr/bin/env bash
# secrets_stage.sh -- plant known secrets in a Linux guest before a memory dump
#
# Run INSIDE the guest as root (it re-execs itself under sudo), immediately
# before acquiring physical memory with LiME/LEMON/AVML. It sets up and keeps
# LIVE at dump time:
#   1 LUKS2 aes-xts-plain64 + ext4      5 fscrypt v1 + v2 directories (ext4)
#   2 LUKS1 aes-cbc-essiv:sha256 + XFS  6 eCryptfs passphrase mount
#   3 VeraCrypt container (tcrypt)      7 gocryptfs mount
#   4 WireGuard (2 netns + dead peer)   8 OpenSSH + dropbear sessions
#   9 struct layouts (pahole over BTF: wireguard, dm-crypt + dm core,
#     fscrypt, ecryptfs) + kernel identity + paging depth
#  10 SSH Tier A: libssh client <-> paramiko ground-truth peer (K, H, keys)
#  11 (opt-in, --siblings) sibling groups: 4 dropbear sessions (forked),
#     4 OpenSSH sessions (re-exec, monitor + session each), 3 gocryptfs
#     mounts (independent), with per-member PFN frames of every secret
#  12 (opt-in, --lineage-cases) fork-lineage edge cases L1-L4 (capture v2c):
#     ASLR-off unrelated/forked, reparented forked/unrelated, see lineage/
#  13 (opt-in, --patched-code) code-patch cases (capture v2d): one binary run
#     3x -- inline hook (mprotect + branch over patch_me), ptrace int3 on
#     bp_target (tracer stays attached), untouched control; see patched_code/
#  14 (opt-in, --dm-aes192) dm-crypt AES-192-XTS (384-bit key, 2x24 bytes):
#     LUKS2 + ext4 and plain dm-crypt (4096-byte sectors) + ext4
#  15 (opt-in, --dm-ciphers) non-AES dm-crypt (capture v2e): LUKS2
#     serpent-xts + twofish-xts (ext4), plain serpent-cbc-essiv (ext4) and a
#     VeraCrypt AES-Twofish-Serpent cascade (3 stacked dm devices, FAT)
#  16 (opt-in, --capture-traffic) tcpdump of the planted sessions, a
#     DEMONSTRATION only (no plugin, oracle or gate reads a pcap): SSH on lo,
#     WireGuard outer UDP on gtvethA; stays live through the dump
#  17 (opt-in, --wireguard-go / --wireguard-go-only) userspace WireGuard:
#     two wireguard-go daemons (netns gtgoA/gtgoB, wggoA <-> wggoB with PSK)
#     over a veth underlay, ping + rekey; --wireguard-go-only runs nothing
#     else (no kernel WireGuard, no SSH, no dm/fs items) -> capture v2g
#  4b (automatic, no flag) WireGuard lone host: gtwgL in the root netns, its
#     peer OUTSIDE the VM; only when the host put wg_lone_host.peer into
#     --state first (acquire_dump.sh --wg-lone-host, wg_lone_host_peer.sh)
# and writes the ground truth to OUT/secrets.json (schema memdiver-secrets-gt/1,
# see README.md) plus OUT/secrets.tar.gz with the raw artefacts, and
# OUT/samples.sha256 (path + sha256 of every plaintext sample file planted).
# After the dump, export_containers.sh packs the encrypted images for a
# later mount proof.
#
# Usage: secrets_stage.sh [--out DIR] [--state DIR] [--wg-rekey-wait SECS]
#                         [--no-install] [--skip ITEM[,ITEM...]] [--siblings]
#                         [--lineage-cases] [--patched-code] [--dm-aes192]
#                         [--dm-ciphers] [--capture-traffic]
#                         [--wireguard-go | --wireguard-go-only]
#   --out DIR            sidecar dir (default /var/tmp/memdiver-secrets)
#   --state DIR          disk-backed dir for loop images + key files
#                        (default /var/lib/memdiver-gt)
#   --wg-rekey-wait N    seconds to wait for one WireGuard rekey (default 135;
#                        REKEY_AFTER_TIME is 120 s). 0 disables the wait.
#   --no-install         do not apt-get install the toolchain
#   --skip LIST          comma list of: luks2,luks1,veracrypt,wireguard,
#                        fscrypt,ecryptfs,gocryptfs,ssh,ssh_tier_a,btf,
#                        siblings,siblings_frames,lineage,lineage_collect,
#                        patched_code,patched_code_collect,luks2_x192,plain_x192,
#                        luks2_serpent,luks2_twofish,plain_serpent_cbc,vc_cascade,
#                        wg_lone_host,traffic,wireguard_go
#   --siblings           also plant item 11 (sibling groups, capture v2b);
#                        off by default, so older captures are reproducible
#   --lineage-cases      also plant item 12 (lineage edge cases, capture v2c);
#                        off by default, so older captures are reproducible
#   --patched-code       also plant item 13 (code-patch cases, capture v2d);
#                        off by default, so older captures are reproducible
#   --dm-aes192          also plant item 14 (AES-192-XTS dm-crypt, capture v2d);
#                        off by default, so older captures are reproducible
#   --dm-ciphers         also plant item 15 (Serpent/Twofish/cascade dm-crypt,
#                        capture v2e); off by default, so older captures are
#                        reproducible
#   --capture-traffic    also start item 16 (tcpdump into STATE/traffic, see
#                        traffic_capture.sh); the host stops it after the dump.
#                        Off by default: tcpdump and its buffers end up in the
#                        image, so a capture with it is a demonstration image
#   --wireguard-go       also plant item 17 (wireguard-go, userspace); uses the
#                        staged bin/wireguard-go next to this script if present,
#                        else wireguard-go from PATH. Off by default
#   --wireguard-go-only  plant ONLY item 17 (+ packages, kernel identity and
#                        the sidecar): no kernel WireGuard module is loaded
#
# Idempotent: key material and images persist in --state and are reused; an
# already-open mapping / mount / session is left as is and only re-recorded.
# Never drops caches. Each item runs isolated: a failure becomes a gaps[]
# entry, not an aborted capture.

set -euo pipefail
export LC_ALL=C.UTF-8 LANG=C.UTF-8   # SSH forwards the host locale; keep tools quiet

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="/var/tmp/memdiver-secrets"
STATE="/var/lib/memdiver-gt"
WG_REKEY_WAIT=135
INSTALL=1
SKIP=","
SIBLINGS=0
LINEAGE=0
PATCHED_CODE=0
DM_AES192=0
DM_CIPHERS=0
TRAFFIC=0
WGGO=0
WGGO_ONLY=0
VERACRYPT_VERSION="${VERACRYPT_VERSION:-1.26.24}"
ORIG_ARGS=("$@")

while (( $# > 0 )); do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --state) STATE="$2"; shift 2 ;;
        --wg-rekey-wait) WG_REKEY_WAIT="$2"; shift 2 ;;
        --no-install) INSTALL=0; shift ;;
        --skip) SKIP=",$2,"; shift 2 ;;
        --siblings) SIBLINGS=1; shift ;;
        --lineage-cases) LINEAGE=1; shift ;;
        --patched-code) PATCHED_CODE=1; shift ;;
        --dm-aes192) DM_AES192=1; shift ;;
        --dm-ciphers) DM_CIPHERS=1; shift ;;
        --capture-traffic) TRAFFIC=1; shift ;;
        --wireguard-go) WGGO=1; shift ;;
        --wireguard-go-only) WGGO=1; WGGO_ONLY=1; shift ;;
        -h|--help) sed -n '2,80p' "$0"; exit 0 ;;
        *) echo "unknown flag: $1" >&2; exit 2 ;;
    esac
done

if (( EUID != 0 )); then
    exec sudo -n bash "$0" "${ORIG_ARGS[@]}"
fi

ART="${OUT}/artefacts"
FRAGS="${OUT}/fragments.jsonl"
SIB="${STATE}/siblings"
TRAFFIC_DIR="${STATE}/traffic"
mkdir -p "${OUT}" "${ART}/keys" "${STATE}"
chmod 700 "${STATE}"
rm -f "${FRAGS}"
# Item 4b (WireGuard lone host) is triggered by the host's peer file, not a flag.
WG_LONE_PEER_FILE="${STATE}/wg_lone_host.peer"
WG_LONE=0
if [[ -s "${WG_LONE_PEER_FILE}" ]]; then WG_LONE=1; fi
SAMPLES="${OUT}/samples.sha256"
: > "${SAMPLES}"
exec > >(tee -a "${OUT}/stage.log") 2>&1

log() { printf '[secrets_stage %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
gt()  { python3 "${HERE}/gt_json.py" "$@"; }
hex_of() { od -An -v -tx1 "$1" | tr -d ' \n'; }

# Create FILE with N random bytes once; later runs reuse it.
ensure_random_key() {
    [[ -s "$1" ]] || { head -c "$2" /dev/urandom > "$1"; chmod 600 "$1"; }
    cp "$1" "${ART}/keys/"
}

# Echo the loop device backing FILE, attaching it (with extra losetup args) if needed.
attach_loop() {
    local file="$1"; shift
    local dev
    dev="$(losetup -j "${file}" -O NAME -n | head -1)"
    [[ -n "${dev}" ]] || dev="$(losetup --find --show "$@" "${file}")"
    echo "${dev}"
}

# Start CMD detached from this SSH session unless PIDFILE names a live process.
start_detached() {
    local pidfile="$1"; shift
    if [[ -s "${pidfile}" ]] && kill -0 "$(cat "${pidfile}")" 2>/dev/null; then
        return 0
    fi
    setsid nohup "$@" </dev/null >>"${STATE}/daemons.log" 2>&1 &
    echo $! > "${pidfile}"
}

# Run one item isolated; a failure is recorded as a gap and does not abort.
run_item() {
    local item="$1" fn="$2" rc
    if [[ "${SKIP}" == *",${item},"* ]]; then
        gt gap "${FRAGS}" "${item}" "skipped via --skip"
        return 0
    fi
    log "--- ${item} ---"
    set +e
    ( set -euo pipefail; "${fn}" )
    rc=$?
    set -e
    if (( rc != 0 )); then
        log "item ${item} FAILED (rc=${rc}); recorded as gap"
        gt gap "${FRAGS}" "${item}" "setup failed with rc=${rc}; see stage.log"
    fi
}

# --------------------------------------------------------------------------
# Toolchain
# --------------------------------------------------------------------------

install_packages() {
    (( INSTALL )) || { log "--no-install: skipping packages"; return 0; }
    command -v apt-get >/dev/null || { gt gap "${FRAGS}" packages "no apt-get; install tools manually"; return 0; }
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq cryptsetup xfsprogs e2fsprogs dosfstools wireguard-tools \
        ecryptfs-utils gocryptfs keyutils dropbear-bin dwarves openssh-client \
        openssh-server iproute2 iputils-ping curl python3 >/dev/null
}

load_modules() {
    local mod
    for mod in loop dm_crypt wireguard xfs serpent_generic twofish_generic algif_skcipher; do
        modprobe "${mod}" 2>/dev/null || log "modprobe ${mod} failed (built-in or missing)"
    done
}

# --------------------------------------------------------------------------
# Items 1-3: dm-crypt
# --------------------------------------------------------------------------

record_dmcrypt() {   # NAME TYPE LOOP IMG MNT FS VK_FILE PASS [KEYRING_VK_JSON]
    local name="$1" type="$2" loop="$3" img="$4" mnt="$5" fs="$6" vkf="$7" pass="$8"
    local table vk halves keyring_ref extra=("${@:10}")   # 10..: extra gt k=v pairs
    [[ -n "${9:-}" ]] && extra+=(keyring_vk:="$9")
    dmsetup table --showkeys "${name}" > "${ART}/dmsetup_${name}.txt"
    table="$(cat "${ART}/dmsetup_${name}.txt")"
    vk="$(hex_of "${vkf}")"
    halves='[]'
    if [[ "$(awk '{print $4}' <<<"${table}")" == *xts* ]]; then
        halves="[\"${vk:0:${#vk}/2}\",\"${vk:${#vk}/2}\"]"
    fi
    keyring_ref="$(awk '{print $5}' <<<"${table}")"
    [[ "${keyring_ref}" == :* ]] || keyring_ref=""
    gt add "${FRAGS}" dmcrypt name="${name}" type="${type}" \
        cipher="$(awk '{print $4}' <<<"${table}")" key_bytes:="$(( ${#vk} / 2 ))" \
        volume_key_hex="${vk}" key_halves_hex:="${halves}" \
        key_in_kernel_keyring:="$([[ -n "${keyring_ref}" ]] && echo true || echo false)" \
        keyring_ref="${keyring_ref}" passphrase="${pass}" backing_file="${img}" \
        loop_device="${loop}" dm_device="/dev/mapper/${name}" mountpoint="${mnt}" fs="${fs}" \
        dm_table_showkeys="${table}" "${extra[@]}"
    gt key "${FRAGS}" "${name}.volume_key" "dmcrypt-${type}" "${vk}" "dmcrypt:${name}"
}

write_sample_files() {   # DIR LABEL
    local i
    for i in 1 2 3; do
        printf 'memdiver ground truth %s file %s\n' "$2" "$i" > "$1/gt_${2}_${i}.txt"
    done
    head -c 65536 /dev/urandom > "$1/gt_${2}_blob.bin"
    sync -f "$1/gt_${2}_1.txt"
    sha256sum "$1/gt_${2}_"{1,2,3}.txt "$1/gt_${2}_blob.bin" >> "${SAMPLES}"
}

# LUKS2: ask cryptsetup (>= 2.7, --link-vk-to-keyring) to also link the volume key
# into root's user keyring as a readable `user` key, so it survives cryptsetup
# unlinking its own logon key. Echoes the open options to use; the method goes
# to ${STATE}/luks2_vk_method.
luks2_link_vk_opts() {   # DESCRIPTION
    local help
    cryptsetup --version > "${ART}/cryptsetup_version.txt" 2>&1 || true
    help="$(cryptsetup --help 2>&1 || true)"   # not `| grep -q`: SIGPIPE + pipefail = false
    if grep -q -- '--link-vk-to-keyring' <<<"${help}"; then
        grep -A2 -- '--link-vk-to-keyring' <<<"${help}" > "${ART}/cryptsetup_link_vk_help.txt" || true
        echo "cryptsetup --link-vk-to-keyring" > "${STATE}/luks2_vk_method"
        printf '%s\n' "--link-vk-to-keyring" "@u::%user:$1"
    else
        echo "keyctl padd user (fallback: cryptsetup lacks --link-vk-to-keyring)" > "${STATE}/luks2_vk_method"
    fi
}

# Echo the keyring_vk JSON for DESCRIPTION; add the key with keyctl if absent.
luks2_keyring_vk() {   # DESCRIPTION VK_FILE
    local id method payload
    id="$(keyctl search @u user "$1" 2>/dev/null || true)"
    if [[ -z "${id}" ]]; then
        id="$(keyctl padd user "$1" @u < "$2")"
        echo "keyctl padd user (fallback: the key was not in @u after cryptsetup open)" > "${STATE}/luks2_vk_method"
    fi
    method="$(cat "${STATE}/luks2_vk_method" 2>/dev/null || echo unknown)"
    payload="$(keyctl pipe "${id}" | od -An -v -tx1 | tr -d ' \n')"
    keyctl describe "${id}" > "${ART}/keyring_vk_describe.txt" 2>&1 || true
    python3 -c 'import json,sys; a=sys.argv; print(json.dumps({"description": a[1], "type": "user",
        "key_id": int(a[2]), "keyring": "@u (root user keyring)", "method": a[3],
        "describe": a[4], "payload_matches_volume_key": a[5] == a[6]}))' \
        "$1" "${id}" "${method}" "$(cat "${ART}/keyring_vk_describe.txt")" "${payload}" "$(hex_of "$2")"
}

item_luks2() {
    local img="${STATE}/luks2.img" vkf="${STATE}/luks2.vk" pass="memdiver-luks2-pass" loop
    ensure_random_key "${vkf}" 64
    if [[ ! -s "${img}" ]]; then
        truncate -s 64M "${img}"
        printf '%s' "${pass}" | cryptsetup luksFormat --batch-mode --type luks2 \
            --cipher aes-xts-plain64 --key-size 512 --volume-key-file "${vkf}" \
            --pbkdf argon2id --pbkdf-memory 65536 --iter-time 200 --key-file=- "${img}"
    fi
    loop="$(attach_loop "${img}")"
    local vk_desc link_opts=()
    vk_desc="cryptsetup:$(cryptsetup luksUUID "${img}")-d0"
    mapfile -t link_opts < <(luks2_link_vk_opts "${vk_desc}")
    [[ -e /dev/mapper/gt_luks2 ]] || printf '%s' "${pass}" | \
        cryptsetup open --type luks2 --key-file=- "${link_opts[@]}" "${loop}" gt_luks2
    blkid /dev/mapper/gt_luks2 >/dev/null || mkfs.ext4 -q /dev/mapper/gt_luks2
    mkdir -p /mnt/gt_luks2
    mountpoint -q /mnt/gt_luks2 || mount /dev/mapper/gt_luks2 /mnt/gt_luks2
    write_sample_files /mnt/gt_luks2 luks2
    cryptsetup luksDump "${loop}" > "${ART}/luksDump_gt_luks2.txt"
    record_dmcrypt gt_luks2 luks2 "${loop}" "${img}" /mnt/gt_luks2 ext4 "${vkf}" "${pass}" \
        "$(luks2_keyring_vk "${vk_desc}" "${vkf}")"
}

item_luks1() {
    local img="${STATE}/luks1.img" vkf="${STATE}/luks1.vk" pass="memdiver-luks1-pass" loop
    ensure_random_key "${vkf}" 32
    if [[ ! -s "${img}" ]]; then
        truncate -s 320M "${img}"   # mkfs.xfs refuses < 300 MB
        printf '%s' "${pass}" | cryptsetup luksFormat --batch-mode --type luks1 \
            --cipher aes-cbc-essiv:sha256 --key-size 256 --volume-key-file "${vkf}" \
            --iter-time 200 --key-file=- "${img}"
    fi
    loop="$(attach_loop "${img}" --direct-io=off)"
    [[ -e /dev/mapper/gt_luks1 ]] || printf '%s' "${pass}" | \
        cryptsetup open --type luks1 --key-file=- "${loop}" gt_luks1
    blkid /dev/mapper/gt_luks1 >/dev/null || mkfs.xfs -q /dev/mapper/gt_luks1
    mkdir -p /mnt/gt_luks1
    mountpoint -q /mnt/gt_luks1 || mount /dev/mapper/gt_luks1 /mnt/gt_luks1
    write_sample_files /mnt/gt_luks1 luks1
    cryptsetup luksDump "${loop}" > "${ART}/luksDump_gt_luks1.txt"
    record_dmcrypt gt_luks1 luks1 "${loop}" "${img}" /mnt/gt_luks1 xfs "${vkf}" "${pass}"
}

# Item 14 (opt-in, --dm-aes192): AES-192-XTS = aes-xts-plain64 with a 384-bit
# key (two 24-byte halves). cryptsetup 2.7 refuses a 384-bit keyslot cipher, so
# the LUKS2 keyslot area uses aes-xts-plain64/512 while the data segment is 384.
item_luks2_x192() {
    local img="${STATE}/luks2_x192.img" vkf="${STATE}/luks2_x192.vk" loop
    local pass="memdiver-luks2-x192-pass"
    ensure_random_key "${vkf}" 48
    if [[ ! -s "${img}" ]]; then
        truncate -s 64M "${img}"
        printf '%s' "${pass}" | cryptsetup luksFormat --batch-mode --type luks2 \
            --cipher aes-xts-plain64 --key-size 384 --volume-key-file "${vkf}" \
            --keyslot-cipher aes-xts-plain64 --keyslot-key-size 512 \
            --pbkdf argon2id --pbkdf-memory 65536 --iter-time 200 --key-file=- "${img}"
    fi
    loop="$(attach_loop "${img}")"
    [[ -e /dev/mapper/gt_luks2_x192 ]] || printf '%s' "${pass}" | \
        cryptsetup open --type luks2 --key-file=- "${loop}" gt_luks2_x192
    blkid /dev/mapper/gt_luks2_x192 >/dev/null || mkfs.ext4 -q /dev/mapper/gt_luks2_x192
    mkdir -p /mnt/gt_luks2_x192
    mountpoint -q /mnt/gt_luks2_x192 || mount /dev/mapper/gt_luks2_x192 /mnt/gt_luks2_x192
    write_sample_files /mnt/gt_luks2_x192 luks2_x192
    cryptsetup luksDump "${loop}" > "${ART}/luksDump_gt_luks2_x192.txt"
    record_dmcrypt gt_luks2_x192 luks2 "${loop}" "${img}" /mnt/gt_luks2_x192 ext4 "${vkf}" "${pass}"
}

# Plain dm-crypt has no header: the 48-byte key file IS the volume key (no
# hashing with --key-file). The recorded key is read back from the live table.
item_plain_x192() {
    local img="${STATE}/plain_x192.img" kf="${STATE}/plain_x192.key" vkf="${STATE}/plain_x192.vk"
    local loop table
    ensure_random_key "${kf}" 48
    [[ -s "${img}" ]] || truncate -s 64M "${img}"
    loop="$(attach_loop "${img}")"
    [[ -e /dev/mapper/gt_plain_x192 ]] || cryptsetup open --type plain \
        --cipher aes-xts-plain64 --key-size 384 --sector-size 4096 --iv-large-sectors \
        --key-file "${kf}" "${loop}" gt_plain_x192
    blkid /dev/mapper/gt_plain_x192 >/dev/null || mkfs.ext4 -q /dev/mapper/gt_plain_x192
    mkdir -p /mnt/gt_plain_x192
    mountpoint -q /mnt/gt_plain_x192 || mount /dev/mapper/gt_plain_x192 /mnt/gt_plain_x192
    write_sample_files /mnt/gt_plain_x192 plain_x192
    table="$(dmsetup table --showkeys gt_plain_x192)"
    python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' \
        "$(awk '{print $5}' <<<"${table}")" > "${vkf}"
    chmod 600 "${vkf}"
    cp "${vkf}" "${ART}/keys/"
    cmp -s "${kf}" "${vkf}" || { echo "plain_x192: table key differs from the key file"; return 1; }
    record_dmcrypt gt_plain_x192 plain "${loop}" "${img}" /mnt/gt_plain_x192 ext4 "${vkf}" ""
}

ensure_veracrypt() {
    command -v veracrypt >/dev/null && return 0
    local deb_arch url deb="${STATE}/veracrypt-console.deb"
    case "$(uname -m)" in
        aarch64) deb_arch=arm64 ;; x86_64) deb_arch=amd64 ;;
        *) echo "no VeraCrypt build for $(uname -m)"; return 1 ;;
    esac
    # shellcheck disable=SC1091
    . /etc/os-release
    url="https://launchpad.net/veracrypt/trunk/${VERACRYPT_VERSION}/+download/veracrypt-console-${VERACRYPT_VERSION}-${NAME%% *}-${VERSION_ID}-${deb_arch}.deb"
    [[ -s "${deb}" ]] || curl -fsSL -o "${deb}" "${url}"
    echo "${url} sha256=$(sha256sum "${deb}" | cut -d' ' -f1)" > "${ART}/veracrypt_source.txt"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${deb}" >/dev/null
}

item_veracrypt() {
    local img="${STATE}/veracrypt.hc" pass="memdiver-veracrypt-pass" loop table
    if ! ensure_veracrypt; then
        gt gap "${FRAGS}" veracrypt "veracrypt console binary unobtainable for this distro/arch; container not created"
        return 0
    fi
    if [[ ! -s "${img}" ]]; then
        veracrypt --text --non-interactive --create "${img}" --size=64M \
            --password="${pass}" --encryption=AES --hash=SHA-512 --filesystem=FAT \
            --pim=0 --keyfiles= --random-source=/dev/urandom --volume-type=normal
    fi
    loop="$(attach_loop "${img}")"
    # For TCRYPT, --key-file means VeraCrypt keyfiles; the passphrase comes on stdin.
    [[ -e /dev/mapper/gt_veracrypt ]] || printf '%s\n' "${pass}" | \
        cryptsetup open --type tcrypt --veracrypt "${loop}" gt_veracrypt
    mkdir -p /mnt/gt_veracrypt
    mountpoint -q /mnt/gt_veracrypt || mount -t vfat /dev/mapper/gt_veracrypt /mnt/gt_veracrypt
    write_sample_files /mnt/gt_veracrypt veracrypt
    printf '%s\n' "${pass}" | cryptsetup tcryptDump --veracrypt "${loop}" \
        > "${ART}/tcryptDump_gt_veracrypt.txt" 2>&1 || true
    table="$(dmsetup table --showkeys gt_veracrypt)"
    python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' \
        "$(awk '{print $5}' <<<"${table}")" > "${STATE}/veracrypt.vk"
    cp "${STATE}/veracrypt.vk" "${ART}/keys/"
    record_dmcrypt gt_veracrypt tcrypt-veracrypt "${loop}" "${img}" /mnt/gt_veracrypt vfat \
        "${STATE}/veracrypt.vk" "${pass}"
}

# --------------------------------------------------------------------------
# Item 15 (opt-in, --dm-ciphers): non-AES dm-crypt -- Serpent, Twofish and a
# VeraCrypt AES-Twofish-Serpent cascade (capture v2e). A cipher the kernel or
# cryptsetup cannot use becomes a gaps[] entry naming it, not a failed stage.
# --------------------------------------------------------------------------

# Write the key of dm table NAME (field 5, hex) to FILE as raw bytes.
dm_table_key_to_file() {   # NAME FILE
    local table
    table="$(dmsetup table --showkeys "$1")"
    python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' \
        "$(awk '{print $5}' <<<"${table}")" > "$2"
    chmod 600 "$2"
    cp "$2" "${ART}/keys/"
}

# LUKS2 + ext4 with CIPHER (512-bit XTS key), opened with cryptsetup's defaults
# (volume key in the kernel keyring as a logon key; no @u user-key link). The
# keyslot area stays AES: cryptsetup refuses a non-AES keyslot cipher when the
# kernel lacks AF_ALG (algif_skcipher); only the data segment is under test.
luks2_cipher_volume() {   # NAME LABEL CIPHER
    local name="$1" label="$2" cipher="$3" loop
    local img="${STATE}/${label}.img" vkf="${STATE}/${label}.vk" pass="memdiver-${label}-pass"
    ensure_random_key "${vkf}" 64
    if [[ ! -s "${img}" ]]; then
        truncate -s 64M "${img}"
        printf '%s' "${pass}" | cryptsetup luksFormat --batch-mode --type luks2 \
            --cipher "${cipher}" --key-size 512 --volume-key-file "${vkf}" \
            --keyslot-cipher aes-xts-plain64 --keyslot-key-size 512 \
            --pbkdf argon2id --pbkdf-memory 65536 --iter-time 200 --key-file=- "${img}" || {
            rm -f "${img}"
            gt gap "${FRAGS}" "${label}" "cryptsetup luksFormat --cipher ${cipher} failed (cipher unavailable?)"
            return 0
        }
    fi
    loop="$(attach_loop "${img}")"
    if [[ ! -e "/dev/mapper/${name}" ]] && ! printf '%s' "${pass}" | \
        cryptsetup open --type luks2 --key-file=- "${loop}" "${name}"; then
        gt gap "${FRAGS}" "${label}" "cryptsetup open of ${cipher} failed (kernel cipher unavailable?)"
        return 0
    fi
    blkid "/dev/mapper/${name}" >/dev/null || mkfs.ext4 -q "/dev/mapper/${name}"
    mkdir -p "/mnt/${name}"
    mountpoint -q "/mnt/${name}" || mount "/dev/mapper/${name}" "/mnt/${name}"
    write_sample_files "/mnt/${name}" "${label}"
    cryptsetup luksDump "${loop}" > "${ART}/luksDump_${name}.txt"
    record_dmcrypt "${name}" luks2 "${loop}" "${img}" "/mnt/${name}" ext4 "${vkf}" "${pass}"
}

item_luks2_serpent() { luks2_cipher_volume gt_luks2_serpent luks2_serpent serpent-xts-plain64; }
item_luks2_twofish() { luks2_cipher_volume gt_luks2_twofish luks2_twofish twofish-xts-plain64; }

# Plain dm-crypt, Serpent-CBC with ESSIV: the 32-byte key file IS the volume key.
item_plain_serpent_cbc() {
    local name=gt_plain_serpent_cbc label=plain_serpent_cbc loop
    local img="${STATE}/plain_serpent_cbc.img" kf="${STATE}/plain_serpent_cbc.key"
    local vkf="${STATE}/plain_serpent_cbc.vk"
    ensure_random_key "${kf}" 32
    [[ -s "${img}" ]] || truncate -s 64M "${img}"
    loop="$(attach_loop "${img}")"
    if [[ ! -e "/dev/mapper/${name}" ]] && ! cryptsetup open --type plain \
        --cipher serpent-cbc-essiv:sha256 --key-size 256 --key-file "${kf}" "${loop}" "${name}"; then
        gt gap "${FRAGS}" "${label}" "cryptsetup open of serpent-cbc-essiv:sha256 failed (kernel cipher unavailable?)"
        return 0
    fi
    blkid "/dev/mapper/${name}" >/dev/null || mkfs.ext4 -q "/dev/mapper/${name}"
    mkdir -p "/mnt/${name}"
    mountpoint -q "/mnt/${name}" || mount "/dev/mapper/${name}" "/mnt/${name}"
    write_sample_files "/mnt/${name}" "${label}"
    dm_table_key_to_file "${name}" "${vkf}"
    cmp -s "${kf}" "${vkf}" || { echo "${label}: table key differs from the key file"; return 1; }
    record_dmcrypt "${name}" plain "${loop}" "${img}" "/mnt/${name}" ext4 "${vkf}" ""
}

# Echo the dm name of block device MAJ:MIN, or LOOP when it is that loop device.
dm_lower_name() {   # MAJ:MIN LOOP
    local name
    name="$(dmsetup info -c --noheadings --separator : -o name,major,minor 2>/dev/null \
        | awk -F: -v d="$1" '$2":"$3==d{print $1}' | head -1)"
    if [[ -n "${name}" ]]; then echo "${name}"
    elif [[ "$(lsblk -dno MAJ:MIN "$2" | tr -d ' ')" == "$1" ]]; then echo "$2"
    else echo "$1"; fi
}

# VeraCrypt AES-Twofish-Serpent: cryptsetup stacks one dm-crypt device per
# cipher -- gt_vc_cascade_2 on the loop device, gt_vc_cascade_1 on it, and
# gt_vc_cascade (mounted) on top. Every layer is a dmcrypt[] record with its own
# key, its lower device (lower_dm) and its cascade_position (0 = top).
item_vc_cascade() {
    local name=gt_vc_cascade label=vc_cascade img="${STATE}/vc_cascade.hc" loop
    local pass="memdiver-vc-cascade-pass" layer pos lower mnt fs
    if ! ensure_veracrypt; then
        gt gap "${FRAGS}" "${label}" "veracrypt console binary unobtainable for this distro/arch; cascade not created"
        return 0
    fi
    if [[ ! -s "${img}" ]]; then
        veracrypt --text --non-interactive --create "${img}" --size=64M \
            --password="${pass}" --encryption=AES-Twofish-Serpent --hash=SHA-512 \
            --filesystem=FAT --pim=0 --keyfiles= --random-source=/dev/urandom \
            --volume-type=normal
    fi
    loop="$(attach_loop "${img}")"
    if [[ ! -e "/dev/mapper/${name}" ]] && ! printf '%s\n' "${pass}" | \
        cryptsetup open --type tcrypt --veracrypt "${loop}" "${name}"; then
        gt gap "${FRAGS}" "${label}" "cryptsetup open --type tcrypt of the AES-Twofish-Serpent cascade failed (kernel cipher or AF_ALG algif_skcipher unavailable?)"
        return 0
    fi
    mkdir -p "/mnt/${name}"
    mountpoint -q "/mnt/${name}" || mount -t vfat "/dev/mapper/${name}" "/mnt/${name}"
    write_sample_files "/mnt/${name}" "${label}"
    printf '%s\n' "${pass}" | cryptsetup tcryptDump --veracrypt "${loop}" \
        > "${ART}/tcryptDump_${name}.txt" 2>&1 || true
    dmsetup ls --tree > "${ART}/dmsetup_tree_${name}.txt" 2>&1 || true
    pos=0
    for layer in "${name}" "${name}_1" "${name}_2"; do
        dm_table_key_to_file "${layer}" "${STATE}/${layer}.vk"
        lower="$(dm_lower_name "$(dmsetup table "${layer}" | awk '{print $7}')" "${loop}")"
        mnt=""; fs=""
        (( pos == 0 )) && { mnt="/mnt/${name}"; fs=vfat; }
        record_dmcrypt "${layer}" tcrypt-veracrypt "${loop}" "${img}" "${mnt}" "${fs}" \
            "${STATE}/${layer}.vk" "${pass}" "" lower_dm="${lower}" cascade_top="${name}" \
            cascade_position:="${pos}"
        pos=$(( pos + 1 ))
    done
}

# --------------------------------------------------------------------------
# Item 16 (opt-in, --capture-traffic): tcpdump of the planted sessions. A
# DEMONSTRATION only: no plugin, oracle or gate reads a pcap. Started before
# the sessions, stopped by the host after the dump (traffic_capture.sh stop).
# --------------------------------------------------------------------------

traffic_start() {   # NAME NETNS IFACE [FILTER...]
    bash "${HERE}/traffic_capture.sh" start "${TRAFFIC_DIR}" "$@" || return 1
    gt add "${FRAGS}" traffic name="$1" netns="$2" iface="$3" filter="${*:4}" \
        pcap="${TRAFFIC_DIR}/$1.pcap" \
        note="demonstration only; tcpdump was live during the dump; read by no plugin, oracle or gate"
}

# Every SSH session of items 8, 8b and 11 connects to 127.0.0.1, so lo carries them all.
item_traffic_lo() {
    if ! command -v tcpdump >/dev/null && (( INSTALL )); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tcpdump >/dev/null
    fi
    traffic_start ssh_lo - lo tcp port 22 or tcp port 2022 or tcp port "${SSH_TIER_A_PORT}" \
        or tcp port "${SIB_DROPBEAR_PORT}" or tcp port "${SIB_SSHD_PORT}"
}

# --------------------------------------------------------------------------
# Item 4: WireGuard -- started first, finished last (rekey wait overlaps)
# --------------------------------------------------------------------------

WG_A=gtwgA
WG_B=gtwgB

wg_keys() {
    local k
    for k in A B C; do
        [[ -s "${STATE}/wg${k}.key" ]] || { (umask 077; wg genkey > "${STATE}/wg${k}.key"); }
        wg pubkey < "${STATE}/wg${k}.key" > "${STATE}/wg${k}.pub"
    done
    [[ -s "${STATE}/wg.psk" ]] || { (umask 077; wg genpsk > "${STATE}/wg.psk"); }
}

wg_topology() {
    local netns
    netns="$(ip netns list)"   # not `| grep -qw`: SIGPIPE + pipefail = false
    grep -qw "${WG_A}" <<<"${netns}" && return 0
    ip netns add "${WG_A}"; ip netns add "${WG_B}"
    ip link add gtvethA netns "${WG_A}" type veth peer name gtvethB netns "${WG_B}"
    ip -n "${WG_A}" addr add 10.199.0.1/24 dev gtvethA
    ip -n "${WG_B}" addr add 10.199.0.2/24 dev gtvethB
    ip -n "${WG_A}" link set lo up; ip -n "${WG_A}" link set gtvethA up
    ip -n "${WG_B}" link set lo up; ip -n "${WG_B}" link set gtvethB up
    # Peer C's endpoint (TEST-NET-1) is routed into B, which drops it: the
    # initiation leaves, no response ever comes -> a handshake stays in flight.
    ip -n "${WG_A}" route add default via 10.199.0.2
    ip -n "${WG_A}" link add wg0 type wireguard
    ip -n "${WG_B}" link add wg0 type wireguard
    ip netns exec "${WG_A}" wg set wg0 private-key "${STATE}/wgA.key" listen-port 51820 \
        peer "$(cat "${STATE}/wgB.pub")" preshared-key "${STATE}/wg.psk" \
            endpoint 10.199.0.2:51820 allowed-ips 10.200.0.2/32 persistent-keepalive 5 \
        peer "$(cat "${STATE}/wgC.pub")" endpoint 192.0.2.1:51820 \
            allowed-ips 10.200.0.3/32 persistent-keepalive 5
    ip netns exec "${WG_B}" wg set wg0 private-key "${STATE}/wgB.key" listen-port 51820 \
        peer "$(cat "${STATE}/wgA.pub")" preshared-key "${STATE}/wg.psk" \
            endpoint 10.199.0.1:51820 allowed-ips 10.200.0.1/32
    ip -n "${WG_A}" addr add 10.200.0.1/24 dev wg0; ip -n "${WG_A}" link set wg0 up
    ip -n "${WG_B}" addr add 10.200.0.2/24 dev wg0; ip -n "${WG_B}" link set wg0 up
}

item_wireguard_start() {
    wg_keys
    wg_topology
    # Item 16: outer UDP of A<->B and of the in-flight initiations to dead peer C,
    # started before the first ping so the first handshake is in the pcap.
    if (( TRAFFIC )); then
        traffic_start wg_gtvethA "${WG_A}" gtvethA udp \
            || gt gap "${FRAGS}" traffic_wg "tcpdump on ${WG_A}/gtvethA did not start"
    fi
    start_detached "${STATE}/wg_ping_B.pid" ip netns exec "${WG_A}" ping -i 1 10.200.0.2
    start_detached "${STATE}/wg_ping_C.pid" ip netns exec "${WG_A}" ping -i 2 10.200.0.3
    local i
    for i in $(seq 1 20); do
        [[ "$(ip netns exec "${WG_A}" wg show wg0 latest-handshakes | awk 'NR==1{print $2}')" != 0 ]] && break
        sleep 1
    done
    ip netns exec "${WG_A}" wg show wg0 latest-handshakes > "${STATE}/wg_first_handshake.txt"
    log "wireguard: first handshake $(cat "${STATE}/wg_first_handshake.txt" | tr '\n' ' ')"
}

item_wireguard_finish() {
    local first now waited=0 rekeyed=false pub_b
    pub_b="$(cat "${STATE}/wgB.pub")"
    first="$(awk -v p="${pub_b}" '$1==p{print $2}' "${STATE}/wg_first_handshake.txt")"
    while (( waited < WG_REKEY_WAIT )); do
        now="$(ip netns exec "${WG_A}" wg show wg0 latest-handshakes | awk -v p="${pub_b}" '$1==p{print $2}')"
        if [[ -n "${first}" && "${first}" != 0 && "${now}" -gt "${first}" ]]; then
            rekeyed=true; break
        fi
        sleep 5; waited=$(( waited + 5 ))
    done
    log "wireguard: rekey observed=${rekeyed} after ${waited}s"
    local ns role
    for ns in "${WG_A}" "${WG_B}"; do
        # Only wg0: `wg show all` also lists item 17's wireguard-go interfaces,
        # whose UAPI sockets are visible from every netns.
        ip netns exec "${ns}" wg show all dump | awk -F'\t' '$1=="wg0"' > "${ART}/wg_dump_${ns}.txt"
        role='"responder-side peer of A"'
        [[ "${ns}" == "${WG_A}" ]] && role='"initiator; peer C endpoint 192.0.2.1 is unreachable (handshake in flight)"'
        gt wg "${FRAGS}" "${ns}" "${ART}/wg_dump_${ns}.txt" \
            "{\"role\": ${role}, \"rekey_observed\": ${rekeyed}, \"first_handshake_unix\": ${first:-0}}"
    done
    local k
    for k in A B C; do
        gt key "${FRAGS}" "wireguard.${k}.private" wireguard-x25519-private \
            "$(base64 -d < "${STATE}/wg${k}.key" | od -An -v -tx1 | tr -d ' \n')" "wireguard:wg${k}" \
            "$([[ ${k} == C ]] && echo 'phantom peer; key never configured on an interface' || echo "netns gtwg${k}")"
    done
    gt key "${FRAGS}" wireguard.psk wireguard-psk \
        "$(base64 -d < "${STATE}/wg.psk" | od -An -v -tx1 | tr -d ' \n')" "wireguard:A<->B"
}

# --------------------------------------------------------------------------
# Item 17 (opt-in, --wireguard-go / --wireguard-go-only): userspace WireGuard
# --------------------------------------------------------------------------
# Two netns over a veth underlay, one wireguard-go daemon per side, run in the
# foreground (-f) so the recorded pid IS the daemon (ip netns exec and env both
# exec). The interface names differ because the UAPI socket path
# /var/run/wireguard/<if>.sock is shared across netns. No dead peer. Ground
# truth = the UAPI view (`wg show`); ephemeral and transport keys are not
# available from a stock binary and are recorded as such.

WGGO_NS_A=gtgoA
WGGO_NS_B=gtgoB
WGGO_IF_A=wggoA
WGGO_IF_B=wggoB
WGGO_INSTALLED=/usr/local/sbin/wireguard-go   # basename => comm "wireguard-go"

wggo_binary() {   # the staged build next to this script, else one on PATH
    if [[ -x "${HERE}/bin/wireguard-go" ]]; then
        echo "${HERE}/bin/wireguard-go"
    elif command -v wireguard-go >/dev/null; then
        command -v wireguard-go
    else
        return 1
    fi
}

wggo_keys() {
    local k
    for k in A B; do
        [[ -s "${STATE}/wggo${k}.key" ]] || { (umask 077; wg genkey > "${STATE}/wggo${k}.key"); }
        wg pubkey < "${STATE}/wggo${k}.key" > "${STATE}/wggo${k}.pub"
    done
    [[ -s "${STATE}/wggo.psk" ]] || { (umask 077; wg genpsk > "${STATE}/wggo.psk"); }
}

wggo_underlay() {
    local netns
    netns="$(ip netns list)"   # not `| grep -qw`: SIGPIPE + pipefail = false
    grep -qw "${WGGO_NS_A}" <<<"${netns}" && return 0
    ip netns add "${WGGO_NS_A}"; ip netns add "${WGGO_NS_B}"
    ip link add gtgvA netns "${WGGO_NS_A}" type veth peer name gtgvB netns "${WGGO_NS_B}"
    ip -n "${WGGO_NS_A}" addr add 10.198.0.1/24 dev gtgvA
    ip -n "${WGGO_NS_B}" addr add 10.198.0.2/24 dev gtgvB
    ip -n "${WGGO_NS_A}" link set lo up; ip -n "${WGGO_NS_A}" link set gtgvA up
    ip -n "${WGGO_NS_B}" link set lo up; ip -n "${WGGO_NS_B}" link set gtgvB up
}

wggo_up() {   # NETNS IFACE: start the daemon and wait for its UAPI socket
    local sock="/var/run/wireguard/$2.sock" i
    start_detached "${STATE}/wggo_$1.pid" ip netns exec "$1" env LOG_LEVEL=error "${WGGO_INSTALLED}" -f "$2"
    for i in $(seq 1 60); do [[ -S "${sock}" ]] && return 0; sleep 1; done
    log "wireguard-go: no UAPI socket ${sock} after 60 s"
    return 1
}

wggo_configure() {   # NETNS IFACE SELF PEER PEER_UNDERLAY_IP OVERLAY_SELF OVERLAY_PEER [wg set args...]
    local ns="$1" iface="$2" self="$3" peer="$4" endpoint="$5" addr="$6" peer_addr="$7"
    shift 7
    ip netns exec "${ns}" wg set "${iface}" private-key "${STATE}/wggo${self}.key" listen-port 51820 \
        peer "$(cat "${STATE}/wggo${peer}.pub")" preshared-key "${STATE}/wggo.psk" \
            endpoint "${endpoint}:51820" allowed-ips "${peer_addr}/32" "$@"
    local addrs
    addrs="$(ip -n "${ns}" addr show dev "${iface}")"   # not `| grep -q`: SIGPIPE + pipefail
    grep -q "inet ${addr}/" <<<"${addrs}" || ip -n "${ns}" addr add "${addr}/24" dev "${iface}"
    ip -n "${ns}" link set "${iface}" up
}

wggo_latest_handshake() {   # IFACE PEER_PUB -> unix time of the last handshake (0 = none)
    wg show "$1" latest-handshakes | awk -v p="$2" '$1==p{print $2}'
}

item_wireguard_go_start() {
    local bin i
    bin="$(wggo_binary)" || { log "wireguard-go: no staged bin/wireguard-go and none on PATH"; return 1; }
    install -m 0755 "${bin}" "${WGGO_INSTALLED}"
    sha256sum "${WGGO_INSTALLED}" > "${ART}/wireguard-go.sha256"
    cp "${HERE}/bin/wireguard-go.buildinfo" "${ART}/" 2>/dev/null || true
    wggo_keys
    wggo_underlay
    wggo_up "${WGGO_NS_A}" "${WGGO_IF_A}"
    wggo_up "${WGGO_NS_B}" "${WGGO_IF_B}"
    wggo_configure "${WGGO_NS_A}" "${WGGO_IF_A}" A B 10.198.0.2 10.202.0.1 10.202.0.2 persistent-keepalive 5
    wggo_configure "${WGGO_NS_B}" "${WGGO_IF_B}" B A 10.198.0.1 10.202.0.2 10.202.0.1
    # Item 16: the outer UDP of wggoA <-> wggoB, started before the first ping
    # so the first handshake is in the pcap.
    if (( TRAFFIC )); then
        traffic_start wggo_gtgvA "${WGGO_NS_A}" gtgvA udp \
            || gt gap "${FRAGS}" traffic_wggo "tcpdump on ${WGGO_NS_A}/gtgvA did not start"
    fi
    start_detached "${STATE}/wggo_ping_B.pid" ip netns exec "${WGGO_NS_A}" ping -i 1 10.202.0.2
    local pub_b first=0
    pub_b="$(cat "${STATE}/wggoB.pub")"
    for i in $(seq 1 30); do
        first="$(wggo_latest_handshake "${WGGO_IF_A}" "${pub_b}")"
        [[ -n "${first}" && "${first}" != 0 ]] && break
        sleep 1
    done
    echo "${first:-0}" > "${STATE}/wggo_first_handshake.txt"
    log "wireguard-go: first handshake ${first:-0}"
}

wggo_buildinfo_field() {   # REGEX -> the first capture of the staged buildinfo, else empty
    [[ -r "${ART}/wireguard-go.buildinfo" ]] || return 0
    sed -nE "s/${1}/\\1/p" "${ART}/wireguard-go.buildinfo" | head -1
}

wggo_record() {   # NETNS IFACE ROLE REKEYED FIRST
    local ns="$1" iface="$2" pid sha commit gover
    pid="$(cat "${STATE}/wggo_${ns}.pid")"
    sha="$(awk '{print $1}' "${ART}/wireguard-go.sha256")"
    commit="$(wggo_buildinfo_field '^[[:space:]]*build[[:space:]]+vcs\.revision=([0-9a-f]+).*')"
    gover="$(wggo_buildinfo_field '^[^:]+: (go[0-9.]+).*')"
    awk -F'\t' -v i="${iface}" '$1==i' "${ART}/wggo_show_all_dump.txt" > "${ART}/wg_dump_${ns}.txt"
    gt wg "${FRAGS}" "${ns}" "${ART}/wg_dump_${ns}.txt" "$(printf '{"implementation": "wireguard-go", "pid": %s, "comm": "%s", "binary_sha256": "%s", "wireguard_go_commit": %s, "go_version": %s, "netns_inum": %s, "role": "%s", "rekey_observed": %s, "first_handshake_unix": %s, "session_keys": "unavailable-without-instrumentation"}' \
        "${pid}" "$(cat "/proc/${pid}/comm" 2>/dev/null || echo '?')" "${sha}" \
        "$([[ -n ${commit} ]] && echo "\"${commit}\"" || echo null)" \
        "$([[ -n ${gover} ]] && echo "\"${gover}\"" || echo null)" \
        "$(stat -L -c %i "/run/netns/${ns}")" "$3" "$4" "$5")"
}

wggo_wireshark_keylog() {   # statics + PSK of both sides, Wireshark's WireGuard key log labels
    local out="${ART}/wireguard_go.wireshark.keylog" psk
    psk="$(cat "${STATE}/wggo.psk")"
    (umask 077; {
        printf 'LOCAL_STATIC_PRIVATE_KEY = %s\nREMOTE_STATIC_PUBLIC_KEY = %s\nPRESHARED_KEY = %s\n' \
            "$(cat "${STATE}/wggoA.key")" "$(cat "${STATE}/wggoB.pub")" "${psk}"
        printf 'LOCAL_STATIC_PRIVATE_KEY = %s\nREMOTE_STATIC_PUBLIC_KEY = %s\nPRESHARED_KEY = %s\n' \
            "$(cat "${STATE}/wggoB.key")" "$(cat "${STATE}/wggoA.pub")" "${psk}"
    } > "${out}")
}

item_wireguard_go_finish() {
    local first now waited=0 rekeyed=false pub_b
    pub_b="$(cat "${STATE}/wggoB.pub")"
    first="$(cat "${STATE}/wggo_first_handshake.txt")"
    while (( waited < WG_REKEY_WAIT )); do
        now="$(wggo_latest_handshake "${WGGO_IF_A}" "${pub_b}")"
        if [[ -n "${first}" && "${first}" != 0 && "${now}" -gt "${first}" ]]; then
            rekeyed=true; break
        fi
        sleep 5; waited=$(( waited + 5 ))
    done
    log "wireguard-go: rekey observed=${rekeyed} after ${waited}s"
    wg show all dump > "${ART}/wggo_show_all_dump.txt"   # UAPI sockets are visible from any netns
    wggo_record "${WGGO_NS_A}" "${WGGO_IF_A}" "initiator (pings ${WGGO_IF_B})" "${rekeyed}" "${first:-0}"
    wggo_record "${WGGO_NS_B}" "${WGGO_IF_B}" "responder-side peer of ${WGGO_IF_A}" "${rekeyed}" "${first:-0}"
    local k
    for k in A B; do
        gt key "${FRAGS}" "wireguard_go.${k}.private" wireguard-x25519-private \
            "$(base64 -d < "${STATE}/wggo${k}.key" | od -An -v -tx1 | tr -d ' \n')" \
            "wireguard-go:wggo${k}" "netns gtgo${k}"
    done
    gt key "${FRAGS}" wireguard_go.psk wireguard-psk \
        "$(base64 -d < "${STATE}/wggo.psk" | od -An -v -tx1 | tr -d ' \n')" "wireguard-go:A<->B"
    wggo_wireshark_keylog
    lsmod > "${ART}/lsmod_wireguard_go.txt"
    gt kernel "${FRAGS}" wireguard_module_loaded \
        "$(awk '$1=="wireguard"{f=1}END{print f?"true":"false"}' "${ART}/lsmod_wireguard_go.txt")"
}

install_packages_wggo() {
    (( INSTALL )) || { log "--no-install: skipping packages"; return 0; }
    command -v apt-get >/dev/null || { gt gap "${FRAGS}" packages "no apt-get; install tools manually"; return 0; }
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq wireguard-tools iproute2 iputils-ping python3 >/dev/null
    if (( TRAFFIC )); then apt-get install -y -qq tcpdump >/dev/null; fi
}

# --------------------------------------------------------------------------
# Item 4b: WireGuard lone host -- the peer is OUTSIDE the VM
# --------------------------------------------------------------------------
# Runs only when the host dropped ${STATE}/wg_lone_host.peer before this script
# (acquire_dump.sh --wg-lone-host; host side: wg_lone_host_peer.sh). No flag:
# without that file nothing below runs. The interface lives in the ROOT netns
# so its UDP leaves through the guest's real NIC (QEMU slirp NATs it to the
# host) without a veth/NAT/ip_forward detour; gtwgA/gtwgB stay untouched.
# Key exchange: the guest creates wgL.key here and publishes wgL.pub in
# ${STATE}; the host reads it over SSH while this script runs and registers it
# with the remote peer, so the first handshakes may fail until then.

WG_LONE_IF=gtwgL
WG_PUBKEY_RE='^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$'
IPV4_RE='[0-9]{1,3}(\.[0-9]{1,3}){3}'

# Parse the host-written KEY=VALUE peer file (data, never sourced) into WGL_*.
# Split on the first '=' by hand: `IFS='=' read` drops a key's trailing '='.
wg_lone_read_peer() {   # FILE
    local line value
    WGL_PEER_PUB=""; WGL_ENDPOINT=""; WGL_GUEST_ADDRESS=10.201.0.1/24
    WGL_PEER_ADDRESS=10.201.0.2; WGL_LISTEN_PORT=51821; WGL_RUNNER=unknown
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ "${line}" == *=* ]] || continue
        value="${line#*=}"
        case "${line%%=*}" in
            PEER_PUBLIC_KEY) WGL_PEER_PUB="${value}" ;;
            PEER_ENDPOINT) WGL_ENDPOINT="${value}" ;;
            GUEST_ADDRESS) WGL_GUEST_ADDRESS="${value}" ;;
            PEER_ADDRESS) WGL_PEER_ADDRESS="${value}" ;;
            GUEST_LISTEN_PORT) WGL_LISTEN_PORT="${value}" ;;
            RUNNER) WGL_RUNNER="${value}" ;;
        esac
    done < "$1"
    [[ "${WGL_PEER_PUB}" =~ ${WG_PUBKEY_RE} ]] || { log "lone host: bad PEER_PUBLIC_KEY"; return 1; }
    [[ "${WGL_ENDPOINT}" =~ ^${IPV4_RE}:[0-9]{1,5}$ ]] || { log "lone host: bad PEER_ENDPOINT"; return 1; }
    [[ "${WGL_GUEST_ADDRESS}" =~ ^${IPV4_RE}/[0-9]{1,2}$ ]] || { log "lone host: bad GUEST_ADDRESS"; return 1; }
    [[ "${WGL_PEER_ADDRESS}" =~ ^${IPV4_RE}$ ]] || { log "lone host: bad PEER_ADDRESS"; return 1; }
    [[ "${WGL_LISTEN_PORT}" =~ ^[0-9]{1,5}$ ]] || { log "lone host: bad GUEST_LISTEN_PORT"; return 1; }
    [[ "${WGL_RUNNER}" =~ ^[a-z-]{1,32}$ ]] || WGL_RUNNER=unknown
}

wg_lone_latest_handshake() {
    wg show "${WG_LONE_IF}" latest-handshakes | awk -v p="${WGL_PEER_PUB}" '$1==p{print $2}'
}

item_wg_lone_host_start() {
    wg_lone_read_peer "${WG_LONE_PEER_FILE}"
    cp "${WG_LONE_PEER_FILE}" "${ART}/wg_lone_host.peer"
    [[ -s "${STATE}/wgL.key" ]] || { (umask 077; wg genkey > "${STATE}/wgL.key"); }
    wg pubkey < "${STATE}/wgL.key" > "${STATE}/wgL.pub"
    ip link show "${WG_LONE_IF}" >/dev/null 2>&1 || ip link add "${WG_LONE_IF}" type wireguard
    local p   # a re-run with a new host peer key must not keep the stale peer
    for p in $(wg show "${WG_LONE_IF}" peers); do
        [[ "${p}" == "${WGL_PEER_PUB}" ]] || wg set "${WG_LONE_IF}" peer "${p}" remove
    done
    wg set "${WG_LONE_IF}" private-key "${STATE}/wgL.key" listen-port "${WGL_LISTEN_PORT}" \
        peer "${WGL_PEER_PUB}" endpoint "${WGL_ENDPOINT}" \
            allowed-ips "${WGL_PEER_ADDRESS}/32" persistent-keepalive 5
    ip addr replace "${WGL_GUEST_ADDRESS}" dev "${WG_LONE_IF}"
    ip link set "${WG_LONE_IF}" up
    start_detached "${STATE}/wg_ping_L.pid" ping -i 1 "${WGL_PEER_ADDRESS}"
    log "wireguard lone host: ${WG_LONE_IF} -> ${WGL_ENDPOINT} (runner ${WGL_RUNNER}); guest pubkey in ${STATE}/wgL.pub"
}

# Right before item_wireguard_finish: note the first handshake, so the rekey
# wait below overlaps the A<->B one instead of adding to it.
item_wg_lone_host_mark() {
    wg_lone_read_peer "${WG_LONE_PEER_FILE}"
    local i h=0
    for i in $(seq 1 60); do
        h="$(wg_lone_latest_handshake)"
        [[ -n "${h}" && "${h}" != 0 ]] && break
        sleep 1
    done
    echo "${h:-0}" > "${STATE}/wgL_first_handshake.txt"
    date +%s > "${STATE}/wgL_mark.txt"
    log "wireguard lone host: handshake ${h:-0} after ${i}s"
}

item_wg_lone_host_finish() {
    wg_lone_read_peer "${WG_LONE_PEER_FILE}"
    local first mark now rekeyed=false netns_inum
    first="$(cat "${STATE}/wgL_first_handshake.txt" 2>/dev/null || echo 0)"
    mark="$(cat "${STATE}/wgL_mark.txt" 2>/dev/null || date +%s)"
    while [[ "${first}" != 0 ]]; do
        now="$(wg_lone_latest_handshake)"
        if [[ -n "${now}" && "${now}" -gt "${first}" ]]; then rekeyed=true; break; fi
        (( $(date +%s) - mark < WG_REKEY_WAIT )) || break
        sleep 5
    done
    [[ "${first}" != 0 ]] || first="$(wg_lone_latest_handshake)"
    log "wireguard lone host: first handshake ${first:-0}, rekey observed=${rekeyed}"
    netns_inum="$(stat -L -c %i /proc/self/ns/net)"
    # The root netns holds only this WireGuard interface (A/B live in their netns).
    wg show all dump | awk -F'\t' -v i="${WG_LONE_IF}" '$1==i' > "${ART}/wg_dump_${WG_LONE_IF}.txt"
    gt wg "${FRAGS}" root "${ART}/wg_dump_${WG_LONE_IF}.txt" \
        "{\"role\": \"lone host; peer outside the VM (${WGL_RUNNER} on the capture host)\", \"rekey_observed\": ${rekeyed}, \"first_handshake_unix\": ${first:-0}, \"netns_inum\": ${netns_inum}, \"peer_runner\": \"${WGL_RUNNER}\"}"
    gt key "${FRAGS}" wireguard.L.private wireguard-x25519-private \
        "$(base64 -d < "${STATE}/wgL.key" | od -An -v -tx1 | tr -d ' \n')" "wireguard:wgL" \
        "root netns ${WG_LONE_IF}; lone host, peer outside the VM"
    if [[ -z "${first}" || "${first}" == 0 ]]; then
        gt gap "${FRAGS}" wg_lone_host "no handshake with the peer outside the VM (${WGL_ENDPOINT}); host key registration or slirp UDP failed"
    fi
}

# --------------------------------------------------------------------------
# Item 5: fscrypt v1 + v2
# --------------------------------------------------------------------------

item_fscrypt() {
    local img="${STATE}/fscrypt.img" mnt=/mnt/gt_fscrypt loop desc ident
    ensure_random_key "${STATE}/fscrypt_v1.key" 64
    ensure_random_key "${STATE}/fscrypt_v2.key" 64
    # v1 descriptor = SHA-512(SHA-512(raw))[:8], as e4crypt/fscryptctl/fscrypt derive it,
    # so the descriptor is provable from the key alone.
    [[ -s "${STATE}/fscrypt_v1.desc" ]] || python3 "${HERE}/fscrypt_helper.py" descriptor \
        "${STATE}/fscrypt_v1.key" > "${STATE}/fscrypt_v1.desc"
    if [[ ! -s "${img}" ]]; then
        truncate -s 128M "${img}"
        mkfs.ext4 -q -O encrypt "${img}"
    fi
    loop="$(attach_loop "${img}")"
    mkdir -p "${mnt}"
    mountpoint -q "${mnt}" || mount "${loop}" "${mnt}"
    desc="$(python3 "${HERE}/fscrypt_helper.py" add-key "${mnt}" "${STATE}/fscrypt_v1.key" v1 "$(cat "${STATE}/fscrypt_v1.desc")")"
    ident="$(python3 "${HERE}/fscrypt_helper.py" add-key "${mnt}" "${STATE}/fscrypt_v2.key" v2)"
    local legacy derived v1_extra=()
    legacy="$(fscrypt_legacy_logon_key "${desc}")"
    derived=false
    [[ "${desc}" == "$(python3 "${HERE}/fscrypt_helper.py" descriptor "${STATE}/fscrypt_v1.key")" ]] && derived=true
    local ver ref dir
    for ver in v1 v2; do
        dir="${mnt}/${ver}"
        ref="${desc}"; [[ "${ver}" == v2 ]] && ref="${ident}"
        v1_extra=()
        [[ "${ver}" == v1 ]] && v1_extra=(descriptor_derived:="${derived}" \
            descriptor_derivation="sha512(sha512(master_key))[:8]" legacy_logon_key:="${legacy}")
        if [[ ! -d "${dir}" ]]; then
            mkdir "${dir}"
            python3 "${HERE}/fscrypt_helper.py" set-policy "${dir}" "${ver}" "${ref}"
        fi
        write_sample_files "${dir}" "fscrypt_${ver}"
        gt add "${FRAGS}" fscrypt policy_version="${ver}" mountpoint="${mnt}" directory="${dir}" \
            backing_file="${img}" loop_device="${loop}" \
            key_ref_kind="$([[ ${ver} == v1 ]] && echo descriptor || echo identifier)" \
            key_ref_hex="${ref}" master_key_hex="$(hex_of "${STATE}/fscrypt_${ver}.key")" \
            contents_mode=AES-256-XTS filenames_mode=AES-256-CTS flags=PAD_16 \
            keyring=filesystem "${v1_extra[@]}"
        gt key "${FRAGS}" "fscrypt.${ver}.master_key" "fscrypt-${ver}-master" \
            "$(hex_of "${STATE}/fscrypt_${ver}.key")" "fscrypt:${dir}" "key_ref=${ref}"
    done
}

# Also add the v1 master key the legacy way: a `logon fscrypt:<descriptor>` key
# (payload struct fscrypt_key) in root's user keyring. Echoes its JSON record.
fscrypt_legacy_logon_key() {   # DESCRIPTOR_HEX
    local id payload="${STATE}/fscrypt_v1.legacy"
    python3 "${HERE}/fscrypt_helper.py" legacy-payload "${STATE}/fscrypt_v1.key" "${payload}"
    chmod 600 "${payload}"
    id="$(keyctl search @u logon "fscrypt:$1" 2>/dev/null || keyctl padd logon "fscrypt:$1" @u < "${payload}")"
    python3 -c 'import json,sys; print(json.dumps({"description": "fscrypt:" + sys.argv[1],
        "type": "logon", "key_id": int(sys.argv[2]), "keyring": "@u (root user keyring)",
        "payload": "struct fscrypt_key {u32 mode=1 (AES-256-XTS); u8 raw[64]; u32 size=64}"}))' \
        "$1" "${id}"
}

# --------------------------------------------------------------------------
# Item 6: eCryptfs
# --------------------------------------------------------------------------

item_ecryptfs() {
    local lower="${STATE}/ecryptfs_lower" upper=/mnt/gt_ecryptfs pass="memdiver-ecryptfs-pass"
    local fekek sig mounted_sig
    read -r fekek sig < <(gt ecryptfs-fekek "${pass}")
    mkdir -p "${lower}" "${upper}"
    if ! mountpoint -q "${upper}"; then
        mount -t ecryptfs "${lower}" "${upper}" -o "key=passphrase:passphrase_passwd=${pass},ecryptfs_cipher=aes,ecryptfs_key_bytes=32,ecryptfs_passthrough=no,ecryptfs_enable_filename_crypto=no,no_sig_cache" </dev/null
    fi
    write_sample_files "${upper}" ecryptfs
    mounted_sig="$(awk -v m="${upper}" '$2==m{print $4}' /proc/mounts | tr ',' '\n' | sed -n 's/^ecryptfs_sig=//p' | head -1)"
    gt add "${FRAGS}" ecryptfs lower_dir="${lower}" mountpoint="${upper}" passphrase="${pass}" \
        cipher=aes key_bytes:=32 salt_hex=0011223344556677 \
        fekek_hex="${fekek}" fekek_signature="${sig}" mounted_sig="${mounted_sig}" \
        signature_matches:="$([[ "${sig}" == "${mounted_sig}" ]] && echo true || echo false)"
    gt key "${FRAGS}" ecryptfs.fekek ecryptfs-fekek-sha512 "${fekek}" "ecryptfs:${upper}" "sig=${sig}"
}

# --------------------------------------------------------------------------
# Item 7: gocryptfs
# --------------------------------------------------------------------------

item_gocryptfs() {
    local cipher="${STATE}/gocryptfs_cipher" plain=/mnt/gt_gocryptfs pf="${STATE}/gocryptfs.pass" mk
    [[ -s "${pf}" ]] || printf 'memdiver-gocryptfs-pass\n' > "${pf}"
    mkdir -p "${cipher}" "${plain}"
    [[ -s "${cipher}/gocryptfs.conf" ]] || gocryptfs -init -passfile "${pf}" "${cipher}" > "${STATE}/gocryptfs_init.txt" 2>&1
    cp "${STATE}/gocryptfs_init.txt" "${cipher}/gocryptfs.conf" "${ART}/" 2>/dev/null || true
    # -init suppresses the master-key banner off a tty, so decrypt it back out
    # of gocryptfs.conf with the password (gocryptfs-xray ships with gocryptfs).
    gocryptfs-xray -dumpmasterkey "${cipher}/gocryptfs.conf" < "${pf}" > "${ART}/gocryptfs_xray_masterkey.txt" 2>&1
    mk="$(grep -oE '^[0-9a-f]{64}$' "${ART}/gocryptfs_xray_masterkey.txt" | head -1)"
    [[ -n "${mk}" ]] || { echo "could not recover gocryptfs master key"; return 1; }
    mountpoint -q "${plain}" || setsid -w gocryptfs -passfile "${pf}" "${cipher}" "${plain}" </dev/null >>"${STATE}/daemons.log" 2>&1
    write_sample_files "${plain}" gocryptfs
    gocryptfs -info "${cipher}" > "${ART}/gocryptfs_info.txt" 2>&1 || true
    gt add "${FRAGS}" gocryptfs cipher_dir="${cipher}" mountpoint="${plain}" \
        password="$(head -1 "${pf}")" master_key_hex="${mk}" \
        daemon_pids="$(pgrep -d, -f "gocryptfs .*${cipher}" || true)" \
        info@="${ART}/gocryptfs_info.txt"
    gt key "${FRAGS}" gocryptfs.master_key gocryptfs-master "${mk}" "gocryptfs:${cipher}"
}

# --------------------------------------------------------------------------
# Item 8: SSH sessions (OpenSSH server + dropbear server), no traffic capture
# --------------------------------------------------------------------------

ssh_client_record() {   # SERVER_KIND PORT
    local kind="$1" port="$2" log="${STATE}/ssh_${1}_client.log" i server_pids
    start_detached "${STATE}/ssh_${kind}_client.pid" ssh -N -v -E "${log}" \
        -i "${STATE}/gt_ssh_ed25519" -p "${port}" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=30 -o BatchMode=yes gtuser@127.0.0.1
    for i in $(seq 1 20); do grep -q 'Authenticated to' "${log}" 2>/dev/null && break; sleep 1; done
    tr -d '\r' < "${log}" > "${ART}/ssh_${kind}_client.log"   # -E writes CRLF
    log="${ART}/ssh_${kind}_client.log"
    if [[ "${kind}" == openssh ]]; then
        server_pids="$(pgrep -d, -f '^sshd: gtuser' || true)"
    else
        server_pids="$(pgrep -d, -P "$(cat "${STATE}/dropbear.pid")" || true)"
    fi
    gt add "${FRAGS}" ssh server="${kind}" port:="${port}" user=gtuser \
        client_pid:="$(cat "${STATE}/ssh_${kind}_client.pid")" \
        server_pids="${server_pids}" \
        authenticated:="$(grep -q 'Authenticated to' "${log}" && echo true || echo false)" \
        kex_algorithm="$(sed -n 's/.*kex: algorithm: //p' "${log}" | head -1)" \
        host_key_algorithm="$(sed -n 's/.*kex: host key algorithm: //p' "${log}" | head -1)" \
        cipher_s2c="$(sed -n 's/.*kex: server->client cipher: //p' "${log}" | head -1)" \
        cipher_c2s="$(sed -n 's/.*kex: client->server cipher: //p' "${log}" | head -1)" \
        server_version="$(sed -n 's/.*Remote protocol version [^,]*, remote software version //p' "${log}" | head -1)" \
        session_keys=unavailable-without-instrumentation
}

# User gtuser with the ed25519 client key authorized (shared by items 8 and 11).
ensure_gtuser() {
    id gtuser >/dev/null 2>&1 || useradd -m -s /bin/bash gtuser
    usermod -p '*' gtuser   # unlocked but password-less: dropbear rejects '!' accounts
    [[ -s "${STATE}/gt_ssh_ed25519" ]] || ssh-keygen -q -t ed25519 -N '' -f "${STATE}/gt_ssh_ed25519"
    install -d -m 700 -o gtuser -g gtuser ~gtuser/.ssh
    install -m 600 -o gtuser -g gtuser "${STATE}/gt_ssh_ed25519.pub" ~gtuser/.ssh/authorized_keys
}

item_ssh() {
    ensure_gtuser
    systemctl start ssh.socket ssh.service 2>/dev/null || systemctl start sshd 2>/dev/null || true
    ssh_client_record openssh 22
    [[ -s "${STATE}/dropbear_ed25519" ]] || dropbearkey -t ed25519 -f "${STATE}/dropbear_ed25519" >/dev/null
    start_detached "${STATE}/dropbear.pid" dropbear -F -E -s -p 127.0.0.1:2022 -r "${STATE}/dropbear_ed25519"
    sleep 1
    ssh_client_record dropbear 2022
}

# --------------------------------------------------------------------------
# Item 8b: SSH Tier A -- libssh client with a K-logging paramiko peer
# --------------------------------------------------------------------------

SSH_TIER_A_PORT=2200

# Start CMD detached with its own stdout/stderr log unless PIDFILE names a live process.
start_detached_log() {   # PIDFILE LOGFILE CMD...
    local pidfile="$1" logfile="$2"; shift 2
    if [[ -s "${pidfile}" ]] && kill -0 "$(cat "${pidfile}")" 2>/dev/null; then
        return 0
    fi
    setsid nohup "$@" </dev/null >"${logfile}" 2>&1 &
    echo $! > "${pidfile}"
}

wait_for_line() {   # FILE PATTERN SECONDS
    local i
    for i in $(seq 1 "$3"); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 1; done
    echo "timeout waiting for '$2' in $1"; cat "$1" 2>/dev/null; return 1
}

item_ssh_tier_a() {
    local dir="${STATE}/ssh_tier_a" src="${HERE}/ssh_tier_a" spid cpid
    mkdir -p "${dir}"
    if (( INSTALL )); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            gcc libc6-dev libssh-dev python3-paramiko >/dev/null
    fi
    [[ -x "${dir}/libssh_client" ]] || gcc -O0 -g -o "${dir}/libssh_client" "${src}/libssh_client.c" -lssh
    cp "${src}/gt_server.py" "${dir}/gt_server.py"
    if ! { [[ -s "${dir}/server.pid" ]] && kill -0 "$(cat "${dir}/server.pid")" 2>/dev/null; }; then
        rm -f "${dir}/events.jsonl"
    fi
    start_detached_log "${dir}/server.pid" "${dir}/server.log" \
        python3 "${dir}/gt_server.py" "${SSH_TIER_A_PORT}" "${dir}/events.jsonl"
    wait_for_line "${dir}/server.log" READY 180
    start_detached_log "${dir}/client.pid" "${dir}/client.log" \
        "${dir}/libssh_client" "${SSH_TIER_A_PORT}"
    wait_for_line "${dir}/client.log" READY 180
    spid="$(cat "${dir}/server.pid")"; cpid="$(cat "${dir}/client.pid")"
    kill -0 "${cpid}"   # the client must still be connected and idle
    cp "${dir}/events.jsonl" "${ART}/ssh_tier_a_events.jsonl"
    cp "${dir}/client.log" "${ART}/ssh_tier_a_client.log"
    cp "${dir}/server.log" "${ART}/ssh_tier_a_server.log"
    dpkg-query -W libssh-4 python3-paramiko > "${ART}/ssh_tier_a_versions.txt" 2>&1 || true
    gt ssh-tier-a "${FRAGS}" "${dir}/events.jsonl" "${dir}/client.log" "${cpid}" "${spid}"
}

# --------------------------------------------------------------------------
# Item 11 (opt-in, --siblings): sibling groups -- several live instances of one
# binary in one image, the in-image stand-in for N captures (capture v2b)
# --------------------------------------------------------------------------

SIB_DROPBEAR_PORT=2023
SIB_SSHD_PORT=2201
SIB_SESSIONS=4
SIB_GOCRYPTFS_MOUNTS=3

wait_for_listen() {   # PORT SECONDS
    local i
    for i in $(seq 1 "$2"); do
        [[ -n "$(ss -Hltn "sport = :$1" 2>/dev/null)" ]] && return 0
        sleep 1
    done
    echo "nothing listens on port $1 after $2 s"; return 1
}

sibling_group_file() {   # GROUP SHAPE LISTENER_PID SERVER_PORT
    python3 -c 'import json,sys; a=sys.argv; json.dump({"group": a[1], "expected_shape": a[2],
        "listener_pid": int(a[3]), "server_port": int(a[4])}, open(a[5], "w"))' \
        "$1" "$2" "$3" "$4" "${SIB}/group_$1.json"
}

# SESSIONS concurrent connections, one paramiko ground-truth client each, made one
# after the other; each stays authenticated and idle (no channel, like ssh -N).
sibling_ssh_connections() {   # GROUP PORT
    local group="$1" port="$2" i id
    for i in $(seq 1 "${SIB_SESSIONS}"); do
        id="${group}-${i}"
        if ! { [[ -s "${SIB}/client_${id}.pid" ]] && kill -0 "$(cat "${SIB}/client_${id}.pid")" 2>/dev/null; }; then
            rm -f "${SIB}/events_${id}.jsonl"
        fi
        start_detached_log "${SIB}/client_${id}.pid" "${SIB}/client_${id}.log" \
            python3 "${HERE}/siblings/gt_ssh_client.py" 127.0.0.1 "${port}" gtuser \
            "${STATE}/gt_ssh_ed25519" "${SIB}/events_${id}.jsonl" "${group}" "${id}"
        wait_for_line "${SIB}/client_${id}.log" READY 300   # TCG: paramiko import + kex is slow
    done
}

# dropbear forks one child per connection from one listener (no re-exec): "forked".
sibling_dropbear() {
    [[ -s "${STATE}/dropbear_ed25519" ]] || dropbearkey -t ed25519 -f "${STATE}/dropbear_ed25519" >/dev/null
    start_detached "${SIB}/dropbear.pid" dropbear -F -E -s -p "127.0.0.1:${SIB_DROPBEAR_PORT}" \
        -r "${STATE}/dropbear_ed25519"
    wait_for_listen "${SIB_DROPBEAR_PORT}" 30
    sibling_group_file dropbear forked "$(cat "${SIB}/dropbear.pid")" "${SIB_DROPBEAR_PORT}"
    sibling_ssh_connections dropbear "${SIB_DROPBEAR_PORT}"
}

# A dedicated sshd (not the system one, so the group is only these 4 connections).
# OpenSSH 9.x re-execs itself per connection: a privileged monitor plus the
# post-auth session process per connection: "reexec".
sibling_openssh() {
    mkdir -p /run/sshd && chmod 755 /run/sshd
    ssh-keygen -A >/dev/null   # creates only missing host keys
    start_detached "${SIB}/sshd.pid" /usr/sbin/sshd -D -e -p "${SIB_SSHD_PORT}" \
        -o ListenAddress=127.0.0.1 -o PidFile="${SIB}/sshd_self.pid"
    wait_for_listen "${SIB_SSHD_PORT}" 30
    sibling_group_file openssh reexec "$(cat "${SIB}/sshd.pid")" "${SIB_SSHD_PORT}"
    sibling_ssh_connections openssh "${SIB_SSHD_PORT}"
}

# Independent gocryptfs mounts: separate vaults, one daemon process each.
sibling_gocryptfs_mount() {   # N
    local n="$1" id="gocryptfs-$1" mk pid
    local cipher="${STATE}/sib_gocryptfs_cipher_$1" plain="/mnt/gt_sib_gocryptfs_$1"
    local pf="${STATE}/sib_gocryptfs_$1.pass"
    [[ -s "${pf}" ]] || printf 'memdiver-sib-gocryptfs-%s-pass\n' "${n}" > "${pf}"
    mkdir -p "${cipher}" "${plain}"
    [[ -s "${cipher}/gocryptfs.conf" ]] || gocryptfs -init -passfile "${pf}" "${cipher}" \
        > "${SIB}/gocryptfs_init_${n}.txt" 2>&1
    gocryptfs-xray -dumpmasterkey "${cipher}/gocryptfs.conf" < "${pf}" > "${SIB}/xray_${n}.txt" 2>&1
    mk="$(grep -oE '^[0-9a-f]{64}$' "${SIB}/xray_${n}.txt" | head -1)"
    [[ -n "${mk}" ]] || { echo "could not recover the ${id} master key"; return 1; }
    mountpoint -q "${plain}" || setsid -w gocryptfs -passfile "${pf}" "${cipher}" "${plain}" \
        </dev/null >>"${STATE}/daemons.log" 2>&1
    printf 'memdiver sibling %s\n' "${id}" > "${plain}/gt_${id}.txt"
    sync -f "${plain}/gt_${id}.txt"
    pid="$(pgrep -d, -f -- "${cipher} ${plain}\$" || true)"
    [[ "${pid}" =~ ^[0-9]+$ ]] || { echo "${id}: expected one daemon pid, got '${pid}'"; return 1; }
    cp "${cipher}/gocryptfs.conf" "${ART}/sib_gocryptfs_${n}.conf"
    python3 -c 'import json,sys; a=sys.argv; flags=json.load(open(a[6])).get("FeatureFlags", [])
cipher="xchacha20-poly1305" if "XChaCha20Poly1305" in flags else "aes-siv" if "AESSIV" in flags else "aes-256-gcm"
json.dump({"group": "gocryptfs", "conn_id": a[1], "mountpoint": a[2], "cipher_dir": a[3],
    "password": open(a[4]).read().strip(), "master_key_hex": a[5], "cipher": cipher,
    "feature_flags": flags, "daemon_pid": int(a[7])}, open(a[8], "w"))' \
        "${id}" "${plain}" "${cipher}" "${pf}" "${mk}" "${cipher}/gocryptfs.conf" "${pid}" \
        "${SIB}/mount_${id}.json"
    echo "{\"group\": \"gocryptfs\", \"expected_shape\": \"independent\"}" > "${SIB}/group_gocryptfs.json"
}

item_siblings() {
    mkdir -p "${SIB}"
    rm -f "${SIB}"/group_*.json "${SIB}"/mount_*.json
    if (( INSTALL )); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            python3-paramiko dropbear-bin openssh-server gocryptfs iproute2 >/dev/null
    fi
    ensure_gtuser
    sibling_dropbear
    sibling_openssh
    local n
    for n in $(seq 1 "${SIB_GOCRYPTFS_MOUNTS}"); do sibling_gocryptfs_mount "${n}"; done
    gt sibling-plan "${SIB}" "${SIB}/plan.json"
    python3 "${HERE}/sibling_frames.py" discover "${SIB}/plan.json"
}

# Run last, right before the dump: identity, liveness, smaps_rollup and PFN frames
# of every member's secrets, folded into siblings[] (+ keys[]).
item_siblings_frames() {
    [[ -s "${SIB}/plan.json" ]] || { echo "no sibling plan (item siblings failed?)"; return 1; }
    python3 "${HERE}/sibling_frames.py" collect "${SIB}/plan.json" "${SIB}/collected.json"
    cp "${SIB}/plan.json" "${ART}/siblings_plan.json"
    cp "${SIB}/collected.json" "${ART}/siblings_collected.json"
    gt siblings "${FRAGS}" "${SIB}/plan.json" "${SIB}/collected.json"
}

# --------------------------------------------------------------------------
# Item 12 (opt-in, --lineage-cases): fork-lineage edge cases (capture v2c).
# ppid and ASLR layout point the wrong way on purpose; only exe_file /
# anon_vma root / AT_RANDOM tell forked from independent. See lineage/lineage_gt.py.
# --------------------------------------------------------------------------

LINEAGE_DIR="${STATE}/lineage"

item_lineage() {
    local bin="${LINEAGE_DIR}/lineage_idle" src="${HERE}/lineage/lineage_idle.c"
    mkdir -p "${LINEAGE_DIR}"
    if ! command -v gcc >/dev/null && (( INSTALL )); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            gcc libc6-dev >/dev/null
    fi
    [[ -x "${bin}" && "${bin}" -nt "${src}" ]] || gcc -O0 -g -o "${bin}" "${src}"
    python3 "${HERE}/lineage/lineage_gt.py" start "${bin}" "${LINEAGE_DIR}"
}

# Run last, right before the dump, like siblings_frames.
item_lineage_collect() {
    python3 "${HERE}/lineage/lineage_gt.py" collect "${LINEAGE_DIR}" "${LINEAGE_DIR}/collected.json"
    cp "${LINEAGE_DIR}/collected.json" "${ART}/lineage_collected.json"
    gt lineage "${FRAGS}" "${LINEAGE_DIR}/collected.json"
}

# --------------------------------------------------------------------------
# Item 13 (opt-in, --patched-code): code-patch cases (capture v2d). One binary,
# three processes: inline hook, ptrace int3 (tracer attached), control. See
# patched_code/patched_code_gt.py.
# --------------------------------------------------------------------------

PATCHED_DIR="${STATE}/patched_code"

item_patched_code() {
    local src="${HERE}/patched_code" bin="${PATCHED_DIR}/patch_target"
    local tracer="${PATCHED_DIR}/patch_tracer"
    mkdir -p "${PATCHED_DIR}"
    if ! command -v gcc >/dev/null && (( INSTALL )); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            gcc libc6-dev >/dev/null
    fi
    [[ -x "${bin}" && "${bin}" -nt "${src}/patch_target.c" ]] || \
        gcc -O0 -g -o "${bin}" "${src}/patch_target.c"
    [[ -x "${tracer}" && "${tracer}" -nt "${src}/patch_tracer.c" ]] || \
        gcc -O0 -g -o "${tracer}" "${src}/patch_tracer.c"
    python3 "${src}/patched_code_gt.py" start "${bin}" "${tracer}" "${PATCHED_DIR}"
}

# Run last, right before the dump, like lineage_collect.
item_patched_code_collect() {
    python3 "${HERE}/patched_code/patched_code_gt.py" collect "${PATCHED_DIR}" \
        "${PATCHED_DIR}/collected.json"
    cp "${PATCHED_DIR}/collected.json" "${ART}/patched_code_collected.json"
    gt patched-code "${FRAGS}" "${PATCHED_DIR}/collected.json"
}

# --------------------------------------------------------------------------
# Item 9: struct layouts + kernel identity
# --------------------------------------------------------------------------

WG_STRUCTS="wg_device wg_peer noise_handshake noise_keypair noise_static_identity
    noise_keypairs noise_symmetric_key cookie_checker cookie index_hashtable_entry
    allowedips_node"
DM_CORE_STRUCTS="mapped_device dm_table dm_target dm_dev hash_cell"
VMLINUX_STRUCTS="fscrypt_master_key ecryptfs_crypt_stat ecryptfs_auth_tok"

pahole_struct() {   # STRUCT BTF_NAME
    local out="${ART}/pahole_${1}.txt" src="/sys/kernel/btf/$2"
    if [[ "$2" == vmlinux ]]; then
        pahole -C "$1" "${src}" > "${out}" 2>&1
    else
        pahole --btf_base /sys/kernel/btf/vmlinux -C "$1" "${src}" > "${out}" 2>&1
    fi
    grep -q "^struct $1 {" "${out}" || { gt gap "${FRAGS}" "btf:$1" "pahole found no struct $1 in ${src}"; return 0; }
    gt btf "${FRAGS}" "btf:$2" "${out}"
}

# Kernel identity + paging depth (part of item 9; alone in --wireguard-go-only).
item_kernel_identity() {
    uname -a > "${ART}/uname_a.txt"
    cat /proc/cmdline > "${ART}/proc_cmdline.txt"
    lsmod > "${ART}/lsmod.txt"
    python3 "${HERE}/paging_probe.py" > "${ART}/paging.json"
    grep -E '^[[:xdigit:]]+ . (__pgtable_l5_enabled|pgdir_shift|ptrs_per_p4d|page_offset_base)$' \
        /proc/kallsyms > "${ART}/kallsyms_paging.txt" 2>/dev/null || true
    gt kernel "${FRAGS}" paging "$(cat "${ART}/paging.json")"
}

item_btf() {
    item_kernel_identity
    local mod s dm_core=vmlinux
    for mod in dm_crypt dm_mod wireguard; do
        [[ -r "/sys/kernel/btf/${mod}" ]] && cp "/sys/kernel/btf/${mod}" "${ART}/btf_${mod}.bin"
    done
    # dm core lives in dm_mod when device-mapper is a module, else in vmlinux.
    [[ -r /sys/kernel/btf/dm_mod ]] && dm_core=dm_mod
    command -v pahole >/dev/null || { gt gap "${FRAGS}" btf "pahole (dwarves) not installed"; return 0; }
    for s in ${WG_STRUCTS}; do pahole_struct "${s}" wireguard; done
    pahole_struct crypt_config dm_crypt
    for s in ${DM_CORE_STRUCTS}; do pahole_struct "${s}" "${dm_core}"; done
    for s in ${VMLINUX_STRUCTS}; do pahole_struct "${s}" vmlinux; done
}

# --------------------------------------------------------------------------
# Item 10: global ground truth + sidecar
# --------------------------------------------------------------------------

global_ground_truth() {
    dmsetup table --showkeys > "${ART}/dmsetup_table_showkeys.txt" 2>&1 || true
    { echo '== keyctl show @u'; keyctl show @u; echo '== keyctl show @s'; keyctl show @s; } \
        > "${ART}/keyctl_show.txt" 2>&1 || true
    cat /proc/keys > "${ART}/proc_keys.txt" 2>&1 || true
    losetup -a > "${ART}/losetup.txt" 2>&1 || true
    grep -E 'gt_|ecryptfs|gocryptfs' /proc/mounts > "${ART}/mounts.txt" || true
    ps -efww > "${ART}/ps_at_stage.txt"
}

finalize() {
    gt finalize "${FRAGS}" "${OUT}/secrets.json" "$(uname -m)"
    tar -czf "${OUT}/secrets.tar.gz" -C "${OUT}" artefacts stage.log
    chmod 644 "${OUT}/secrets.json" "${OUT}/secrets.tar.gz"
    log "wrote ${OUT}/secrets.json and ${OUT}/secrets.tar.gz"
    log "gaps: $(python3 -c 'import json,sys; print([g["item"] for g in json.load(open(sys.argv[1]))["gaps"]])' "${OUT}/secrets.json")"
}

# --wireguard-go-only (capture v2g): item 17 alone. No load_modules, so the
# kernel WireGuard module stays unloaded (recorded); no other item runs, so
# no --skip gaps either.
main_wireguard_go_only() {
    run_item packages install_packages_wggo
    run_item wireguard_go item_wireguard_go_start
    run_item btf item_kernel_identity
    run_item wireguard_go item_wireguard_go_finish
    global_ground_truth
    finalize
}

main() {
    log "start: out=${OUT} state=${STATE} kernel=$(uname -r) arch=$(uname -m)"
    if (( WGGO_ONLY )); then main_wireguard_go_only; return 0; fi
    run_item packages install_packages
    load_modules
    # Possess root's user keyring (link @u into this session keyring): its keys
    # grant search/read to the possessor only, so without this the LUKS2 VK
    # and fscrypt legacy key lookups below fail even as root.
    keyctl link @u @s >/dev/null 2>&1 || log "keyctl link @u @s failed"
    if (( TRAFFIC )); then run_item traffic item_traffic_lo; fi
    run_item wireguard item_wireguard_start
    if (( WG_LONE )); then run_item wg_lone_host item_wg_lone_host_start; fi
    if (( WGGO )); then run_item wireguard_go item_wireguard_go_start; fi
    run_item luks2 item_luks2
    run_item luks1 item_luks1
    run_item veracrypt item_veracrypt
    if (( DM_AES192 )); then run_item luks2_x192 item_luks2_x192; fi
    if (( DM_AES192 )); then run_item plain_x192 item_plain_x192; fi
    if (( DM_CIPHERS )); then run_item luks2_serpent item_luks2_serpent; fi
    if (( DM_CIPHERS )); then run_item luks2_twofish item_luks2_twofish; fi
    if (( DM_CIPHERS )); then run_item plain_serpent_cbc item_plain_serpent_cbc; fi
    if (( DM_CIPHERS )); then run_item vc_cascade item_vc_cascade; fi
    run_item fscrypt item_fscrypt
    run_item ecryptfs item_ecryptfs
    run_item gocryptfs item_gocryptfs
    run_item ssh item_ssh
    run_item ssh_tier_a item_ssh_tier_a
    if (( SIBLINGS )); then run_item siblings item_siblings; fi
    if (( LINEAGE )); then run_item lineage item_lineage; fi
    if (( PATCHED_CODE )); then run_item patched_code item_patched_code; fi
    run_item btf item_btf
    if (( WG_LONE )); then run_item wg_lone_host item_wg_lone_host_mark; fi
    if (( WGGO )); then run_item wireguard_go item_wireguard_go_finish; fi
    run_item wireguard item_wireguard_finish
    if (( WG_LONE )); then run_item wg_lone_host item_wg_lone_host_finish; fi
    global_ground_truth
    if (( SIBLINGS )); then run_item siblings_frames item_siblings_frames; fi
    if (( LINEAGE )); then run_item lineage_collect item_lineage_collect; fi
    if (( PATCHED_CODE )); then run_item patched_code_collect item_patched_code_collect; fi
    finalize
}

main
