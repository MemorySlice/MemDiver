--[[
ssh_session_keys.lua -- decrypt SSH sessions in Wireshark/tshark from the
SESSION KEYS that MemDiver's memdiver.ssh Volatility plugin recovers from memory.

Part of MemDiver (memdiver.core.decryption_helper.ssh_decrypt);
`memdiver ssh lua-path` prints
the installed path of this file. See tools/ssh/README.md.

Why: Wireshark's own SSH dissector decrypts only from the shared secret K
(key log "<cookie> SHARED_SECRET <K>"). OpenSSH and Dropbear wipe K right
after the key exchange, so for those sessions memory holds only the derived
per-direction session keys -- which Wireshark's key log cannot take. This
post-dissector takes them directly.

Key file (written by `memdiver ssh keyfile`, mode 0600), one line per
direction per connection:

  # memdiver-ssh-session-keys v1
  <client ip:port> <server ip:port> <c2s|s2c> <cipher> cookie=<32 hex> mac=<name|-> key=<hex> [header_key=<64 hex>|iv=<32 hex>] pids=<...>

  cookie      client SSH_MSG_KEXINIT cookie; a line is matched to a TCP
              connection by this cookie first, then by the endpoint pair
  key         aesNNN-ctr: the AES key;  chacha20-poly1305@openssh.com: K_2,
              the payload ("main") key = bytes 0..31 of the 64-byte key
  header_key  chacha20-poly1305@openssh.com: K_1, the length key = bytes 32..63
  iv          aesNNN-ctr: the initial 128-bit CTR counter

What it does
  * Reassembles each TCP direction itself (by absolute sequence number,
    retransmissions/overlaps dropped, out-of-order segments buffered), so it
    works on any port and does not depend on Wireshark's SSH dissector.
  * Reads the identification line and the cleartext binary packets, parses
    both KEXINITs (cookie, cipher, MAC, strict-KEX negotiation as RFC 4253
    7.1), counts sequence numbers from the first packet of each direction,
    switches to decryption after that direction's NEWKEYS (strict KEX
    kex-strict-*-v00@openssh.com resets the sequence number to 0).
  * Decrypts with GcryptCipher:
      aes128/192/256-ctr: one CTR stream per direction (MAC-then-encrypt and
        -etm@openssh.com MACs; the MAC bytes are skipped)
      chacha20-poly1305@openssh.com: length with K_1, payload with K_2, ChaCha20
        IV = 64-bit LE block counter || 64-bit BE sequence number (counter 0
        for the length, 1 for the payload). libgcrypt accepts this 16-byte
        IV directly (setiv with 16 bytes = full counter||nonce block), so no
        workaround is needed (verified against Python cryptography).
      Trap: GcryptCipher:setctr(ctr) WITHOUT the length argument silently
        installs an all-zero counter; always call setctr(ctr, 16).
  * Shows per decrypted SSH packet: sequence number, packet length, padding,
    message type name and decoded fields for common messages, on a separate
    "Decrypted SSH" data tab. MAC / Poly1305 tags are NOT checked (Wireshark
    Lua has no GcryptMac); the tree says "MAC not checked". Decryption of a
    direction stops at a rekey (encrypted KEXINIT/NEWKEYS: new keys) or at a
    packet length that does not parse.

Filterable fields: sshdec.msg_type, sshdec.data, sshdec.payload, sshdec.seq,
  sshdec.direction, sshdec.stream, sshdec.channel, sshdec.user,
  sshdec.method, sshdec.service, sshdec.request, sshdec.command, sshdec.cipher

Preferences (Edit > Preferences > Protocols > SSHDEC, or -o on tshark):
  sshdec.keyfile         path of the key file (fallback: $MEMDIVER_SSH_KEYFILE)
  sshdec.show_passwords  show USERAUTH passwords in the tree (default: off;
                         the raw sshdec.payload field still holds the bytes)

Usage (exact commands; replace the paths)
  1) keys from memory:
       vol -p <memdiver>/vol3plugins -s <symbols> -f <image.lime> -o <outdir> \
           memdiver.ssh.SSHKeys --export json --export-unverified
  2) key file:
       memdiver ssh keyfile <outdir>/ssh_keys.json ssh_lo.pcap \
           --out ssh_session_keys.txt
  3) tshark:
       tshark -X lua_script:"$(memdiver ssh lua-path)" \
           -o sshdec.keyfile:ssh_session_keys.txt -r ssh_lo.pcap -Y sshdec \
           -T fields -e frame.number -e tcp.stream -e sshdec.direction \
           -e sshdec.seq -e sshdec.msg_type -e sshdec.summary
     detail view of one frame:   ... -Y 'frame.number==42' -O sshdec -V
  4) Wireshark GUI:
       wireshark -X lua_script:"$(memdiver ssh lua-path)" \
           -o sshdec.keyfile:ssh_session_keys.txt -r ssh_lo.pcap
     (or copy the .lua into the personal plugins folder and set the key file
      under Preferences > Protocols > SSHDEC). Display filter: sshdec
]]

local sshdec = Proto("sshdec", "SSH decrypted with memory session keys (MemDiver)")

-- ---------------------------------------------------------------------------
-- Fields
-- ---------------------------------------------------------------------------

local MSG_NAMES = {
  [1] = "DISCONNECT", [2] = "IGNORE", [3] = "UNIMPLEMENTED", [4] = "DEBUG",
  [5] = "SERVICE_REQUEST", [6] = "SERVICE_ACCEPT", [7] = "EXT_INFO", [8] = "NEWCOMPRESS",
  [20] = "KEXINIT", [21] = "NEWKEYS",
  [50] = "USERAUTH_REQUEST", [51] = "USERAUTH_FAILURE", [52] = "USERAUTH_SUCCESS",
  [53] = "USERAUTH_BANNER", [60] = "USERAUTH_60", [61] = "USERAUTH_INFO_RESPONSE",
  [80] = "GLOBAL_REQUEST", [81] = "REQUEST_SUCCESS", [82] = "REQUEST_FAILURE",
  [90] = "CHANNEL_OPEN", [91] = "CHANNEL_OPEN_CONFIRMATION", [92] = "CHANNEL_OPEN_FAILURE",
  [93] = "CHANNEL_WINDOW_ADJUST", [94] = "CHANNEL_DATA", [95] = "CHANNEL_EXTENDED_DATA",
  [96] = "CHANNEL_EOF", [97] = "CHANNEL_CLOSE", [98] = "CHANNEL_REQUEST",
  [99] = "CHANNEL_SUCCESS", [100] = "CHANNEL_FAILURE",
  [192] = "PING@openssh.com", [193] = "PONG@openssh.com",
}
local USERAUTH_60_NAMES = { publickey = "USERAUTH_PK_OK", password = "USERAUTH_PASSWD_CHANGEREQ",
                            ["keyboard-interactive"] = "USERAUTH_INFO_REQUEST" }

local F = {
  stream = ProtoField.uint32("sshdec.stream", "TCP stream"),
  direction = ProtoField.string("sshdec.direction", "Direction"),
  cipher = ProtoField.string("sshdec.cipher", "Cipher"),
  seq = ProtoField.uint32("sshdec.seq", "Sequence number"),
  packet_length = ProtoField.uint32("sshdec.packet_length", "Packet length"),
  padding_length = ProtoField.uint8("sshdec.padding_length", "Padding length"),
  msg_type = ProtoField.uint8("sshdec.msg_type", "Message type", base.DEC, MSG_NAMES),
  msg_name = ProtoField.string("sshdec.msg_name", "Message name"),
  payload = ProtoField.bytes("sshdec.payload", "Payload (plaintext)"),
  padding = ProtoField.bytes("sshdec.padding", "Padding"),
  mac = ProtoField.string("sshdec.mac_status", "MAC"),
  summary = ProtoField.string("sshdec.summary", "Summary"),
  service = ProtoField.string("sshdec.service", "Service"),
  user = ProtoField.string("sshdec.user", "User name"),
  method = ProtoField.string("sshdec.method", "Method"),
  secret = ProtoField.string("sshdec.secret", "Secret"),
  key_algorithm = ProtoField.string("sshdec.key_algorithm", "Public key algorithm"),
  channel = ProtoField.uint32("sshdec.channel", "Recipient channel"),
  sender_channel = ProtoField.uint32("sshdec.sender_channel", "Sender channel"),
  window = ProtoField.uint32("sshdec.window", "Window size / adjust"),
  max_packet = ProtoField.uint32("sshdec.max_packet", "Maximum packet size"),
  channel_type = ProtoField.string("sshdec.channel_type", "Channel type"),
  request = ProtoField.string("sshdec.request", "Request type"),
  want_reply = ProtoField.bool("sshdec.want_reply", "Want reply"),
  command = ProtoField.string("sshdec.command", "Command / subsystem"),
  exit_status = ProtoField.uint32("sshdec.exit_status", "Exit status"),
  data_type = ProtoField.uint32("sshdec.data_type", "Extended data type"),
  data = ProtoField.bytes("sshdec.data", "Data"),
  data_text = ProtoField.string("sshdec.data_text", "Data (text)"),
  text = ProtoField.string("sshdec.text", "Text"),
  reason = ProtoField.uint32("sshdec.reason", "Reason code"),
  names = ProtoField.string("sshdec.names", "Names"),
  note = ProtoField.string("sshdec.note", "Note"),
}
local field_list = {}
for _, field in pairs(F) do field_list[#field_list + 1] = field end
sshdec.fields = field_list

sshdec.prefs.keyfile = Pref.string("Session key file", "",
  "Key file from memdiver ssh keyfile (fallback: environment variable MEMDIVER_SSH_KEYFILE)")
sshdec.prefs.show_passwords = Pref.bool("Show passwords", false,
  "Show USERAUTH passwords in the tree (the raw payload field always holds the bytes)")

-- Fields read from the dissection of TCP/IP below us (also primed by the tap at the end)
local PRIMED_FIELDS = { "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.seq_raw", "tcp.hdr_len",
                        "tcp.len", "tcp.flags.syn", "tcp.flags.ack", "ip.src", "ip.dst",
                        "ipv6.src", "ipv6.dst" }
local FIELD = {}
for _, name in ipairs(PRIMED_FIELDS) do FIELD[name] = Field.new(name) end

local MAX_PACKET_LENGTH = 256 * 1024
local MSG_KEXINIT, MSG_NEWKEYS = 20, 21
local CHACHA = "chacha20-poly1305@openssh.com"
local AES_CTR = { ["aes128-ctr"] = GCRY_CIPHER_AES, ["aes192-ctr"] = GCRY_CIPHER_AES192,
                  ["aes256-ctr"] = GCRY_CIPHER_AES256 }
local MAC_INFO = { -- name -> tag length, encrypt-then-MAC
  ["hmac-sha2-256"] = { 32, false }, ["hmac-sha2-512"] = { 64, false }, ["hmac-sha1"] = { 20, false },
  ["hmac-sha2-256-etm@openssh.com"] = { 32, true }, ["hmac-sha2-512-etm@openssh.com"] = { 64, true },
  ["hmac-sha1-etm@openssh.com"] = { 20, true },
}

-- ---------------------------------------------------------------------------
-- Byte helpers (Lua strings <-> ByteArray)
-- ---------------------------------------------------------------------------

local function u32(s, i) return (string.unpack(">I4", s, i or 1)) end
local function to_ba(s) return ByteArray.new(s, true) end
local function from_hex(h) return to_ba((h:gsub("..", function(x) return string.char(tonumber(x, 16)) end))) end
local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end

local function open_chacha20(key_hex)
  local cipher = GcryptCipher.open(GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, 0)
  cipher:setkey(from_hex(key_hex))
  return cipher
end

-- One handle per key, reused: setiv restarts the ChaCha20 stream at (counter, seq)
local function chacha20(cipher, counter, seq, data)
  cipher:setiv(to_ba(string.pack("<I8", counter) .. string.pack(">I8", seq)))
  return cipher:decrypt(nil, to_ba(data)):raw()
end

-- ---------------------------------------------------------------------------
-- Key file
-- ---------------------------------------------------------------------------

local keys_by_cookie, keys_by_tuple, keyfile_status = {}, {}, "no key file loaded"

local function load_keyfile()
  keys_by_cookie, keys_by_tuple = {}, {}
  local path = sshdec.prefs.keyfile
  if path == nil or path == "" then path = os.getenv("MEMDIVER_SSH_KEYFILE") or "" end
  if path == "" then keyfile_status = "no key file set (preference sshdec.keyfile)"; return end
  local handle = io.open(path, "r")
  if not handle then keyfile_status = "cannot open key file " .. path; return end
  local count = 0
  for line in handle:lines() do
    if not line:match("^%s*#") and line:match("%S") then
      local client, server, direction, cipher, rest = line:match("^(%S+)%s+(%S+)%s+(%S+)%s+(%S+)%s*(.*)$")
      if client then
        local entry = { client = client, server = server, direction = direction, cipher = cipher }
        for name, value in rest:gmatch("(%S+)=(%S+)") do entry[name] = value end
        keys_by_tuple[client .. " " .. server .. " " .. direction] = entry
        if entry.cookie and entry.cookie ~= "-" then
          keys_by_cookie[entry.cookie:lower() .. " " .. direction] = entry
        end
        count = count + 1
      end
    end
  end
  handle:close()
  keyfile_status = string.format("%d key lines from %s", count, path:match("[^/\\]+$") or path)
end

-- ---------------------------------------------------------------------------
-- SSH wire reader (RFC 4251 section 5) with offsets for tree ranges
-- ---------------------------------------------------------------------------

local Reader = {}
Reader.__index = Reader
function Reader.new(data, pos) return setmetatable({ data = data, pos = pos or 1 }, Reader) end
function Reader:take(n)
  if n < 0 or self.pos + n - 1 > #self.data then error("short read") end
  local start = self.pos
  self.pos = self.pos + n
  return self.data:sub(start, start + n - 1), start
end
function Reader:byte() local b, at = self:take(1); return b:byte(), at end
function Reader:u32() local b, at = self:take(4); return u32(b), at end
function Reader:string()
  local length, at = self:u32()
  local value = self:take(length)
  return value, at, 4 + length
end

local function negotiate(client, server, list)
  for algorithm in client[list]:gmatch("[^,]+") do
    for offered in server[list]:gmatch("[^,]+") do
      if offered == algorithm then return algorithm end
    end
  end
  return nil
end

local function parse_kexinit(payload)
  local reader = Reader.new(payload, 2)
  local cookie = reader:take(16)
  local lists = {}
  for _, name in ipairs({ "kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c" }) do
    lists[name] = reader:string()
  end
  lists.cookie = hex(cookie)
  return lists
end

-- ---------------------------------------------------------------------------
-- Per-connection state, built on the first pass; per-frame results for the tree
-- ---------------------------------------------------------------------------

local connections, frame_results = {}, {}
local last_processed_frame = 0 -- frames feed the reassembly once, in capture order

local function push(frame, record)
  local list = frame_results[frame] or {}
  list[#list + 1] = record
  frame_results[frame] = list
end

local function note(frame, text) push(frame, { kind = "note", text = text }) end

-- Stop decrypting a direction; the note is prefixed with the direction name
local function stop(dir, frame, fmt, ...)
  dir.phase = "stopped"
  note(frame, dir.name .. ": " .. string.format(fmt, ...))
end

local function new_direction(name)
  return { name = name, buf = "", pos = 1, next_seq = nil, pending = {}, phase = "version",
           seq = 0, clear_packets = 0 }
end

local function endpoint(address, port)
  address = tostring(address)
  if address:find(":") then return "[" .. address .. "]:" .. port end
  return address .. ":" .. port
end

local function lookup_key(conn, dir)
  local client_kex = conn.dirs.c2s.kexinit
  if client_kex then
    local entry = keys_by_cookie[client_kex.cookie .. " " .. dir.name]
    if entry then return entry, "client KEXINIT cookie" end
  end
  local entry = keys_by_tuple[conn.client .. " " .. conn.server .. " " .. dir.name]
  if entry then return entry, "endpoint pair" end
  return nil
end

-- Install the decryption state for the negotiated cipher; false if unsupported or incomplete
local function install_keys(dir, entry, cipher, mac)
  if cipher == CHACHA and entry.key and entry.header_key then
    dir.main_cipher, dir.header_cipher = open_chacha20(entry.key), open_chacha20(entry.header_key)
    dir.mac_length, dir.etm = 16, false
  elseif AES_CTR[cipher] and entry.key and entry.iv and MAC_INFO[mac] then
    dir.ctr = GcryptCipher.open(AES_CTR[cipher], GCRY_CIPHER_MODE_CTR, 0)
    dir.ctr:setkey(from_hex(entry.key))
    dir.ctr:setctr(from_hex(entry.iv), 16) -- the length argument is required: without it wslua sets a zero counter
    dir.mac_length, dir.etm = MAC_INFO[mac][1], MAC_INFO[mac][2]
  else
    return false
  end
  return true
end

local function start_decryption(conn, dir, frame)
  local client, server = conn.dirs.c2s.kexinit, conn.dirs.s2c.kexinit
  if not (client and server) then
    stop(dir, frame, "NEWKEYS without both KEXINITs; cannot decrypt"); return
  end
  local cipher = negotiate(client, server, "enc_" .. dir.name)
  local mac = negotiate(client, server, "mac_" .. dir.name)
  local strict = client.kex:find("kex-strict-c-v00@openssh.com", 1, true)
                 and server.kex:find("kex-strict-s-v00@openssh.com", 1, true)
  dir.seq = strict and 0 or dir.clear_packets
  local entry, matched_by = lookup_key(conn, dir)
  if not entry then
    stop(dir, frame, "encrypted (%s), no key line in the key file", tostring(cipher)); return
  end
  if entry.cipher ~= cipher then
    note(frame, string.format("%s: key file says %s, KEXINIT negotiated %s; using the negotiated cipher",
                              dir.name, entry.cipher, tostring(cipher)))
  end
  dir.cipher, dir.mac = cipher, mac
  if not install_keys(dir, entry, cipher, mac) then
    stop(dir, frame, "cipher %s / MAC %s not supported or key line incomplete", tostring(cipher), tostring(mac))
    return
  end
  dir.phase = "encrypted"
  note(frame, string.format("%s: NEWKEYS -> %s, key line matched by %s, first seq %d%s", dir.name, cipher,
                            matched_by, dir.seq, strict and " (strict KEX)" or ""))
end

-- Decrypt one binary packet header; returns the packet length or nil (need more / bad)
local function encrypted_length(dir, available)
  if dir.pending_length then return dir.pending_length end
  local data, pos = dir.buf, dir.pos
  local length
  if dir.cipher == CHACHA then
    if available < 4 then return nil end
    length = u32(chacha20(dir.header_cipher, 0, dir.seq, data:sub(pos, pos + 3)))
  elseif dir.etm then
    if available < 4 then return nil end
    length = u32(data, pos)
  else
    if available < 16 then return nil end
    dir.head = dir.ctr:decrypt(nil, to_ba(data:sub(pos, pos + 15))):raw()
    length = u32(dir.head)
  end
  if length < 5 or length > MAX_PACKET_LENGTH then return false end
  dir.pending_length = length
  return length
end

local function encrypted_body(dir, length)
  local data, pos = dir.buf, dir.pos
  if dir.cipher == CHACHA then
    return chacha20(dir.main_cipher, 1, dir.seq, data:sub(pos + 4, pos + 3 + length))
  elseif dir.etm then
    return dir.ctr:decrypt(nil, to_ba(data:sub(pos + 4, pos + 3 + length))):raw()
  end
  local rest = data:sub(pos + 16, pos + 3 + length)
  return dir.head:sub(5) .. (#rest > 0 and dir.ctr:decrypt(nil, to_ba(rest)):raw() or "")
end

local function record_packet(conn, dir, frame, length, body)
  local padding = body:byte(1)
  local payload = body:sub(2, #body - padding)
  local msg = payload:byte(1) or -1
  local name = MSG_NAMES[msg] or ("MSG_" .. msg)
  if msg == 60 then name = USERAUTH_60_NAMES[conn.auth_method or ""] or name end
  if msg == 50 then -- remember the auth method for naming message 60
    local ok, method = pcall(function()
      local r = Reader.new(payload, 2); r:string(); r:string(); return (r:string())
    end)
    if ok then conn.auth_method = method:match("^publickey") and "publickey" or method end
  end
  push(frame, { kind = "packet", stream = conn.stream, direction = dir.name, cipher = dir.cipher,
                seq = dir.seq, length = length, plain = string.pack(">I4", length) .. body,
                msg = msg, name = name })
  return msg
end

local function process_encrypted(conn, dir, frame)
  while dir.phase == "encrypted" do
    local available = #dir.buf - dir.pos + 1
    local length = encrypted_length(dir, available)
    if length == false then
      stop(dir, frame, "seq %d does not decrypt to a sane packet length; stopped (wrong key?)", dir.seq)
      return
    end
    if length == nil or available < 4 + length + dir.mac_length then return end
    local body = encrypted_body(dir, length)
    dir.pending_length, dir.head = nil, nil
    dir.pos = dir.pos + 4 + length + dir.mac_length
    local msg = record_packet(conn, dir, frame, length, body)
    dir.seq = (dir.seq + 1) % 4294967296
    if msg == MSG_KEXINIT or msg == MSG_NEWKEYS then
      stop(dir, frame, "rekey; the next keys are not in this key file")
    end
  end
end

local function process_clear(conn, dir, frame)
  if dir.phase == "version" then
    while true do
      local eol = dir.buf:find("\n", dir.pos, true)
      if not eol then return end
      local line = dir.buf:sub(dir.pos, eol):gsub("[\r\n]+$", "")
      dir.pos = eol + 1
      if line:sub(1, 4) == "SSH-" then
        dir.version, dir.phase = line, "clear"
        note(frame, dir.name .. ": identification " .. line)
        break
      end
    end
  end
  while dir.phase == "clear" and #dir.buf - dir.pos + 1 >= 5 do
    local length = u32(dir.buf, dir.pos)
    if length < 5 or length > MAX_PACKET_LENGTH then
      stop(dir, frame, "cleartext packet length out of range"); return
    end
    if #dir.buf - dir.pos + 1 < 4 + length then return end
    local padding = dir.buf:byte(dir.pos + 4)
    local payload = dir.buf:sub(dir.pos + 5, dir.pos + 3 + length - padding)
    dir.pos = dir.pos + 4 + length
    dir.clear_packets = dir.clear_packets + 1
    local msg = payload:byte(1)
    if msg == MSG_KEXINIT and not dir.kexinit then
      local ok, lists = pcall(parse_kexinit, payload)
      if ok then dir.kexinit = lists; note(frame, dir.name .. ": KEXINIT cookie " .. lists.cookie) end
    elseif msg == MSG_NEWKEYS then
      start_decryption(conn, dir, frame)
    end
  end
end

-- TCP reassembly by absolute sequence number
local SEQ_MOD, SEQ_HALF = 4294967296, 2147483648

-- Signed distance from next_seq to seq (negative: seq starts before what we already have)
local function seq_offset(dir, seq)
  local offset = (seq - dir.next_seq) % SEQ_MOD
  if offset >= SEQ_HALF then return offset - SEQ_MOD end
  return offset
end

-- Cut the bytes before next_seq off a segment; nil if nothing new remains
local function trim_to_next(payload, offset)
  if offset >= 0 then return payload end
  if -offset >= #payload then return nil end
  return payload:sub(1 - offset)
end

-- Remove and return the queued bytes that continue at next_seq; drop segments wholly behind it
local function take_pending(dir)
  local found
  for start, payload in pairs(dir.pending) do
    local offset = seq_offset(dir, start)
    if offset <= 0 then
      dir.pending[start] = nil
      local tail = trim_to_next(payload, offset)
      if tail and (not found or #tail > #found) then found = tail end
    end
  end
  return found
end

local function queue_segment(dir, seq, payload)
  local key = seq % SEQ_MOD
  local queued = dir.pending[key]
  if not queued or #payload > #queued then dir.pending[key] = payload end
end

local function add_segment(dir, seq, payload)
  if dir.next_seq == nil then dir.next_seq = seq end
  local offset = seq_offset(dir, seq)
  if offset > 0 then queue_segment(dir, seq, payload); return end
  payload = trim_to_next(payload, offset) -- (partly) before what we have: keep only the new tail
  if not payload then return end
  -- Drop the consumed prefix while appending, so the buffer holds only unparsed bytes
  local chunks = { dir.buf:sub(dir.pos) }
  while payload do
    chunks[#chunks + 1] = payload
    dir.next_seq = (dir.next_seq + #payload) % SEQ_MOD
    payload = take_pending(dir)
  end
  dir.buf, dir.pos = table.concat(chunks), 1
end

-- A SYN without ACK names the client; with no SYN seen, the endpoint with the lower port is the server
local function assign_roles(conn, syn_only, source, destination, src_port, dst_port)
  if syn_only then
    conn.client, conn.server = source, destination
  elseif not conn.client then
    if src_port < dst_port then conn.client, conn.server = destination, source
    else conn.client, conn.server = source, destination end
  end
end

local function first_pass(tvb, pinfo)
  local stream = FIELD["tcp.stream"]().value
  local src = FIELD["ip.src"]() or FIELD["ipv6.src"]()
  local dst = FIELD["ip.dst"]() or FIELD["ipv6.dst"]()
  if not (src and dst) then return end
  local srcport = FIELD["tcp.srcport"]()
  local src_port, dst_port = srcport.value, FIELD["tcp.dstport"]().value
  local source = endpoint(src.value, src_port)
  local destination = endpoint(dst.value, dst_port)
  local conn = connections[stream]
  if not conn then
    conn = { stream = stream, dirs = { c2s = new_direction("c2s"), s2c = new_direction("s2c") } }
    connections[stream] = conn
  end
  local syn, ack = FIELD["tcp.flags.syn"](), FIELD["tcp.flags.ack"]()
  local is_syn = syn and syn.value
  assign_roles(conn, is_syn and not (ack and ack.value), source, destination, src_port, dst_port)
  if is_syn then
    conn.isn = conn.isn or {}
    conn.isn[source] = (FIELD["tcp.seq_raw"]().value + 1) % 4294967296
  end
  local tcp_len = FIELD["tcp.len"]()
  if not tcp_len or tcp_len.value == 0 then return end
  local dir = conn.dirs[source == conn.client and "c2s" or "s2c"]
  if dir.next_seq == nil and conn.isn and conn.isn[source] then dir.next_seq = conn.isn[source] end
  local payload_offset = srcport.offset + FIELD["tcp.hdr_len"]().value
  add_segment(dir, FIELD["tcp.seq_raw"]().value, tvb:raw(payload_offset, tcp_len.value))
  if dir.phase == "version" or dir.phase == "clear" then process_clear(conn, dir, pinfo.number) end
  if dir.phase == "encrypted" then process_encrypted(conn, dir, pinfo.number) end
end

-- ---------------------------------------------------------------------------
-- Message decoders (tree items on the decrypted tvb; payload starts at offset 5)
-- ---------------------------------------------------------------------------

local ESCAPES = { ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t" }

local function printable(s, limit)
  local shown = s:gsub("[%c\128-\255]", function(c)
    return ESCAPES[c] or string.format("\\x%02x", c:byte())
  end)
  limit = limit or 80
  if #shown > limit then return shown:sub(1, limit) .. "..." end
  return shown
end

local function add_string(tree, ptvb, field, reader)
  local value, at, size = reader:string()
  tree:add(field, ptvb(at - 1 + 4, size - 4), value)
  return value
end

local function add_u32(tree, ptvb, field, reader)
  local value, at = reader:u32()
  tree:add(field, ptvb(at - 1, 4), value)
  return value
end

local DECODERS = {}
local function service(tree, ptvb, r) return "service=" .. add_string(tree, ptvb, F.service, r) end
DECODERS[5], DECODERS[6] = service, service
DECODERS[1] = function(tree, ptvb, r)
  local reason = add_u32(tree, ptvb, F.reason, r)
  return string.format("reason=%d %s", reason, printable(add_string(tree, ptvb, F.text, r), 60))
end
DECODERS[2] = function(tree, ptvb, r) local value = r:string(); return #value .. " bytes" end
DECODERS[4] = function(tree, ptvb, r)
  local always = r:byte() ~= 0
  return "always_display=" .. tostring(always) .. " " .. printable(add_string(tree, ptvb, F.text, r), 60)
end
DECODERS[60] = function(tree, ptvb, r) -- only USERAUTH_PK_OK has a fixed layout worth decoding
  local ok, algorithm = pcall(add_string, tree, ptvb, F.key_algorithm, r)
  return ok and ("key=" .. algorithm) or ""
end
DECODERS[7] = function(tree, ptvb, r)
  local names = {}
  for _ = 1, math.min(r:u32(), 32) do names[#names + 1] = (r:string()); r:string() end
  tree:add(F.names, table.concat(names, ","))
  return "extensions=" .. table.concat(names, ",")
end
DECODERS[50] = function(tree, ptvb, r)
  local user = add_string(tree, ptvb, F.user, r)
  local svc = add_string(tree, ptvb, F.service, r)
  local method = add_string(tree, ptvb, F.method, r)
  local summary = string.format("user=%s service=%s method=%s", user, svc, method)
  if method == "password" then
    r:byte()
    local value, at, size = r:string()
    local shown, label = string.format("<password redacted, %d bytes>", #value), nil
    if sshdec.prefs.show_passwords then shown, label = value, "password=" .. value end
    tree:add(F.secret, ptvb(at - 1 + 4, size - 4), shown)
    summary = summary .. " " .. (label or shown)
  elseif method:match("^publickey") then
    local has_signature = r:byte() ~= 0
    local algorithm = add_string(tree, ptvb, F.key_algorithm, r)
    summary = summary .. string.format(" key=%s signature=%s", algorithm, has_signature and "yes" or "no")
  end
  return summary
end
DECODERS[51] = function(tree, ptvb, r)
  local methods = add_string(tree, ptvb, F.names, r)
  return "methods=" .. methods .. " partial=" .. tostring(r:byte() ~= 0)
end
DECODERS[53] = function(tree, ptvb, r) return printable(add_string(tree, ptvb, F.text, r), 60) end
local function add_want_reply(tree, r)
  local want = r:byte() ~= 0
  tree:add(F.want_reply, want)
  return want
end
DECODERS[80] = function(tree, ptvb, r)
  local request = add_string(tree, ptvb, F.request, r)
  local want = add_want_reply(tree, r)
  return request .. " want_reply=" .. tostring(want)
end
-- sender channel, initial window and maximum packet size shared by CHANNEL_OPEN(_CONFIRMATION)
local function open_fields(tree, ptvb, r)
  local sender = add_u32(tree, ptvb, F.sender_channel, r)
  local window = add_u32(tree, ptvb, F.window, r)
  local max_packet = add_u32(tree, ptvb, F.max_packet, r)
  return string.format("sender=%d window=%d max_packet=%d", sender, window, max_packet)
end
DECODERS[90] = function(tree, ptvb, r)
  local kind = add_string(tree, ptvb, F.channel_type, r)
  return string.format("type=%s %s", kind, open_fields(tree, ptvb, r))
end
DECODERS[91] = function(tree, ptvb, r)
  local channel = add_u32(tree, ptvb, F.channel, r)
  return string.format("ch=%d %s", channel, open_fields(tree, ptvb, r))
end
DECODERS[93] = function(tree, ptvb, r)
  local channel = add_u32(tree, ptvb, F.channel, r)
  return string.format("ch=%d +%d bytes", channel, add_u32(tree, ptvb, F.window, r))
end
local function channel_data(tree, ptvb, r, extended)
  local channel = add_u32(tree, ptvb, F.channel, r)
  local data_type = extended and add_u32(tree, ptvb, F.data_type, r) or nil
  local value, at, size = r:string()
  tree:add(F.data, ptvb(at - 1 + 4, size - 4))
  tree:add(F.data_text, ptvb(at - 1 + 4, size - 4), printable(value, 200))
  return string.format("ch=%d%s %d bytes \"%s\"", channel, data_type and (" type=" .. data_type) or "",
                       #value, printable(value, 60))
end
DECODERS[94] = function(tree, ptvb, r) return channel_data(tree, ptvb, r, false) end
DECODERS[95] = function(tree, ptvb, r) return channel_data(tree, ptvb, r, true) end
local function channel_only(tree, ptvb, r) return "ch=" .. add_u32(tree, ptvb, F.channel, r) end
DECODERS[96], DECODERS[97], DECODERS[99], DECODERS[100] = channel_only, channel_only, channel_only, channel_only
DECODERS[98] = function(tree, ptvb, r)
  local channel = add_u32(tree, ptvb, F.channel, r)
  local request = add_string(tree, ptvb, F.request, r)
  local want = add_want_reply(tree, r)
  local summary = string.format("ch=%d %s want_reply=%s", channel, request, want and "yes" or "no")
  if request == "exec" or request == "subsystem" then
    summary = summary .. " \"" .. printable(add_string(tree, ptvb, F.command, r)) .. "\""
  elseif request == "exit-status" then
    summary = summary .. " status=" .. add_u32(tree, ptvb, F.exit_status, r)
  elseif request == "pty-req" or request == "env" or request == "signal" or request == "exit-signal" then
    summary = summary .. " " .. printable(add_string(tree, ptvb, F.text, r), 40)
  end
  return summary
end

-- ---------------------------------------------------------------------------
-- Tree
-- ---------------------------------------------------------------------------

local function show_packet(tree, record)
  local ptvb = to_ba(record.plain):tvb(string.format("Decrypted SSH (stream %d %s seq %d)",
                                                     record.stream, record.direction, record.seq))
  local padding = record.plain:byte(5)
  local payload_length = record.length - 1 - padding
  local sub = tree:add(sshdec, ptvb(), string.format("SSH decrypted: %s seq %d, %s (%d)",
                                                    record.direction, record.seq, record.name, record.msg))
  sub:add(F.stream, record.stream):set_generated()
  sub:add(F.direction, record.direction):set_generated()
  sub:add(F.cipher, record.cipher):set_generated()
  sub:add(F.seq, record.seq):set_generated()
  sub:add(F.packet_length, ptvb(0, 4))
  sub:add(F.padding_length, ptvb(4, 1))
  sub:add(F.msg_type, ptvb(5, 1))
  sub:add(F.msg_name, ptvb(5, 1), record.name)
  local payload_item = sub:add(F.payload, ptvb(5, payload_length))
  local decoder, summary = DECODERS[record.msg], ""
  if record.msg == 60 and record.name ~= "USERAUTH_PK_OK" then decoder = nil end
  if decoder then
    local ok, result = pcall(decoder, payload_item, ptvb, Reader.new(record.plain:sub(1, 5 + payload_length), 7))
    summary = ok and result or "(malformed)"
  end
  sub:add(F.summary, summary):set_generated()
  if padding > 0 then sub:add(F.padding, ptvb(5 + payload_length, padding)) end
  sub:add(F.mac, "MAC not checked (Wireshark Lua has no GcryptMac)"):set_generated()
  return record.name
end

function sshdec.init()
  connections, frame_results, last_processed_frame = {}, {}, 0
  load_keyfile()
end

function sshdec.dissector(tvb, pinfo, tree)
  if not FIELD["tcp.stream"]() then return end -- not TCP, or a pass without a protocol tree (see below)
  -- Feed each frame to the reassembly exactly once, in order, on the first call
  -- that has the TCP fields (tshark: the only pass; tshark -2: the second pass;
  -- GUI: the first pass, whose tree the tap below forces).
  if pinfo.number > last_processed_frame then
    last_processed_frame = pinfo.number
    first_pass(tvb, pinfo)
  end
  local records = frame_results[pinfo.number]
  if not records then return end
  local names = {}
  local top = tree:add(sshdec, string.format("SSH decrypted with memory session keys (%s)", keyfile_status))
  for _, record in ipairs(records) do
    if record.kind == "packet" then
      names[#names + 1] = show_packet(top, record)
    else
      top:add(F.note, record.text):set_generated()
    end
  end
  if #names > 0 then
    pinfo.cols.protocol:set("SSHdec")
    pinfo.cols.info:append(" [decrypted: " .. table.concat(names, ", ") .. "]")
  end
end

register_postdissector(sshdec)

-- A pass without a protocol tree (the first pass of tshark -2; the GUI's first
-- pass unless something needs a tree) leaves the Field extractors (FIELD, built from PRIMED_FIELDS) empty
-- (register_postdissector's all_fields flag does not change that). A tap whose
-- display filter names every field they read makes the GUI build the tree, with
-- exactly those fields primed, on its first pass, so packets are reassembled in
-- capture order there. (tshark -2 runs taps only on its second pass; the
-- last_processed_frame logic then reassembles on that pass instead.) The
-- listener itself does nothing.
local tree_forcing_tap = Listener.new("frame", table.concat(PRIMED_FIELDS, " || "))
function tree_forcing_tap.packet() end
