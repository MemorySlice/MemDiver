# Packet capture adapter fixtures

The DTLS, QUIC and WireGuard fixtures are the published Wireshark 4.6.7
regression captures `dtls12-aes128ccm8-dsb.pcapng`,
`quic-with-secrets.pcapng` and `wireguard-ping-tcp-dsb.pcapng` from
[Wireshark's test captures](https://github.com/wireshark/wireshark/tree/v4.6.7/test/captures).
The integration tests extract and remove the embedded test secrets with
`editcap`, and also exercise the baseline with the embedded secrets present.

The SSH fixture records a Paramiko client and server connected over a local
socket pair. It uses group14 SHA-256, AES-128-CTR, and HMAC-SHA-256 with a test
shared secret. TCP frames were synthesized from the writes in both directions.
