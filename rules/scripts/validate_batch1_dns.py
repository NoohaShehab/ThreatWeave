"""Send harmless local DNS UDP query packets across Tailscale so Zeek logs zeek.dns on both hosts."""
import socket
import struct
import time


def build_dns_query(domain: str, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # Type A, Class IN
    return header + question


domains_pos = [
    ("SIG-N-01", "probe-test.oastify.com"),
    ("SIG-N-02", "pool.supportxmr.com"),
    ("SIG-N-03", "exampletest.onion"),
    ("SIG-N-04", "127.0.0.1.nip.io"),
]
domains_neg = ["example.com", "debian.org"]

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for target_ip in ("100.73.235.62", "100.90.215.105"):
    for i, d in enumerate(domains_neg):
        sock.sendto(build_dns_query(d, 0x2000 + i), (target_ip, 53))
    for i, (cid, d) in enumerate(domains_pos):
        sock.sendto(build_dns_query(d, 0x3000 + i), (target_ip, 53))
sock.close()
print("Sent harmless positive & negative DNS probes to both monitored Tailscale IPs.")
