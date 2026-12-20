"""SOCKS5 UDP probe: send one datagram to each target through the same UDP association.
usage: udp_probe.py SOCKS_PORT HOST:PORT [HOST:PORT ...]   -> prints OK/FAIL per target"""
import socket, struct, sys
px = int(sys.argv[1])
t = socket.create_connection(("127.0.0.1", px), timeout=5)
t.sendall(b"\x05\x01\x00"); assert t.recv(2) == b"\x05\x00"
t.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack(">H", 0))
r = t.recv(10); rip = socket.inet_ntoa(r[4:8]); rp = struct.unpack(">H", r[8:10])[0]
if rip == "0.0.0.0": rip = "127.0.0.1"
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3)
for i, tgt in enumerate(sys.argv[2:]):
    h, p = tgt.rsplit(":", 1)
    msg = f"probe{i}".encode()
    u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(h) + struct.pack(">H", int(p)) + msg, (rip, rp))
    try:
        d, _ = u.recvfrom(2000)
        print("OK" if d.endswith(msg) else "FAIL")
    except OSError:
        print("FAIL")
