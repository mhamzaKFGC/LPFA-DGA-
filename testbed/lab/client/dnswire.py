import random, socket, struct
QT = {"A": 1, "AAAA": 28, "PTR": 12, "SRV": 33}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def build(name, qtype, tid):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"
    return struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", QT[qtype], 1)


def query(server, name, qtype, timeout=2.0, retries=1):
    """Send one query from a fresh UDP socket. Returns (trans_id, src_port, rcode_name or 'TIMEOUT')."""
    tid = random.randint(0, 65535)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    s.bind(("", 0)); port = s.getsockname()[1]
    try:
        for _ in range(retries + 1):
            s.sendto(build(name, qtype, tid), (server, 53))
            try:
                d, _ = s.recvfrom(4096)
                if struct.unpack("!H", d[:2])[0] == tid:
                    return tid, port, RCODES.get(d[3] & 0x0F, str(d[3] & 0x0F))
            except socket.timeout:
                continue
        return tid, port, "TIMEOUT"
    finally:
        s.close()
