#!/usr/bin/env python3
# pine_fuzz_probe.py
# Probe a PINE UNIX socket with several candidate request shapes and dump replies.

import socket, struct, binascii, sys, time

SOCK = sys.argv[1] if len(sys.argv) > 1 else "/run/user/1000/pcsx2.sock"
TIMEOUT = 1.0

def recv_exact(s, n):
    out = b""
    s.settimeout(TIMEOUT)
    try:
        while len(out) < n:
            chunk = s.recv(n - len(out))
            if not chunk:
                return out
            out += chunk
    except socket.timeout:
        return out
    return out

def try_recv_immediate(s):
    s.settimeout(0.25)
    try:
        d = s.recv(4096)
        return d
    except socket.timeout:
        return b''
    except Exception as e:
        return b''

def pack(u32_size, payload_bytes):
    return struct.pack("<I", u32_size) + payload_bytes

def pretty(b):
    if not b:
        return "(empty)"
    return binascii.hexlify(b).decode()

def probe_once(packet):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    try:
        s.connect(SOCK)
    except Exception as e:
        return {"err":"connect", "exc":str(e)}
    # check unsolicited
    pre = try_recv_immediate(s)
    pre_h = pretty(pre)
    try:
        s.sendall(packet)
    except Exception as e:
        s.close()
        return {"err":"send", "exc":str(e), "pre":pre_h}
    # try to read 4-byte length
    try:
        hdr = recv_exact(s, 4)
        if len(hdr) < 4:
            # maybe closed or timed out
            # try to read any remaining bytes
            rem = b''
            try:
                rem = s.recv(4096)
            except Exception:
                pass
            s.close()
            return {"pre":pre_h, "hdr": pretty(hdr), "rem": pretty(rem)}
        (reply_len,) = struct.unpack("<I", hdr)
        body = recv_exact(s, reply_len)
        s.close()
        return {"pre":pre_h, "hdr":reply_len, "body": pretty(body), "body_ascii": body.decode('utf-8', 'replace')}
    except Exception as e:
        s.close()
        return {"err":"recv", "exc":str(e), "pre":pre_h}

def main():
    print("socket:", SOCK)
    # quick connect/read to see unsolicited
    s0 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s0.settimeout(0.5)
    try:
        s0.connect(SOCK)
        pre = try_recv_immediate(s0)
        print("unsolicited pre-connect bytes:", pretty(pre))
        s0.close()
    except Exception as e:
        print("unsolicited probe failed:", e)

    candidates = []

    # size = 0 (header only)
    candidates.append(pack(0, b''))

    # size = 1 with opcode 0..15
    for op in range(0, 16):
        candidates.append(pack(1, struct.pack("B", op)))

    # size = 5 with opcode 0..6 and address 0x003C6FE0 (little-endian)
    addr = 0x003C6FE0
    a_bytes = struct.pack("<I", addr)
    for op in range(0, 7):
        candidates.append(pack(1+4, struct.pack("B", op) + a_bytes))

    # size = 9 (opcode + addr + 4 bytes extra) -- some clients include extra length
    for op in range(0, 4):
        candidates.append(pack(1+4+4, struct.pack("B", op) + a_bytes + b'\x00\x00\x00\x00'))

    # some specific earlier guess: size=1 opcode=1 (version)
    candidates.append(pack(1, struct.pack("B", 1)))

    # explicitly test a read32 request where size field equals payload length (5)
    candidates.append(pack(5, b'\x02' + a_bytes))  # 0x02 = MsgRead32 guess

    # deduplicate (packets are bytes) but keep order
    seen = set()
    uniq = []
    for p in candidates:
        if p in seen: continue
        seen.add(p); uniq.append(p)

    for i, pkt in enumerate(uniq):
        print("\n--- candidate", i, "len(packet)=", len(pkt), "hex=", pretty(pkt), "---")
        res = probe_once(pkt)
        for k,v in res.items():
            print(f"  {k}: {v}")

if __name__ == "__main__":
    main()

