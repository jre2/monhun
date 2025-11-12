import socket, struct, sys, binascii

SLOT = 28011  # change if needed
HOST = "127.0.0.1"

# Build version request:
# payload = 1 byte (opcode)
payload = struct.pack("B", 1)  # 1 = assumed MsgVersion
packet  = struct.pack("<I", len(payload)) + payload  # u32 size + opcode

print("Sending:", binascii.hexlify(packet).decode())

# Connect
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, SLOT))
s.sendall(packet)

# Read first 4 bytes (reply length)
hdr = s.recv(4)
if not hdr:
    print("No reply header received"); sys.exit(1)

(reply_len,) = struct.unpack("<I", hdr)
print("Reply length:", reply_len)

# Read the reply payload
data = s.recv(reply_len)
print("Raw payload:", binascii.hexlify(data).decode())
print("As ASCII  :", data)

