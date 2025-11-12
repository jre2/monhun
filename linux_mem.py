#!/usr/bin/env python3
# Usage: sudo python3 mem.py <pid> <hex_addr> <num_bytes>

import ctypes
import ctypes.util
import os
import sys

_libc = ctypes.CDLL( ctypes.util.find_library("c"), use_errno=True )
_proc_vm_readv = _libc.process_vm_readv
class IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p),
                ("iov_len",  ctypes.c_size_t)]
_proc_vm_readv.argtypes = [
    ctypes.c_int,                           # pid_t
    ctypes.POINTER(IOVec), ctypes.c_ulong,  # local iov, liovcnt
    ctypes.POINTER(IOVec), ctypes.c_ulong,  # remote iov, riovcnt
    ctypes.c_ulong                          # flags
]
_proc_vm_readv.restype = ctypes.c_ssize_t

def read_bytes(pid: int, addr: int, length: int) -> bytes:
    """Read up to `length` bytes from process `pid` at address `addr`.
    Returns bytes actually read (may be shorter if crossing unmapped pages).
    Raises OSError on failure.
    """
    if length <= 0: return b""

    buf = ( ctypes.c_ubyte * length )() # or ctypes.create_string_buffer( length ) and use ctypes.byref(buf) later in local iovec
    local = IOVec( ctypes.cast(buf, ctypes.c_void_p), ctypes.c_size_t(length) ) # aka dest
    remote = IOVec( ctypes.c_void_p(addr), ctypes.c_size_t(length) ) # aka src

    n = _proc_vm_readv( ctypes.c_int(pid),
                       ctypes.byref(local), ctypes.c_ulong(1),
                       ctypes.byref(remote), ctypes.c_ulong(1),
                       ctypes.c_ulong(0) )
    if n < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"process_vm_readv failed: {os.strerror(err)}")
    return bytes(buf)[:n]

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("usage: sudo python3 mem.py <pid> <addr> <num_bytes>")
        sys.exit(2)
    pid = int(sys.argv[1], 0)
    addr = int(sys.argv[2], 0)
    n = int(sys.argv[3], 0)
    data = read_bytes(pid, addr, n)
    print(" ".join(f"{b:02x}" for b in data))
