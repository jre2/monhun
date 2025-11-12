#!/bin/sh
# one-shot probe: size=1, opcode=8 (MsgVersion)
printf '\x01\x00\x00\x00\x08' | socat - UNIX-CONNECT:/run/user/1000/pcsx2.sock

