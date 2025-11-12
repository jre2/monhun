from   ctypes import LittleEndianStructure, c_uint8, c_uint16, c_uint32, sizeof, string_at, addressof
from   enum import IntEnum
import os
from   pprint import pprint
import socket
import struct
import time

addrs = {
    'name': 0x003C6FC8,
    'zenny': 0x003C6FE0,
    'hrp': 0x003C6FDC,
    'PlayerZenny': 0x3C6FE0,
    'PlayerItemBox': 0x3C7184, # 100x 4B
    'PlayerItemPouchInHub': 0x3C733C, # 20x 4B. authorative iff in hub
    'PlayerItemPouchInQuest': 0x3E5418, # 20x 4B. authoriative iff in quest
    'PlayerEquipBox': 0x3C7004, # 64x 6B: 1:0x1 2:variety 3..4:extra 5..6:0x0000
    'PlayerRathKills': 0x3C741C, # maybe only works when online
    'MonsterData': 0x3E0000 +0xA10*0, # 0x3E0000 + 0xA10 * idx -field (0x7A5E hp 0x75CE maxhp 0x7D5E status)
    'MonsterHealths': 0x3E0000 +0xA10*0, # 0x3E0000 + 0xA10 * idx -field (0x7A5E hp 0x75CE maxhp 0x7D5E status)
    'MonsterNameTablePtrs': 0x2F02E0,
    'MonsterCarveTablePtrs': 0x2FCC80,
    'InHubOrQuestState': 0x03F33F0, # 0x0 hub 0x1 quest
    }
def addr_MonsterHealth( idx ):      return 0x3E0000 + 0xA10*idx -0x7A5E
def addr_MonsterMaxHealth( idx ):   return 0x3E0000 + 0xA10*idx -0x75CE
def addr_MonsterNameIndex( idx ):   return 0x3E0000 + 0xA10*idx -0x7D5E

class Player( LittleEndianStructure ):
    _fields_ = [
        ('_name_raw',   c_uint8 * 8),
        ('_pad1',       c_uint8 * 12),
        ('hrp',         c_uint32),
        ('zenny',       c_uint32),
        ]
    @property
    def name( self ): return bytes( self._name_raw ).split( b'\0', 1 )[0].decode( 'ascii', 'ignore' )

    def _as_dict( self ):
        d = {}
        for field, _ in self._fields_:
            if field.startswith( '_' ): continue
            d[ field ] = getattr( self, field )
        d['name'] = self.name
        return d
    def __repr__( self ): return str( self._as_dict() )

class ItemID( IntEnum ):
    Empty = 0
    Potion = 1
    Antidote = 5
    RawMeat = 18
    RareSteak = 19
    WellDoneSteak = 20
    Herb = 65
    Whetstone = 105
    Paintball = 128
    Cricket = 122
    IronPickaxe = 132
    Psychoserum = 164

    @classmethod
    def _missing_( cls, val ):
        temp = int.__new__( cls, val )
        temp._value_ = val
        temp._name_ = f"UNK( 0x{val:04X} )"
        return temp

class ItemSlot( LittleEndianStructure ):
    _fields_ = [
        ('itemid',  c_uint16),
        ('qty',     c_uint16),
        ]
    @property
    def id( self ): return ItemID( self.itemid )
    def __repr__( self ): return f"{self.id.name} x{self.qty}"

class ItemPouch( LittleEndianStructure ):
    _fields_ = [
        ('slots',   20* ItemSlot),
        ]
    def __getitem__( self, itemid ):
        item = ItemID( itemid )
        for slot in self.slots:
            if slot.id == item: return slot.qty
        return 0
    def __setitem__( self, itemid, qty ):
        item = ItemID( itemid )
        # if item type already exists
        for slot in self.slots:
            if slot.id == item:
                if qty > 0: slot.qty = qty
                else:       slot.itemid, slot.qty = 0, 0 # when qty=0 we clear the itemid
                return
        # if a new item, put it in first available slot or report error
        if qty <= 0: return
        for slot in self.slots:
            if slot.id == ItemID.Empty:
                slot.itemid, slot.qty = item, qty
                return
        raise IndexError( f"No space available in pouch to add {item.name} x{qty}" )

    def _as_dict( self ): return { idx:self.slots[idx] for idx in range( len(self.slots) ) if self.slots[idx].id != 0 }
    def __repr__( self ): return str( self._as_dict() )


path_pcsx2_socket = os.environ.get( 'XDG_RUNTIME_DIR', '/tmp' ) + '/pcsx2.sock'

class OP( IntEnum ):
    Read8 = 0
    Read16 = 1
    Read32 = 2
    Read64 = 3
    Write8 = 4
    Write16 = 5
    Write32 = 6
    Write64 = 7
    EmuVersion = 8
    SaveState = 9
    LoadState = 0xA
    GameTitle = 0xB
    GameID = 0xC
    GameUUID = 0xD
    GameVersion = 0xE
    EmuStatus = 0xF
    Unimplemented = 0xFF

class EmuStatus( IntEnum ):
    Running = 0
    Paused = 1
    Shutdown = 2

class NetError( IntEnum ):
    OK = 0
    FAIL = 0xFF

def recv( sock, n ) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv( n - len(out) )
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)

def cmd( sock, opcode: OP, oparg, conv ):
    '''
    send:
        [msg len:4] [opcode:1] [payload:varies]
        5, OP.Version, {}
        9, OP.Read32, 0xdeadbeef
        13, OP.Write32, 0xdeadbeef
    reply:
        [msg len:4] [errno:1] [payload:varies]
    '''
    # Put request
    payload = struct.pack( 'B', opcode ) + oparg
    hdr = struct.pack( '<I', 4+len(payload) )
    sock.sendall( hdr + payload )

    # Get reply
    hdr = recv( sock, 4 )
    payload_len = int.from_bytes( hdr, 'little' )-4 # or struct.unpack_from( '<I', hdr, 0 )[0]
    payload = recv( sock, payload_len )
    err = NetError( payload[0] )
    if err != 0: raise ValueError( f"EMU reported IPC fail for request cmd( {opcode.name}, {oparg}, {conv} )" )
    body = payload[1:]

    # Convert result
    return conv( body ) if conv is not None else body

def readint( sock, addr, length ):
    op = { 1: OP.Read8, 2: OP.Read16, 4: OP.Read32, 8: OP.Read64 }[ length ]
    conv = { 1: '<B', 2: '<H', 4: '<I', 8: '<Q' }[ length ]
    return cmd( sock, op, Addr( addr ), lambda x: struct.unpack_from( conv, x, 0 )[0] )
def writeint( sock, addr, length, value ):
    op = { 1: OP.Write8, 2: OP.Write16, 4: OP.Write32, 8: OP.Write64 }[ length ]
    conv = { 1: '<B', 2: '<H', 4: '<I', 8: '<Q' }[ length ]
    return cmd( sock, op, Addr( addr ) + struct.pack( conv, value ), None )

def _readbytes_simple( sock, addr, length ):
    # simple version that just repeatedly does read32 calls
    offset = 0
    buf = bytearray()
    while len(buf) < length:
        v = readint( sock, addr+offset, 4 )
        buf.extend( struct.pack( '<I', v ) )
        offset += 4
    return bytes( buf[:length] ) # trim excess that might occur due to misalignment

def readbytes( sock, addr, length ):
    # [msg size:4] ( [opcode:1] [oparg:N] ) xM --> [msg size:4] [msg status:1] [concatendated payloads:N]

    # Build batch
    #num_words = (length+3) // 4 # old method possibly read extra due to alignment, replaced with bytewise remainder
    num_words = length // 4
    remain = length - (4*num_words)
    batch_ops = []
    for i in range( num_words ):
        batch_ops.append( struct.pack( 'B', OP.Read32 ) )
        batch_ops.append( Addr( addr + 4*i ) )
    for i in range( remain ):
        batch_ops.append( struct.pack( 'B', OP.Read8 ) )
        batch_ops.append( Addr( addr + 4*num_words + i ) )

    # Send
    payload = b''.join( batch_ops )
    hdr = struct.pack( '<I', 4+len(payload) )
    sock.sendall( hdr + payload )

    # Reply
    hdr = recv( sock, 4 )
    payload_len = int.from_bytes( hdr, 'little' )-4 # or struct.unpack_from( '<I', hdr, 0 )[0]
    payload = recv( sock, payload_len )
    err = NetError( payload[0] )
    if err != 0: raise ValueError( f"EMU reported IPC fail for request readbytes( {addr}, {length} )" )
    body = payload[1:][:length] # trim excess that might have been read due to misalignment
    return body

def writebytes( sock, addr, length, data ):
    # Build batch
    num_words = length // 4
    remain = length - (4*num_words)
    batch_ops = []
    for i in range( num_words ):
        offset = 4*i
        batch_ops.append( struct.pack( 'B', OP.Write32 ) )
        batch_ops.append( Addr( addr + offset ) )
        batch_ops.append( data[ offset:offset+4 ] )
    for i in range( remain ):
        offset = 4*num_words+i
        batch_ops.append( struct.pack( 'B', OP.Write8 ) )
        batch_ops.append( Addr( addr + offset ) )
        batch_ops.append( data[ offset:offset+1 ] )

    # Send
    payload = b''.join( batch_ops )
    hdr = struct.pack( '<I', 4+len(payload) )
    sock.sendall( hdr + payload )

    # Reply
    hdr = recv( sock, 4 )
    payload_len = int.from_bytes( hdr, 'little' )-4 # or struct.unpack_from( '<I', hdr, 0 )[0]
    payload = recv( sock, payload_len )
    err = NetError( payload[0] )
    if err != 0: raise ValueError( f"EMU reported IPC fail for request writebytes( {addr}, {length}, ...data... )" )
    return payload[1:][:length]

def write( sock, addr, obj ):
    buffer = string_at( addressof(obj), sizeof(type(obj)) )
    return writebytes( sock, addr, len(buffer), buffer )
def read( sock, addr, obj_type ):
    return obj_type.from_buffer_copy( readbytes( sock, addr, sizeof(obj_type) ) )

# To
def Addr( addr ): return struct.pack( '<I', addr )
# From
def String( data ): return data[ 4:-1 ] # or strlen = struct.unpack_from( '<I', res[0:4], 0 )[0]; return res[ 4:strlen+4-1]
def U32( data ): return struct.unpack_from( '<I', data, 0 )[0]
def U16( data ): return struct.unpack_from( '<H', data, 0 )[0]
def EmuStatusName( data ): return EmuStatus( U32( data ) ).name

# connect
sock = socket.socket( socket.AF_UNIX, socket.SOCK_STREAM )
sock.connect( path_pcsx2_socket )

# tests
if 0:
    print( readint( sock, addrs['zenny'], 4 ) )
    print( readint( sock, addrs['hrp'], 4 ) )
    print( cmd( sock, OP.Read32, Addr(addrs['hrp']), U32 ) )
    print( cmd( sock, OP.EmuVersion, bytes(), String ) )
    print( cmd( sock, OP.GameTitle, bytes(), String ) )
    print( cmd( sock, OP.EmuStatus, bytes(), EmuStatusName ) )
    print( cmd( sock, OP.GameVersion, bytes(), String ) )
    print( readbytes( sock, addrs['name'], 101 ) )
    print( readbytes( sock, addrs['name'], 101 ) )

# Player
if 0:
    p = Player.from_buffer_copy( readbytes( sock, addrs['name'], sizeof(Player) ) )
    print( p )

# Pouch
if 0:
    if 0: # test buffer that has overspill
        buffer = [0x01,0x00,0x0A,0x00]*40 + [0xde,0xad,0xbe,0xef]
        pouch = ItemPouch.from_buffer_copy( bytes(buffer) )
    pouch = ItemPouch.from_buffer_copy( readbytes( sock, addrs['PlayerItemPouch'], sizeof(ItemPouch) ) )
    #pouch[ ItemID.Potion ] = 8
    #pouch[ ItemID.Psychoserum ] += 4 # new
    print( pouch )

    pouch = ItemPouch.from_buffer_copy( readbytes( sock, addrs['PlayerItemPouch2'], sizeof(ItemPouch) ) )
    print( pouch )

# Monster HP
if 0:
    buf = readbytes( sock, addrs['MonsterData'] +0xA10*0 -0x7A5E, 0xA10 )
    print( buf )
    addr = addrs['MonsterData'] +0xA10*0 -0x7A5E
    print( readint( sock, addr, 2 ) )

# Writing
if 0:
    addr = addrs['PlayerItemPouch2'] + 3*4 +2 # slot[3].qty aka num Potions
    print( cmd( sock, OP.Read16, Addr(addr), U16 ) )
    print( cmd( sock, OP.Read16, struct.pack( '<I', addr ), U16 ) )
    print( cmd( sock, OP.Write16, struct.pack( '<I', addr ) + struct.pack( '<H', 10 ), None ) )
    writeint( sock, addr, 2, 8 )
    writeint( sock, addr+2, 2, ItemID.Paintball )

# Pouch Writing
if 0:
    addr = addrs['PlayerItemPouch2']
    pouch = ItemPouch.from_buffer_copy( readbytes( sock, addr, sizeof(ItemPouch) ) )
    print( pouch )

    pouch.slots[3] = ItemSlot( ItemID.Potion, 10 )
    pouch.slots[4] = ItemSlot( ItemID.Antidote, 5 )
    for i in range( 5, 20 ): pouch.slots[i] = ItemSlot( ItemID.Empty, 0 )
    print( pouch )
    print( writebytes( sock, addr, sizeof(ItemPouch), string_at( addressof(pouch), sizeof(ItemPouch) ) ) )
    print( string_at( addressof(pouch), sizeof(type(pouch)) ) )

    #pouch2 = ItemPouch.from_buffer_copy( readbytes( sock, addrs['PlayerItemPouch2'], sizeof(ItemPouch) ) )
    #print( pouch2 )

# Obj read/write
if 0:
    addr = addrs['PlayerItemPouch2']
    pouch = read( sock, addr, ItemPouch )
    print( pouch )
    pouch[ ItemID.Potion ] = 8
    print( pouch )
    write( sock, addr, pouch )
    pouch = read( sock, addr, ItemPouch )
    print( pouch )

# Monster name?
def do_name():
    s0 = 0 # monster index
    #a0 = 0x18 # addiu a0, zero, 0x18
    t0 = 0x3E0000 # lui t0, 0x003E
    at = 0xA10 # addiu at, zero, 0x210
    t1 = s0 * at # mult t1, s0, at
    t0 = t0 + t1 # addu t0, t0, t1
    t2 = readint( sock, t0 -0x7D5E, 1 ) # lb t2, -0x7D5E(t0)

    t1 = 0 # addi t1, zero, 0x0000
    #TODO if t2 negative or over 0x23, skip because bad index
    # blez t2, 0x000F8890
    # slti t1, t2, 0x0023
    # beq t1, zero, 0x000F8890
    t2 = t2 << 2 # sll t2, t2, 0x02
    t1 = 0x2F0000 # lui t1, 0x002F
    t1 = t1 + t2 # addu t1, t1, t2

    print( 'lw a1', hex( t1+0x2E0 ) )
    a1 = readint( sock, t1 +0x2E0, 4 ) # lw a1, 0x2E0(t1)
    print( { k:hex(v) for k,v in locals().items() } )

    print(str( readbytes( sock, a1, 10 ) ))

    x = 0x3E0000 + 0xA10*0 -0x7D5E
    print('x', hex( x ))
    midx = readint( sock, x, 1 )
    print('midx', hex( midx ))
    y = 0x2F0000 + 0x2E0 + 0x4 * midx
    print('y', hex( y ))
    name_ptr = readint( sock, y, 4 )
    print('nameptr', hex( name_ptr ))
    name = readbytes( sock, name_ptr, 10 )
    print('name', name)

def do_fix_inventory( hub=True, commit=False ):
    addr = addrs['PlayerItemPouchInHub'] if hub else addrs['PlayerItemPouchInQuest']
    pouch = read( sock, addr, ItemPouch )

    # Always have at least one Psychoserum, for learning
    pouch[ ItemID.Psychoserum ] = 1

    # Replace Rare Steak with Welldone Steak
    moved = min( 10 - pouch[ ItemID.WellDoneSteak ], pouch[ ItemID.RareSteak ] )
    pouch[ ItemID.RareSteak ] -= moved
    pouch[ ItemID.WellDoneSteak ] += moved

    pprint( pouch._as_dict() )

    if commit: write( sock, addr, pouch )

def do_monsters():
    for i in range(20): # monsters in active table (generally large monster + small monsters in current area)
        #hp =        readint( sock, 0x3E0000 + 0xA10*i -0x7A5E, 2 )
        #maxhp =     readint( sock, 0x3E0000 + 0xA10*i -0x75CE, 2 )
        #name_idx =  readint( sock, 0x3E0000 + 0xA10*i -0x7D5E, 1 )
        #name_ptr =  readint( sock, 0x2F0000 + 0x2E0 + 0x4*name_idx, 4 )
        hp =        readint( sock, addr_MonsterHealth(i), 2 )
        maxhp =     readint( sock, addr_MonsterMaxHealth(i), 2 )
        name_idx =  readint( sock, addr_MonsterNameIndex(i), 1 )
        name_ptr =  readint( sock, addrs['MonsterNameTablePtrs'] +0x4*name_idx, 4 )
        name =      readbytes( sock, name_ptr, 16 ).split(b'\0',1)[0].decode( 'ascii', 'ignore' ).strip()

        if name == '[NoMonster]': continue
        print( f"{name:16} {hp:5}/{maxhp:5}" )

do_fix_inventory( hub=False, commit=True )
do_monsters()
