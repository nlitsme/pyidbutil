#!/usr/bin/python3
"""
Tool for querying information from Hexrays .idb and .i64 files
without launching IDA.

Copyright (c) 2016 Willem Hengeveld <itsme@xs4all.nl>
"""

# todo:
#  '$ segs'
#      S <segaddr> = packed(startea, size, ....)
#  '$ srareas'
#      a <addr>    = packed(startea, size, flag, flag)  -- includes functions
#      b <addr>    = packed(startea, size, flag, flag)  -- segment
#      c <addr>    = packed(startea, size, flag, flag)  -- same as 'b'
#       
from __future__ import division, print_function, absolute_import, unicode_literals
import sys
import os
if sys.version_info[0] == 2:
    import scandir
    os.scandir = scandir.scandir
if sys.version_info[0] == 2:
    reload(sys)
    sys.setdefaultencoding('utf-8')

if sys.version_info[0] == 2:
    stdout = sys.stdout
else:
    stdout = sys.stdout.buffer

import struct
import hashlib
import binascii
import argparse
import itertools
from collections import defaultdict
import tempfile
import os.path

import re

from datetime import datetime

import idblib
from idblib import hexdump
from idbwrite import ID0Writer, IDBWriter
import idbwrite
from idb910 import V910Writer


def timestring(t):
    if t == 0:
        return "....-..-.. ..:..:.."
    return datetime.strftime(datetime.fromtimestamp(t), "%Y-%m-%d %H:%M:%S")


def strz(b, o):
    return b[o:b.find(b'\x00', o)].decode('utf-8', 'ignore')

def nonefmt(fmt, num):
    if num is None:
        return "-"
    return fmt % num

######### license encoding ################


def decryptuser(data):
    """
    The '$ original user' node is encrypted with hexray's private key.
    Hence we can easily decrypt it, but not change it to something else.
    We can however copy the entry from another database, or just replace it with garbage.

    The node contains 128 bytes encrypted license, followed by 32 bytes zero.

    Note: i found several ida55 databases online where this does not work.
    possible these were created using a cracked version of IDA.
    """
    data = int(binascii.b2a_hex(data[127::-1]), 16)
    user = pow(data, 0x13, 0x93AF7A8E3A6EB93D1B4D1FB7EC29299D2BC8F3CE5F84BFE88E47DDBDD5550C3CE3D2B16A2E2FBD0FBD919E8038BB05752EC92DD1498CB283AA087A93184F1DD9DD5D5DF7857322DFCD70890F814B58448071BBABB0FC8A7868B62EB29CC2664C8FE61DFBC5DB0EE8BF6ECF0B65250514576C4384582211896E5478F95C42FDED)
    user = binascii.a2b_hex("%0256x" % user)
    return user[1:]


def licensestring(lic):
    """ decode a license blob """
    if not lic:
        return
    if len(lic) < 127:
        print("too short license format: %s" % binascii.b2a_hex(lic))
        return
    elif len(lic) > 127 and sum(lic[127:]) != 0:
        print("too long license format: %s" % binascii.b2a_hex(lic))
        return

    if struct.unpack_from("<L", lic, 106)[0]:
        print("unknown license format: %s" % binascii.b2a_hex(lic))
        return

    # first 2 bytes probably a checksum

    licver, = struct.unpack_from("<H", lic, 2)
    time, = struct.unpack_from("<L", lic, 4)

    # new 'Freeware version'  has licver == 0 as well, but is new format anyway, it is recognizable by time==0x10000
    if licver == 0 and time != 0x10000:
        if time:
            """
            # up to and including ida v5.2

            +00:  int16 checksum?
            +02:  int16 zero
            +04:  int32 unix timestamp
            +08:  byte[8]  zero
            +10:  int32 flags
            +14:  char[107]  license text
            """

            licflags, = struct.unpack_from("<L", lic, 16)
            licensee = strz(lic, 20)
            return "%s [%08x]  %s" % (timestring(time), licflags, licensee)
        else:
            """
            +00: byte[0x13]  zero
            +13: int32 ?
            +17: int32 timestamp
            +1b: byte[8]  zero
            +23: int32 flags
            +27: char[88]  license text
            """
            unk, = struct.unpack_from("<L", lic, 0x13)
            time, = struct.unpack_from("<L", lic, 0x17)
            licflags, = struct.unpack_from("<L", lic, 0x23)
            licensee = strz(lic, 0x27)

            return "%s [%08x] (%08x)  %s" % (timestring(time), licflags, unk, licensee)
    else:
        """
        # since ida v5.3

        +00: int16 checksum?
        +02: int16 idaversion
        +04: int32 ? small number, 1 or 2.
        +08: int64 ? -1  or big number,  maybe license flags?
        +10: int32 timestamp
        +14: int32  zero
        +18: int32  sometimes another timestamp
        +1c: byte[6]  license id
        +22: char[*] license text   ( v5.3-v5.x : 93 chars,  v6.0: 77 chars, v6.5: 69 chars )
        +67: int64 ?  since ida v6.50
        +6f: byte[16] hash   .. since ida v6.00
        """
        time1, = struct.unpack_from("<L", lic, 16)
        time2, = struct.unpack_from("<L", lic, 16 + 8)
        licid = "%02X-%02X%02X-%02X%02X-%02X" % struct.unpack_from("6B", lic, 28)
        licensee = strz(lic, 34)
        return "v%04d %s .. %s  %s  %s" % (licver, timestring(time1), timestring(time2), licid, licensee)


def dumpuser(id0):
    """ dump the original, and current database user """
    orignode = id0.nodeByName('$ original user')
    if orignode:
        user0 = id0.bytes(orignode, 'S', 0)
        if user0:
            if user0.find(b'\x00\x00\x00\x00') >= 128:
                user0 = decryptuser(user0)
            else:
                user0 = user0[:127]
            # user0 has 128 bytes rsa encrypted license, followed by 32 bytes zero
            print("orig: %s" % licensestring(user0))
        # ida9 has S10+S11 == license json
        user10 = id0.blob(orignode, 'S', 16)
        if user10:
            import json
            user10 = json.loads(user10)
            print("orig: %s" % user10)
    curnode = id0.nodeByName('$ user1')
    if curnode:
        user1 = id0.bytes(curnode, 'S', 0)
        print("user: %s" % licensestring(user1))


######### idb summary #########


filetypelist = [
    "MS DOS EXE File",
    "MS DOS COM File",
    "Binary File",
    "MS DOS Driver",
    "New Executable (NE)",
    "Intel Hex Object File",
    "MOS Technology Hex Object File",
    "Linear Executable (LX)",
    "Linear Executable (LE)",
    "Netware Loadable Module (NLM)",
    "Common Object File Format (COFF)",
    "Portable Executable (PE)",
    "Object Module Format",
    "R-records",
    "ZIP file (this file is never loaded to IDA database)",
    "Library of OMF Modules",
    "ar library",
    "file is loaded using LOADER DLL",
    "Executable and Linkable Format (ELF)",
    "Watcom DOS32 Extender (W32RUN)",
    "Linux a.out (AOUT)",
    "PalmPilot program file",
    "MS DOS EXE File",
    "MS DOS COM File",
    "AIX ar library",
    "Mac OS X Mach-O file",
]


def dumpinfo(id0):
    """ print various infos on the idb file """
    def ftstring(ft):
        if 0 < ft < len(filetypelist):
            return "%02x:%s" % (ft, filetypelist[ft])
        return "%02x:unknown" % ft

    def decodebitmask(fl, bitnames):
        l = []
        knownbits = 0
        for bit, name in enumerate(bitnames):
            if fl & (1 << bit) and name is not None:
                l.append(name)
                knownbits |= 1 << bit
        if fl & ~knownbits:
            l.append("unknown_%x" % (fl & ~knownbits))
        return ",".join(l)

    def osstring(fl):
        return decodebitmask(fl, ['msdos', 'win', 'os2', 'netw', 'unix', 'other'])

    def appstring(fl):
        return decodebitmask(fl, ['console', 'graphics', 'exe', 'dll', 'driver', '1thread', 'mthread', '16bit', '32bit', '64bit'])

    ldr = id0.nodeByName("$ loader name")
    if ldr:
        print("loader: %s %s" % (id0.string(ldr, 'S', 0), id0.string(ldr, 'S', 1)))

    if not id0.root:
        print("database has no RootNode")
        return

    if id0.idbparams:
        params = idblib.IDBParams(id0, id0.idbparams)
        print("cpu: %s, version=%d, filetype=%s, ostype=%s, apptype=%s, core:%x, size:%x" % (params.cpu, params.version, ftstring(params.filetype), osstring(params.ostype), appstring(params.apptype), params.corestart, params.coresize))

    print("idaver=%s: %s" % (nonefmt("%04d", id0.idaver), id0.idaverstr))

    srcmd5 = id0.originmd5
    print("nopens=%s, ctime=%s, crc=%s, md5=%s" % (nonefmt("%d", id0.nropens), nonefmt("%08x", id0.creationtime), nonefmt("%08x", id0.somecrc), hexdump(srcmd5) if srcmd5 else "-"))

    dumpuser(id0)


def dumpnames(args, id0, nam):
    for ea in nam.allnames():
        print("%08x: %s" % (ea, id0.name(ea)))


def dumpscript(id0, node):
    """ dump all stored scripts """
    s = idblib.Script(id0, node)

    print("======= %s %s =======" % (s.language, s.name))
    print(s.body)


def dumpstructmember(m):
    """
    Dump info for a struct member.
    """
    print("     %02x %02x %08x %02x: %-40s" % (m.skip, m.size, m.flags, m.props, m.name), end="")
    if m.enumid:
        print(" enum %08x" % m.enumid, end="")
    if m.structid:
        print(" struct %08x" % m.structid, end="")
    if m.ptrinfo:
        # packed
        # note: 64bit nrs are stored low32, high32
        #  flags1, target, base, delta, flags2

        # flags1:
        #   0=off8  1=off16 2=off32 3=low8  4=low16 5=high8 6=high16 9=off64
        #   0x10 = targetaddr, 0x20 = baseaddr, 0x40 = delta, 0x80 = base is plainnum
        # flags2:
        #   1=image is off, 0x10 = subtract, 0x20 = signed operand
        print(" ptr %s" % m.ptrinfo, end="")
    if m.typeinfo:
        print(" type %s" % m.typeinfo, end="")
    print()


def dumpstruct(id0, node):
    """
    dump all info for the struct defined by `node`
    """
    s = idblib.Struct(id0, node)


    print("struct %s, 0x%x" % (s.name, s.flags))
    for m in s:
        dumpstructmember(m)

def dumpbitmember(m):
    print("        %08x %s" % (m.value or 0, m.name))
def dumpmask(m):
    print("    mask %08x %s" % (m.mask, m.name))
    for m in m:
        dumpbitmember(m)
def dumpbitfield(id0, node):
    b = idblib.Bitfield(id0, node)
    print("bitfield %s, %s, %s, %s" % (b.name, nonefmt("0x%x", b.count), nonefmt("0x%x", b.representation), nonefmt("0x%x", b.flags)))
    for m in b:
        dumpmask(m)

def dumpenummember(m):
    """
    Print information on a single enum member
    """
    print("    %08x %s" % (m.value or 0, m.name))

def dumpenum(id0, node):
    """
    Dump all info for the enum defined by `node`
    """
    e = idblib.Enum(id0, node)
    if e.flags and e.flags&1:
        dumpbitfield(id0, node)
        return
    print("enum %s, %s, %s, %s" % (e.name, nonefmt("0x%x", e.count), nonefmt("0x%x", e.representation), nonefmt("0x%x", e.flags)))

    for m in e:
        dumpenummember(m)


def dumpimport(id0, node):
    # Note that '$ imports' is a list where the actual nodes
    # are stored in the list, therefore we add '1' to the node here.

    # first the named imports
    startkey = id0.makekey(node+1, 'S')
    endkey = id0.makekey(node+1, 'T')
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        txt = id0.string(cur)
        key = cur.getkey()
        ea = id0.decodekey(key)[3]
        print("%08x: %s" % (ea, txt))
        cur.next()

    # then list the imports by ordinal
    startkey = id0.makekey(node+1, 'A')
    endkey = id0.makekey(node+1, 'B')
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        ordinal = id0.decodekey(cur.getkey())[3]
        ea = id0.int(cur)
        print("%08x: (ord%04d) %s" % (ea, ordinal, id0.name(ea)))
        cur.next()


def enumlist(id0, listname, callback):
    """
    Lists are all stored in a similar way.

    (listnode, 'N')           = listname
    (listnode, 'A', -1)       = list size      <-- not for '$ scriptsnippets'
    (listnode, 'A', seqnr)    = itemnode+1

    (listnode, 'Y', itemnode) = seqnr          <-- only with '$ enums'

    (listnode, 'Y', 0)        = list size      <-- only '$ scriptsnippets'
    (listnode, 'Y', 1)        = ?              <-- only '$ scriptsnippets'

    (listnode, 'S', seqnr)    = dllname        <-- only '$ imports'

    """
    listnode = id0.nodeByName(listname)
    if not listnode:
        return

    startkey = id0.makekey(listnode, 'A')
    endkey = id0.makekey(listnode, 'A', 0xFFFFFFFF)
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        item = id0.int(cur)
        callback(id0, item - 1)
        cur.next()


def listfuncdirs(id0):
    listnode = id0.nodeByName('$ dirtree/funcs')
    if not listnode:
        return

    dir_id = 0
    while True:
        start = dir_id * 0x10000
        end = start + 0xFFFF
        data = id0.blob(listnode, 'S', start, end)
        if data == b'':
            break
        dumpfuncdir(id0, dir_id, data)
        dir_id += 1


def dumpfuncdir(id0, dir_index, data):
    terminate = data.find(b'\0', 1)
    name = data[1:terminate].decode('utf-8')

    p = idblib.IdaUnpacker(id0.wordsize, data[terminate+1:])
    parent = p.nextword()
    unk = p.next32()
    
    if data[0] == 0:  # IDA 7.5
        subdir_count = p.next32()
        subdirs = []
        while subdir_count:
            subdir_id = p.nextwordsigned()
            if subdirs:
                subdir_id = subdirs[-1] + subdir_id
            subdirs.append(subdir_id)
            subdir_count -= 1

        func_count = p.next32()
        funcs = []
        while func_count:
            func_id = p.nextwordsigned()
            if funcs:
                func_id = funcs[-1] + func_id
            funcs.append(func_id)
            func_count -= 1

    elif data[0] == 1:  # IDA 7.6
        children_count = p.next32()
        children = []
        for i in range(children_count):
            next_child = p.nextwordsigned()
            if children:
                next_child += children[-1]
            children.append(next_child)

        subdir_count = p.next32()
        children_count -= subdir_count
        childtype_counts = [subdir_count]
        while children_count:
            childtype_count = p.next32()
            children_count -= childtype_count
            childtype_counts.append(childtype_count)

        subdirs = []
        funcs = []
        i = 0
        parsing_subdirs = True  # switch back and forth
        for childtype_count in childtype_counts:
            for _ in range(childtype_count):
                if parsing_subdirs:
                    subdirs.append(children[i])
                else:
                    funcs.append(children[i])
                i += 1
            parsing_subdirs = not parsing_subdirs
    else:
        raise NotImplementedError('unsupported funcdir schema')

    if not p.eof():
        raise Exception('not EOF after dir parsed')

    print("dir %d = %s" % (dir_index, name))
    print("  parent = %d" % parent)
    print("  subdirs:")
    for subdir in subdirs:
        print("    %d" % subdir)
    print("  functions:")
    for func in funcs:
        print("    0x%x" % func)


def printent(args, id0, c):
    if args.verbose:
        print("%s = %s" % (id0.prettykey(c.getkey()), id0.prettyval(c.getval())))
    else:
        print("%s = %s" % (hexdump(c.getkey()), hexdump(c.getval())))


def createkey(args, id0, base, tag, ix):
    """

    parse base node specification:

    '?<name>' -> explicit N<name> key
    '#<number>' -> relative to nodebase
    '.<number>' -> absolute nodeid

    '<name>'  -> lookup by name.

    """
    if base[:1] == '?':
        return id0.namekey(base[1:])

    if re.match(r'^#(?:0[xX][0-9a-fA-F]+|\d+)$', base):
        nodeid = int(base[1:], 0) + id0.nodebase
    elif re.match(r'^\.(?:0[xX][0-9a-fA-F]+|\d+)$', base):
        nodeid = int(base[1:], 0)
    else:
        nodeid = id0.nodeByName(base)
        if nodeid and args.verbose > 1:
            print("found node %x for %s" % (nodeid, base))
    if nodeid is None:
        print("Could not find '%s'" % base)
        return

    s = [nodeid]
    if tag is not None:
        s.append(tag)
        if ix is not None:
            try:
                ix = int(ix, 0)
            except:
                pass
            s.append(ix)

    return id0.makekey(*s)


def enumeratecursor(args, c, onerec, callback):
    """
    Enumerate cursor in direction specified by `--dec` or `--inc`,
    taking into account the optional limit set by `--limit`

    Output according to verbosity level set by `--verbose`.
    """
    limit = args.limit
    while c and not c.eof() and (limit is None or limit > 0):
        callback(c)
        if args.dec:
            c.prev()
        else:
            c.next()
        if limit is not None:
            limit -= 1
        elif onerec:
            break


def id0query(args, id0, query):
    """
    queries start with an optional operator: <,<=,>,>=,==

    followed by either a name or address or nodeid

    Addresses are specified as a sequence of hexadecimal charaters.
    Nodeid's may be specified either as the full node id, starting with ff00,
    or starting with a '_'
    Names are anything which can be found under the name tree in the database.

    after the name/addr/node there is optionally a slash, followed by a node tag,
    and another slash, followed by a index or hash string.

    """

    xlatop = {'=': 'eq', '==': 'eq', '>': 'gt', '<': 'lt', '>=': 'ge', '<=': 'le'}

    SEP = r";"
    m = re.match(r'^([=<>]=?)?(.+?)(?:' + SEP + r'(\w+)(?:' + SEP + r'(.+))?)?$', query)
    op = m.group(1) or "=="
    base = m.group(2)
    tag = m.group(3)  # optional ;tag
    ix = m.group(4)   # optional ;ix

    op = xlatop[op]

    c = id0.btree.find(op, createkey(args, id0, base, tag, ix))

    enumeratecursor(args, c, op=='eq', lambda c:printent(args, id0, c))


def getsegs(id0):
    """
    Returns a list of all segments.
    """
    seglist = []
    node = id0.nodeByName('$ segs')
    if not node:
        return
    startkey = id0.makekey(node, 'S')
    endkey = id0.makekey(node, 'T')
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        s = idblib.Segment(id0, cur.getval())
        seglist.append(s)
        cur.next()

    return seglist


def listsegments(id0):
    """
    Print a summary of all segments found in the IDB.
    """
    ssnode = id0.nodeByName('$ segstrings')
    if not ssnode:
        print("can't find '$ segstrings' node")
        return
    segstrings = id0.blob(ssnode, 'S')
    p = idblib.IdaUnpacker(id0.wordsize, segstrings)
    unk = p.next32()
    nextid = p.next32()
    slist = []
    while not p.eof():
        slen = p.next32()
        if slen is None:
            break
        name = p.bytes(slen)
        if name is None:
            break
        slist.append(name.decode('utf-8', 'ignore'))

    segs = getsegs(id0)
    for s in segs:
        print("%08x - %08x  %s" % (s.startea, s.startea+s.size, slist[s.name_id-1]))

def classifynodes(args, id0):
    """
    Attempt to classify all nodes in the IDA database.

    Note: this does not work for very old dbs
    """
    nodetype = {}
    tagstats = defaultdict(lambda : defaultdict(int))

    segs = getsegs(id0)

    print("node: %x .. %x" % (id0.nodebase, id0.maxnode))

    def addstat(nodetype, k):
        if len(k)<3:
            print("??? strange, expected longer key - %s" % k)
            return
        tag = k[2].decode('utf-8')
        if len(k)==3:
            tagstats[nodetype][(tag, )] += 1
        elif len(k)==4:
            value = k[3]
            if type(value)==int:
                if isaddress(value):
                    tagstats[nodetype][(tag, 'addr')] += 1
                elif isnode(value):
                    tagstats[nodetype][(tag, 'node')] += 1
                else:
                    if value >= id0.maxnode:
                        value -= pow(0x100, id0.wordsize)
                    tagstats[nodetype][(tag, value)] += 1
            else:
                tagstats[nodetype][(tag, 'string')] += 1
        else:
            print("??? strange, expected shorter key - %s" % k)
            return

    def isaddress(addr):
        for s in segs:
            if s.startea <= addr < s.startea+s.size:
                return True

    def isnode(addr):
        return id0.nodebase <= addr <= id0.maxnode

    def processbitfieldvalue(v):
        nodetype[v._nodeid] = 'bitfieldvalue'

    def processbitfieldmask(m):
        nodetype[m._nodeid] = 'bitfieldmask'

        for m in m:
            processbitfieldvalue(m)

    def processbitfield(id0, node):
        nodetype[node] = 'bitfield'

        b = idblib.Bitfield(id0, node)
        for m in b:
            processbitfieldmask(m)


    def processenummember(m):
        nodetype[m._nodeid] = 'enummember'

    def processenums(id0, node):
        nodetype[node] = 'enum'

        e = idblib.Enum(id0, node)
        if e.flags&1:
            processbitfield(id0, node)
            return

        for m in e:
            processenummember(m)

    def processstructmember(m, typename):
        nodetype[m._nodeid] = typename

    def processstructs(id0, node, typename):
        nodetype[node] = typename
        s = idblib.Struct(id0, node)

        for m in s:
            processstructmember(m, typename+"member")

    def processscripts(id0, node):
        nodetype[node] = 'script'

    def processaddr(id0, cur):
        k = id0.decodekey(cur.getkey())
        if len(k)==4 and k[2:4] == (b'A', 2):
            nodetype[id0.int(cur)-1] = 'hexrays'

        addstat('addr', k)

    def processfunc(id0, funcspec):
        p = idblib.IdaUnpacker(id0.wordsize, funcspec)

        funcstart = p.nextword()
        funcsize = p.nextword()
        flags = p.next16()
        if flags is None:
            return
        if flags&0x8000:   # is tail
            return

        node = p.nextword()

        if node<0xFFFFFF and node!=0:
            processstructs(id0, node + id0.nodebase, "frame")

    def processimport(id0, node):
        print("imp %08x" % node)
        startkey = id0.makekey(node+1, 'A')
        endkey = id0.makekey(node+1, 'B')
        cur = id0.btree.find('ge', startkey)
        while cur.getkey() < endkey:
            dllnode = id0.int(cur)
            nodetype[dllnode] = 'import'
            cur.next()


    # mark enums, structs, scripts.
    enumlist(id0, '$ enums', processenums)
    enumlist(id0, '$ structs', lambda id0, node : processstructs(id0, node, "struct"))
    enumlist(id0, '$ scriptsnippets', processscripts)
    enumlist(id0, '$ imports', processimport)

    # enum functions, scan for stackframes
    funcsnode = id0.nodeByName('$ funcs')
    startkey = id0.makekey(funcsnode, 'S')
    endkey = id0.makekey(funcsnode, 'T')
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        processfunc(id0, cur.getval())
        cur.next()

    clinode = id0.nodeByName('$ cli')
    if clinode:
        for letter in "ABCDEFGHIJKMcio":
            startkey = id0.makekey(clinode, letter)
            endkey = id0.makekey(clinode, chr(ord(letter)+1))
            cur = id0.btree.find('ge', startkey)
            while cur.getkey() < endkey:
                nodetype[id0.int(cur)] = 'cli.'+letter
                cur.next()


    # enum addresses, scan for hex-rays nodes
    startkey = b'.'
    endkey = id0.makekey(id0.nodebase)
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        processaddr(id0, cur)
        cur.next()

    # addresses above node list
    startkey = id0.makekey(id0.maxnode+1)
    endkey = b'/'
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        processaddr(id0, cur)
        cur.next()

    # scan for unmarked nodes
    #  $ fr[0-9a-f]+\.\w+
    #  $ fr[0-9a-f]+\. [rs]
    #  $ F[0-9A-F]+\.\w+
    #  $ Stack of \w+
    #  Stack[0000007C]
    #  xrefs to \w+

    startkey = id0.makekey(id0.nodebase)
    endkey = id0.makekey(id0.maxnode+1)
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        k = id0.decodekey(cur.getkey())
        node = k[1]
        if node not in nodetype:
            nodetype[node] = "unknown"
        if nodetype[node] == "unknown" and k[2] == b'N':
            name = cur.getval().rstrip(b'\x00')
            if re.match(br'\$ fr[0-9a-f]+\.\w+$', name):
                name = 'fr-type-functionframe'
            elif re.match(br'\$ fr[0-9a-f]+\. [rs]$', name):
                name = 'fr-type-functionframe'
            elif re.match(br'\$ F[0-9A-F]+\.\w+$', name):
                name = 'F-type-functionframe'
            elif name.startswith(b'Stack of '):
                name = 'stack-type-functionframe'
            elif name.startswith(b'Stack['):
                name = 'old-stack-type-functionframe'
            elif name.startswith(b'xrefs to '):
                name = 'old-xrefs'
            else:
                name = name.decode('utf-8', 'ignore')
            nodetype[node] = name

        cur.next()

    # output node classification
    if args.verbose:
        for k, v in sorted(nodetype.items(), key=lambda kv:kv[0]):
            print("%08x: %s" % (k, v))

    # summarize tags per nodetype
    startkey = id0.makekey(id0.nodebase)
    endkey = id0.makekey(id0.maxnode+1)
    cur = id0.btree.find('ge', startkey)
    while cur.getkey() < endkey:
        k = id0.decodekey(cur.getkey())
        node = k[1]
        nt = nodetype[node]

        addstat(nt, k)

        cur.next()

    # output tag statistics
    for nt, ntstats in sorted(tagstats.items(), key=lambda kv:kv[0]):
        print("====== %s =====" % nt)
        for k, v in ntstats.items():
            if len(k)==1:
                print("%5d - %s" % (v, k[0]))
            elif len(k)==2 and type(k[1])==type(1):
                print("%5d - %s %8x" % (v, k[0], k[1]))
            elif type(k[1])==type(1):
                print("%5d - %s %8x %s" % (v, k[0], k[1], k[2:]))
            else:
                print("%5d - %s %s %s" % (v, k[0], k[1], k[2:]))


def processid0(args, id0):
    if args.info:
        dumpinfo(id0)

    if args.pagedump:
        id0.btree.pagedump()

    if args.query:
        for query in args.query:
            id0query(args, id0, query)
    elif args.id0:
        id0.btree.dump()
    elif args.inc:
        c = id0.btree.find('ge', b'')
        enumeratecursor(args, c, False, lambda c:printent(args, id0, c))
    elif args.dec:
        c = id0.btree.find('le', b'\x80')
        enumeratecursor(args, c, False, lambda c:printent(args, id0, c))


def hexascdumprange(id1, a, b):
    line = asc = ""
    for ea in range(a, b):
        if len(line)==0:
            line = "%08x:" % ea
        byte = id1.getFlags(ea)&0xFF
        line += " %02x" % byte
        asc += chr(byte) if 32<byte<127 else '.'

        if len(line) == 9 + 3*16:
            line += " " + asc
            print(line)
            line = asc = ""
    if len(line):
        while len(line) < 9 + 3*16:
            line += "   "
        line += " " + asc
        print(line)


def saverange(id1, a, b, fh):
    buf = bytes()
    for ea in range(a, b):
        byte = id1.getFlags(ea)&0xFF
        buf += struct.pack("B", byte)

        if len(buf) == 65536:
            fh.write(buf)
            buf = bytes()

    if buf:
        fh.write(buf)


def processid1(args, id1):
    if args.id1:
        id1.dump(args.verbose)
    elif args.dump or args.dumpraw:
        m = re.match(r'^(\d\w*)-(\d\w*)?$', args.dump or args.dumpraw)
        if not m:
            raise Exception("--dump requires a byte range")
        a = int(m.group(1), 0)
        b = int(m.group(2), 0)

        if args.dumpraw:
            saverange(id1, a, b, stdout)
        else:
            hexascdumprange(id1, a, b)


def processid2(args, id2):
    pass


def processnam(args, nam):
    pass


def processtil(args, til):
    pass


def processseg(args, seg):
    pass


def processidb(args, idb):
    if args.verbose > 1:
        print("magic=%s, filever=%d" % (idb.magic, idb.fileversion))
        for i in range(6):
            comp, ofs, size, checksum = idb.getsectioninfo(i)
            if ofs:
                part = idb.getpart(i)
                print("%2d: %02x, %08x %8x [%08x]:  %s" % (i, comp, ofs, size, checksum, hexdump(part.read(256))))

    nam = idb.getsection(idblib.NAMFile)
    id0 = idb.getsection(idblib.ID0File)
    id1 = idb.getsection(idblib.ID1File)
    processid0(args, id0)
    processid1(args, id1)
    processid2(args, idb.getsection(idblib.ID2File))
    processnam(args, nam)
    processtil(args, idb.getsection(idblib.TILFile))
    processseg(args, idb.getsection(idblib.SEGFile))

    if args.names:
        dumpnames(args, id0, nam)
    if args.classify:
        classifynodes(args, id0)

    if args.scripts:
        enumlist(id0, '$ scriptsnippets', dumpscript)
    if args.structs:
        enumlist(id0, '$ structs', dumpstruct)
    if args.enums:
        enumlist(id0, '$ enums', dumpenum)
    if args.funcdirs:
        listfuncdirs(id0)
    if args.imports:
        enumlist(id0, '$ imports', dumpimport)
    if args.segs:
        listsegments(id0)


def _read_source_identity(srcid0):
    """Read the identity-layer records (Root Node + $ loader name node)
    from the ID0 btree of a healthy database.

    Returns (root_nid, loader_nid, {key_bytes: value_bytes}).
    """
    fmt = '>' + srcid0.fmt
    ws = srcid0.wordsize
    recs = {}
    ids = {}
    for name in ('Root Node', '$ loader name'):
        nid = srcid0.nodeByName(name)
        if not nid:
            raise ValueError('source database has no %r node' % name)
        ids[name] = nid
        prefix = b'.' + struct.pack(fmt, nid)
        cur = srcid0.btree.find('ge', prefix)
        while cur and not cur.eof() and cur.getkey()[:1] == b'.' \
                and cur.getkey()[1:1 + ws] == prefix[1:]:
            recs[cur.getkey()] = cur.getval()
            cur.next()
    return ids['Root Node'], ids['$ loader name'], recs


def do_repair(damaged_path, output_path, source_path=None, input_file=None):
    """Repair a damaged v950 database by rebuilding its identity layer.

    The identity records come from a healthy v950 database of the same
    architecture and file format (source_path, via --dump92).  Its
    Root Node and $ loader name node records replace the damaged
    ones; the original-file records (V path, S;1302 md5, S;1349 sha256)
    are dropped because they describe the source binary, not the
    damaged one.  The loader node of the damaged database (raw-binary
    pattern, N record only) is replaced by the identical source
    records.  All other node records and name mappings are kept,
    sections 1..5 are copied verbatim.  The source and damaged files
    are never modified.

    If input_file (the original binary) is given, its path, MD5 and
    SHA-256 are written as the V, S;1302 and S;1349 records.
    """
    if source_path is None:
        raise ValueError('--repair requires an identity source '
                         'database (--dump92)')
    if not os.path.exists(source_path):
        raise ValueError('identity source %s not found' % source_path)
    if input_file is not None and not os.path.isfile(input_file):
        raise ValueError('input file %s not found' % input_file)

    with open(source_path, 'rb') as sfh:
        src = idblib.IDBFile(sfh)
        if src.fileversion != 950:
            raise ValueError('source %s is v%d, expected v950'
                             % (source_path, src.fileversion))
        srcid0 = src.getsection(idblib.ID0File)
        if srcid0 is None:
            raise ValueError('source %s has no ID0 section' % source_path)
        src_root, src_loader, srcrecs = _read_source_identity(srcid0)
        src.close()

    with open(damaged_path, 'rb') as fh:
        damaged = idblib.IDBFile(fh)
        id0 = damaged.getsection(idblib.ID0File)
        if id0 is None:
            raise ValueError('damaged database has no ID0 section')

        fmt = '>' + id0.fmt
        ws = id0.wordsize
        root_id = id0.nodebase + 0x2
        loader_id = id0.nodebase + 0x50
        if src_root != root_id:
            raise ValueError('source Root Node is 0x%x, expected 0x2'
                             % (src_root - id0.nodebase))

        def key_nodeid(key):
            if key[:1] != b'.' or len(key) < 1 + ws:
                return None
            return struct.unpack(fmt, key[1:1 + ws])[0]

        def remap(key, old, new):
            if key_nodeid(key) != old:
                return key
            d = id0.decodekey(key)
            tag = d[2]
            if isinstance(tag, bytes):
                tag = tag.decode('utf-8')
            return id0.makekey(new, tag, d[3]) if len(d) == 4 \
                else id0.makekey(new, tag)

        # Keep everything except the damaged identity layer: node
        # records under Root and the loader node, and the (lost)
        # 'Root Node' name mapping.  The '$ loader name' mapping is
        # intact in the damaged database and is kept as-is.
        records = {}
        dropped = 0
        cursor = id0.btree.find('ge', b'')
        if cursor:
            while not cursor.eof():
                key = cursor.getkey()
                if key_nodeid(key) in (root_id, loader_id) or \
                        key == b'NRoot Node':
                    dropped += 1
                    cursor.next()
                    continue
                records[key] = cursor.getval()
                cursor.next()

        # Add the healthy records, dropping the original-file records
        # that describe the source binary.
        added = 0
        for key, value in srcrecs.items():
            d = id0.decodekey(key)
            if len(d) == 3 and d[2] in (b'V', 'V'):
                continue
            if len(d) == 4 and d[2] in (b'S', 'S') and d[3] in (1302, 1349):
                continue
            key = remap(key, src_loader, loader_id)
            records[key] = value
            added += 1

        # Name mapping for the Root Node (value is the little-endian
        # absolute nodeid).
        records[b'NRoot Node'] = struct.pack('<' + id0.fmt, root_id)

        # Pin the Root Node version fields to 9.5, whatever the source
        # database's content version was (e.g. a 9.3 DB in a 9.5
        # container).
        records[id0.makekey(root_id, 'A', -1)] = struct.pack(
            '<' + id0.fmt, 950)
        records[id0.makekey(root_id, 'S', 1303)] = b'9.5\x00'

        # The original-file records (V, S;1302, S;1349) were dropped
        # above; without V IDA tools consider the database not open.
        # With the original binary available, restore all three,
        # otherwise use a placeholder name derived from the output.
        if input_file is not None:
            md5, sha256 = hashlib.md5(), hashlib.sha256()
            with open(input_file, 'rb') as ifh:
                for chunk in iter(lambda: ifh.read(1 << 20), b''):
                    md5.update(chunk)
                    sha256.update(chunk)
            name = os.path.abspath(input_file)
            records[id0.makekey(root_id, 'S', 1302)] = md5.digest()
            records[id0.makekey(root_id, 'S', 1349)] = sha256.digest()
        else:
            name = os.path.splitext(os.path.basename(output_path))[0]
        records[id0.makekey(root_id, 'V')] = name.encode('utf-8') + b'\x00'

        items = sorted(records.items())

        with open(output_path, 'wb') as out:
            writer = idbwrite.IDBWriter(out, fileversion=950,
                                        magic=damaged.magic,
                                        header_value=damaged.header_value)

            id0_writer = writer.allocatesection(idblib.ID0File,
                                                compression=3, pagesize=8192)
            for key, value in items:
                id0_writer.write(key, value)
            id0_writer.close()

            for index in range(1, 6):
                cls = (idblib.ID1File, idblib.NAMFile, idblib.SEGFile,
                       idblib.TILFile, idblib.ID2File)[index - 1]
                part = damaged.getstoredpart(index)
                if part is None:
                    continue
                section_writer = writer.allocatesection(cls, compression=3)
                while True:
                    chunk = part.read(1024 * 1024)
                    if not chunk:
                        break
                    section_writer.write(chunk)
                section_writer.close()

            writer.close()

        damaged.close()

    print("Repaired %s -> %s (source %s; records: %d kept, %d dropped, "
          "%d added)" % (damaged_path, output_path, source_path,
                        len(records), dropped, added))


def processfile(args, filetypehint, fh):
    class DummyIDB:
        def __init__(idb, args):
            if args.i64:
                idb.magic = 'IDA2'
            elif args.i32:
                idb.magic = 'IDA1'
            else:
                idb.magic = None

    try:
        magic = fh.read(64)
        fh.seek(-64, 1)
        if magic.startswith(b"Va") or magic.startswith(b"VA"):
            idb = DummyIDB(args)
            if filetypehint == 'id1':
                processid1(args, idblib.ID1File(idb, fh))
            elif filetypehint == 'nam':
                processnam(args, idblib.NAMFile(idb, fh))
            elif filetypehint == 'seg':
                processseg(args, idblib.SEGFile(idb, fh))
            else:
                print("unknown VA type file: %s" % hexdump(magic))
        elif magic.startswith(b"IDAS"):
            processid2(args, idblib.ID2File(DummyIDB(args), fh))
        elif magic.startswith(b"IDATIL"):
            processtil(args, idblib.ID2File(DummyIDB(args), fh))
        elif magic.startswith(b"IDA"):
            processidb(args, idblib.IDBFile(fh))
        elif magic.find(b'B-tree v') > 0:
            processid0(args, idblib.ID0File(DummyIDB(args), fh))

        return True

    except Exception as e:
        print("ERROR %s" % e)
        if args.debug:
            raise
        return False


def recover_database(args, basepath, dbfiles):
    processidb(args, idblib.RecoverIDBFile(args, basepath, dbfiles))


def DirEnumerator(args, path):
    """
    Enumerate all files / links in a directory,
    optionally recursing into subdirectories,
    or ignoring links.
    """
    haveerror = False
    for d in os.scandir(path):
        try:
            if d.name == '.' or d.name == '..':
                pass
            elif d.is_symlink() and args.skiplinks:
                pass
            elif d.is_file():
                yield d.path
            elif d.is_dir() and args.recurse:
                for f in DirEnumerator(args, d.path):
                    yield f
        except Exception as e:
            print("EXCEPTION %s accessing %s/%s" % (e, path, d.name))
            haveerror = True

    return not haveerror

def EnumeratePaths(args, paths):
    """
    Enumerate all paths, files from the commandline
    optionally recursing into subdirectories.
    """
    haveerror = False
    for fn in paths:
        try:
            # 3 - for ftp://, 4 for http://, 5 for https://
            if fn.find("://") in (3, 4, 5):
                yield fn
            if os.path.islink(fn) and args.skiplinks:
                pass
            elif os.path.isdir(fn) and args.recurse:
                for f in DirEnumerator(args, fn):
                    yield f
            elif os.path.isfile(fn):
                yield fn
        except Exception as e:
            print("EXCEPTION %s accessing %s" % (e, fn))
            haveerror = True

    return not haveerror

def filetype_from_name(fn):
    i = max(fn.rfind('.'), fn.rfind('/'))
    return fn[i + 1:].lower()


def isv2name(name):
    return name.lower() in ('$segregs.ida', '$segs.ida', '0.ida', '1.ida', 'ida.idl', 'names.ida')


def isv3ext(ext):
    return ext.lower() in ('.id0', '.id1', '.id2', '.nam', '.til')


def xlatv2name(name):
    oldnames = {
        '$segregs.ida': 'reg',
        '$segs.ida': 'seg',
        '0.ida': 'id0',
        '1.ida': 'id1',
        'ida.idl': 'idl',
        'names.ida': 'nam',
    }

    return oldnames.get(name.lower())


def main():
    parser = argparse.ArgumentParser(description='idbtool - print info from hex-rays IDA .idb and .i64 files',
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="""
idbtool can process complete .idb and .i64 files, but also naked .id0, .id1, .nam, .til files.
All versions since IDA v2.0 are supported.

Queries start with an optional operator: <,<=,>,>=,==.
Followed by either a name or address or nodeid.
Addresses are specified as a sequence of hexadecimal charaters.
Nodeid's may be specified either as the full node id, starting with ff00,
or starting with a '_'.
Names are anything which can be found under the name tree in the database.

After the name/addr/node there is optionally a slash, followed by a node tag,
and another slash, followed by a index or hash string.

Multiple queries can be specified, terminated by another option, or `--`.
Add `-v` for pretty printed keys and values.

Examples:

  idbtool -v --query "$ user1;S;0" -- x.idb
  idbtool -v --limit 4 --query ">#0xa" -- x.idb
  idbtool -v --limit 5 --query ">Root Node;S;0" -- x.idb
  idbtool -v --limit 10 --query ">Root Node;S" -- x.idb
  idbtool -v --query ".0xff000001;N" -- x.idb
""")
    parser.add_argument('--verbose', '-v', action='count', default=0)
    parser.add_argument('--recurse', '-r', action='store_true', help='recurse into directories')
    parser.add_argument('--skiplinks', '-L', action='store_true', help='skip symbolic links')
    parser.add_argument('--filetype', '-t', type=str, help='specify filetype when loading `naked` id1,nam or seg files')
    parser.add_argument('--i64', '-i64', action='store_true', help='specify that `naked` file is from a 64 bit database')
    parser.add_argument('--i32', '-i32', action='store_true', help='specify that `naked` file is from a 32 bit database')

    parser.add_argument('--names', '-n', action='store_true', help='print names')
    parser.add_argument('--scripts', '-s', action='store_true', help='print scripts')
    parser.add_argument('--structs', '-u', action='store_true', help='print structs')
    # parser.add_argument('--comments', '-c', action='store_true', help='print comments')
    parser.add_argument('--enums', '-e', action='store_true', help='print enums and bitfields')
    parser.add_argument('--imports', action='store_true', help='print imports')
    parser.add_argument('--segs', action='store_true', help='print segments')
    parser.add_argument('--funcdirs', action='store_true', help='print function dirs (folders)')
    parser.add_argument('--info', '-i', action='store_true', help='database info')
    parser.add_argument('--inc', action='store_true', help='dump id0 records by cursor increment')
    parser.add_argument('--dec', action='store_true', help='dump id0 records by cursor decrement')
    parser.add_argument('--id0', "-id0", action='store_true', help='dump id0 records, by walking the page tree')
    parser.add_argument('--id1', "-id1", action='store_true', help='dump id1 records')
    parser.add_argument('--dump', type=str, help='hexdump id1 bytes', metavar='FROM-UNTIL')
    parser.add_argument('--dumpraw', type=str, help='output id1 bytes', metavar='FROM-UNTIL')
    parser.add_argument('--pagedump', "-d", action='store_true', help='dump all btree pages, including any that might have become inaccessible due to datacorruption.')
    parser.add_argument('--classify', action='store_true', help='Classify nodes found in the database.')

    parser.add_argument('--query', "-q", type=str, nargs='*', help='search the id0 file for a specific record.')
    parser.add_argument('--limit', '-m', type=int, help='Max nr of records to return for a query.')

    parser.add_argument('--recover', action='store_true', help='recover idb from unpacked files, of v2 database')
    parser.add_argument('--debug', action='store_true')
    parser.add_argument('--repair', action='store_true', help='repair identity layer of damaged v950 database')
    parser.add_argument('--output', '-o', type=str, default=None, help='output file path for --repair')
    parser.add_argument('--dump92', type=str, default=None,
                        help='path to a healthy v950 database of the same '
                        'architecture; identity source for --repair '
                        '(required with --repair)')

    parser.add_argument('--input-file', type=str, default=None,
                        help='original binary; with --repair, restores the '
                        'input path and MD5/SHA-256 records')

    parser.add_argument('FILES', type=str, nargs='*', help='Files')

    args = parser.parse_args()

    haveerror = False
    if args.repair:
        if not args.FILES:
            parser.error("--repair requires a file argument")
        if not args.output:
            parser.error("--repair requires --output")
        if not args.dump92:
            parser.error("--repair requires --dump92 (identity source "
                         "database)")
        input_path = args.FILES[0]
        output_path = args.output
        dump_path = args.dump92
        do_repair(input_path, output_path, dump_path, args.input_file)
        return

    if args.FILES:
        dbs = dict()

        for fn in EnumeratePaths(args, args.FILES):
            basepath, filename = os.path.split(fn)
            if isv2name(filename):
                d = dbs.setdefault(basepath, dict())
                d[xlatv2name(filename)] = fn
                print("%s -> %s : %s" % (xlatv2name(filename), basepath, filename))
            else:
                basepath, ext = os.path.splitext(fn)
                if isv3ext(ext):
                    d = dbs.setdefault(basepath, dict())
                    d[ext.lower()] = fn

            if not args.dumpraw:
                print("\n==> " + fn + " <==\n")

            try:
                filetype = args.filetype or filetype_from_name(fn)
                with open(fn, "rb") as fh:
                    if not processfile(args, filetype, fh):
                        haveerror = True
            except Exception as e:
                print("ERROR: %s" % e)
                if args.debug:
                    raise
                haveerror = True

        if args.recover:
            for basepath, dbfiles in dbs.items():
                if len(dbfiles) > 1:
                    try:
                        print("\n==> " + basepath + " <==\n")
                        recover_database(args, basepath, dbfiles)
                    except Exception as e:
                        print("ERROR: %s" % e)
                    haveerror = True
    else:
        print("==> STDIN <==")
        if not processfile(args, args.filetype, sys.stdin.buffer):
            haveerror = True

    return 1 if haveerror else 0

if __name__ == '__main__':
    sys.exit(main())
