#!/usr/bin/env python3
"""Bridge a guest's xenkd to the debugger, over UDP from dom0.

xenkd gives KDNET a network card made of two rings of Ethernet frames in guest memory (see xenkd/xenkd_shm.h). The
bridge maps the rings and is the network on the other end: it answers the guest's ARP, and carries KDNET's UDP between
the guest and the debugger. The guest sees the debugger at --destination, on a private network; where the debugger
really runs is the second argument. Attach with `windbg -k net:port=<port>,key=<key>`, using that argument's port.

The bridge follows the domain across reboots, and can be restarted without losing the debug session.

If dom0 can't reach the debugger, but the debug host can reach dom0 over ssh, give "-" as the debugger, and let
xenkd-relay.py start the bridge from the debug host. The datagrams then go over the bridge's stdin and stdout, and it
exits with the ssh session.

Run in dom0 as root. Needs CFFI 1.9.1 or later, xenstore-read, xenstore-list, libxenforeignmemory, libxendevicemodel
and libxenevtchn.
"""

import argparse
import contextlib
import errno
import hashlib
import hmac
import mmap
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time
import uuid
from typing import (
    Any,
    Dict,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
    cast,
)

from cffi import FFI

# Annotations stick to what Python 3.6 evaluates: typing's generics, and classes defined before their use, quoted only
# where a class names itself. A CFFI pointer or library whose type adds nothing is CData.
CData = Any
# A host and port.
Address = Tuple[str, int]
# A mapping of guest pages: its address in dom0, and how many pages.
PageMapping = Tuple[CData, int]

# The largest Ethernet frame (without FCS) that xenkd sends or accepts (XENKD_MAX_FRAME).
MAX_FRAME = 1514
# How often to check whether the domain was rebooted or destroyed.
DOMAIN_CHECK_INTERVAL = 2.0
# A UUID, as given on the command line or found in xenstore.
UUID_FORMAT = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", re.IGNORECASE)
# Only XAPI hosts (XenServer, XCP-ng) have it.
XAPI_INVENTORY = "/etc/xensource-inventory"
# While attached, poll the rings every POLL_INTERVAL, or continuously while the guest is expected to send: for
# REPLY_SPIN after passing it a frame, and BURST_SPIN after each frame from it. KDNET answers a request within tens of
# microseconds, with a burst of frames about 10 us apart; the debugger takes over 100 us to answer, during which the
# bridge waits on its socket. --fast spins for FAST_SPIN after either, which saves waking up for each of the
# debugger's answers.
POLL_INTERVAL = 0.005
REPLY_SPIN = 0.0002
BURST_SPIN = 0.00005
FAST_SPIN = 0.05

# Xen uses 4 KiB pages; shared-memory geometry and signature come from the CFFI declarations below.
PAGE_SIZE = 4096
# For mapping guest memory. Python's mmap has no PROT_* on Windows, where only the tests run: use Linux's values there.
if sys.platform == "win32":
    PROT_READ_WRITE = 0x1 | 0x2
else:
    PROT_READ_WRITE = mmap.PROT_READ | mmap.PROT_WRITE
INDEX_MASK = 0xFFFFFFFF
# Rendezvous v1 (XENKD_DEFAULT_IO_PORT / XENKD_IO_DETACH). A port change is an explicit choice on both ends.
DEFAULT_IO_PORT = 0xEC
IO_DETACH = 0xFFFFFFFF
# What a read from an I/O port nobody handles returns: all ones.
UNCLAIMED_READ = 0xFFFFFFFFFFFFFFFF
# Give Xen time to consume responses before freeing the server and its event channels.
DRAIN_TIMEOUT = 1.0

ETHERTYPE_IPV4 = b"\x08\x00"
ETHERTYPE_ARP = b"\x08\x06"
IPPROTO_UDP = 17
DHCP_SERVER_PORT = 67
ARP_REQUEST = 1
ARP_REPLY = 2
# What the guest sees as the MAC of every other host (locally administered).
PROXY_MAC = b"\x02\x00\x00\x6b\x64\x00"
# The debugger's address as the guest sees it, as Enable-XenKd.ps1 sets it by default (-HostIp and -Port). Link-local,
# since the network between the guest and the bridge is a private link, and in 169.254.0.0/24, which automatic
# addressing never assigns (RFC 3927): Windows can't give itself this address.
DEFAULT_DESTINATION = "169.254.0.1:5364"

# On stdin and stdout, each datagram follows its length. xenkd-relay.py has the other end: keep the two the same.
STREAM_HEADER = struct.Struct("!H")
# How much to hold while stdout is stalled, before dropping datagrams: a full TX ring fits. More would only fill up with
# stale retransmissions.
STREAM_BUFFER = 65536


def log(message: str) -> None:
    try:
        print(message, file=sys.stderr, flush=True)
    except OSError:
        # The terminal went away (SIGHUP): losing the message beats failing an operation, or the cleanup after it.
        pass


def describe_frame(frame: bytes) -> str:
    """One line about a frame, for --verbose."""
    ethertype = frame[12:14]
    if ethertype == ETHERTYPE_ARP and len(frame) >= 42:
        source = socket.inet_ntoa(frame[28:32])
        destination = socket.inet_ntoa(frame[38:42])
        what = "ARP %s > %s" % (source, destination)
    elif ethertype == ETHERTYPE_IPV4 and len(frame) >= 34:
        source = socket.inet_ntoa(frame[26:30])
        destination = socket.inet_ntoa(frame[30:34])
        what = "IPv4 proto %d %s > %s" % (frame[23], source, destination)
    else:
        what = "ethertype %s" % ethertype.hex()
    return "%s, %d bytes" % (what, len(frame))


def query(*command: str) -> Optional[str]:
    """Run a command, and return its output, or None if it fails or prints nothing."""
    result = subprocess.run(
        command,
        # Ours may be the stream to the debugger.
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        universal_newlines=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def read_domain(domid: Union[int, str], key: str) -> Optional[str]:
    """A domain's UUID (key "vm", which holds /vm/<uuid>) or name (key "name"), or None."""
    value = query("xenstore-read", "/local/domain/%s/%s" % (domid, key))
    if value and key == "vm":
        return value.rsplit("/", 1)[-1].lower()
    return value


def find_domains(key: str, value: str) -> List[int]:
    """The domids of the running domains, other than dom0, whose UUID or name (key) is value."""
    domids = (query("xenstore-list", "/local/domain") or "").split()
    return [int(d) for d in domids if d != "0" and read_domain(d, key) == value]


def resolve_domain(domain: str, key: str) -> str:
    """The UUID or name (key) to follow the domain by, given its UUID, domid or name."""
    if domain.isdigit():
        domids = [int(domain)]
    elif UUID_FORMAT.match(domain):
        domain = domain.lower()
        if key == "vm":
            return domain
        domids = find_domains("vm", domain)
    else:
        if key == "name":
            return domain
        domids = find_domains("name", domain)
    if len(domids) > 1:
        raise SystemExit(
            "domains %s are all named %s: give the UUID of one"
            % (", ".join(str(domid) for domid in domids), domain)
        )
    value = None
    if domids:
        value = read_domain(domids[0], key)
    what = "UUID" if key == "vm" else "name"
    if value is None:
        raise SystemExit(
            "no running domain %s (give its %s to wait for it to start)"
            % (domain, what)
        )
    log("following domain %s by its %s %s" % (domain, what, value))
    return value


def claim_domain(value: str) -> Optional[socket.socket]:
    """Fail if another bridge follows the domain with this UUID or name, as two would fight over the guest's rings. An
    ssh connection that died without a word can leave one behind. The claim holds until the returned socket closes."""
    if sys.platform == "win32":
        # Only the tests run there.
        return None
    claim = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    # An abstract address: it leaves no file, and goes away with the process. Hashed to fit, whatever the name.
    digest = hashlib.sha256(os.fsencode(value)).hexdigest()
    try:
        claim.bind("\0xenkd-bridge-" + digest)
    except OSError as e:
        claim.close()
        if e.errno != errno.EADDRINUSE:
            raise
        raise SystemExit(
            "another bridge is already following domain %s: stop it first" % value
        )
    return claim


def kdnet_mac(smbios_uuid: str) -> bytes:
    """The MAC KDNET gives itself: an HMAC of the SMBIOS UUID (the domain's), locally administered."""
    digest = hmac.new(b"MAC_KEY\0", uuid.UUID(smbios_uuid).bytes, hashlib.sha256)
    mac = bytearray(digest.digest()[:6])
    # Unicast (bit 0 clear) and locally administered (bit 1 set).
    mac[0] = (mac[0] & 0xFE) | 0x02
    return bytes(mac)


class Domain:
    """Follow a guest's identity without acquiring its console."""

    def __init__(self, key: str, value: str) -> None:
        """Follow the domain whose UUID (key "vm") or name (key "name") is value."""
        self.key, self.value = key, value
        self.domid: Optional[int] = None
        self.status: Optional[str] = None
        self.next_check = 0.0

    def set_status(self, status: str) -> None:
        # Log state changes only, not every check.
        if status != self.status:
            self.status = status
            log(status)

    def poll(self) -> bool:
        """Return True when the domain changes, including disappearance."""
        now = time.monotonic()
        if now < self.next_check:
            return False
        self.next_check = now + DOMAIN_CHECK_INTERVAL

        if self.domid is not None and read_domain(self.domid, self.key) == self.value:
            return False
        old = self.domid
        domids = find_domains(self.key, self.value)
        if not domids:
            self.domid = None
            self.set_status("waiting for domain %s..." % self.value)
        else:
            if len(domids) != 1:
                raise SystemExit("multiple domains match %s: %s" % (self.value, domids))
            self.domid = domids[0]
            self.set_status("following domain %s" % self.domid)
        return old != self.domid

    def lose(self) -> None:
        """Forget the domain after an error showing it's gone, and look for it again right away."""
        self.domid = None
        self.next_check = 0.0

    def time_to_poll(self) -> float:
        """How long until poll() has something to check."""
        return max(0.0, self.next_check - time.monotonic())


# ABI declarations from include-dom0/{xenforeignmemory,xendevicemodel}.h and include-lib/xenevtchn.h.
# Keep handles opaque and own mappings explicitly: garbage collection must never decide when a guest can reuse pages.
ffi = FFI()
ffi.cdef(
    """
    typedef uint16_t domid_t;
    typedef uint16_t ioservid_t;
    typedef uint32_t evtchn_port_t;
    typedef int xenevtchn_port_or_error_t;
    typedef unsigned long xen_pfn_t;
    struct xentoollog_logger;
    typedef struct xenforeignmemory_handle xenforeignmemory_handle;
    typedef struct xenforeignmemory_resource_handle xenforeignmemory_resource_handle;
    typedef struct xendevicemodel_handle xendevicemodel_handle;
    typedef struct xenevtchn_handle xenevtchn_handle;

    xenforeignmemory_handle *xenforeignmemory_open(
        struct xentoollog_logger *logger, unsigned int open_flags);
    int xenforeignmemory_close(xenforeignmemory_handle *fmem);
    void *xenforeignmemory_map(xenforeignmemory_handle *fmem, uint32_t dom,
        int prot, size_t pages, const xen_pfn_t arr[], int err[]);
    int xenforeignmemory_unmap(xenforeignmemory_handle *fmem,
        void *addr, size_t pages);
    xenforeignmemory_resource_handle *xenforeignmemory_map_resource(
        xenforeignmemory_handle *fmem, domid_t domid, unsigned int type,
        unsigned int id, unsigned long frame, unsigned long nr_frames,
        void **paddr, int prot, int flags);
    int xenforeignmemory_unmap_resource(xenforeignmemory_handle *fmem,
        xenforeignmemory_resource_handle *fres);

    xendevicemodel_handle *xendevicemodel_open(
        struct xentoollog_logger *logger, unsigned int open_flags);
    int xendevicemodel_close(xendevicemodel_handle *dmod);
    int xendevicemodel_create_ioreq_server(xendevicemodel_handle *dmod,
        domid_t domid, int handle_bufioreq, ioservid_t *id);
    int xendevicemodel_destroy_ioreq_server(xendevicemodel_handle *dmod,
        domid_t domid, ioservid_t id);
    int xendevicemodel_set_ioreq_server_state(xendevicemodel_handle *dmod,
        domid_t domid, ioservid_t id, int enabled);
    int xendevicemodel_map_io_range_to_ioreq_server(xendevicemodel_handle *dmod,
        domid_t domid, ioservid_t id, int is_mmio, uint64_t start, uint64_t end);

    xenevtchn_handle *xenevtchn_open(
        struct xentoollog_logger *logger, unsigned int flags);
    int xenevtchn_close(xenevtchn_handle *xce);
    int xenevtchn_fd(xenevtchn_handle *xce);
    xenevtchn_port_or_error_t xenevtchn_bind_interdomain(
        xenevtchn_handle *xce, uint32_t domid,
        evtchn_port_t remote_port);
    xenevtchn_port_or_error_t xenevtchn_pending(xenevtchn_handle *xce);
    int xenevtchn_notify(xenevtchn_handle *xce, evtchn_port_t port);
    int xenevtchn_unmask(xenevtchn_handle *xce, evtchn_port_t port);
    """
)

# Constants from include/xen/memory.h and include/xen/hvm/hvm_op.h.
ffi.cdef(
    """
    #define XENMEM_resource_ioreq_server 0
    #define HVM_IOREQSRV_BUFIOREQ_OFF 0
    """
)

# Copied from include/xen/hvm/ioreq.h (MIT; Copyright (c) 2004, Intel Corporation).
# One request per vCPU in the server's shared page; keep this block identical to the header.
IOREQ_CDEF = """
#define IOREQ_READ      1
#define IOREQ_WRITE     0

#define STATE_IOREQ_NONE        0
#define STATE_IOREQ_READY       1
#define STATE_IOREQ_INPROCESS   2
#define STATE_IORESP_READY      3

#define IOREQ_TYPE_PIO          0 /* pio */
#define IOREQ_TYPE_COPY         1 /* mmio ops */
#define IOREQ_TYPE_PCI_CONFIG   2
#define IOREQ_TYPE_TIMEOFFSET   7
#define IOREQ_TYPE_INVALIDATE   8 /* mapcache */

/*
 * VMExit dispatcher should cooperate with instruction decoder to
 * prepare this structure and notify service OS and DM by sending
 * virq.
 *
 * For I/O type IOREQ_TYPE_PCI_CONFIG, the physical address is formatted
 * as follows:
 *
 * 63....48|47..40|39..35|34..32|31........0
 * SEGMENT |BUS   |DEV   |FN    |OFFSET
 */
struct ioreq {
    uint64_t addr;          /* physical address */
    uint64_t data;          /* data (or paddr of data) */
    uint32_t count;         /* for rep prefixes */
    uint32_t size;          /* size in bytes */
    uint32_t vp_eport;      /* evtchn for notifications to/from device model */
    uint16_t _pad0;
    uint8_t state:4;
    uint8_t data_is_ptr:1;  /* if 1, data above is the guest paddr
                             * of the real data to use. */
    uint8_t dir:1;          /* 1=read, 0=write */
    uint8_t df:1;
    uint8_t _pad1:1;
    uint8_t type;           /* I/O type */
};
typedef struct ioreq ioreq_t;
"""
ffi.cdef(IOREQ_CDEF)

# xenkd_shm.h uses Windows types, whose wire widths must be the same on dom0.
ffi.cdef("typedef uint32_t ULONG; typedef uint64_t ULONG64; typedef uint8_t UCHAR;")

# Keep these constants and declarations identical to xenkd_shm.h. CFFI 1.9.1 accepts the literal integer defines;
# the header's C_ASSERTs and the independent wire-layout tests verify the array bounds.
SHM_CDEF = """
#define XENKD_SHM_SIGNATURE 0x02444B58 // Shared-memory protocol identifier; zero is invalid.
#define XENKD_SHM_SLOT_SIZE 2048
#define XENKD_SHM_TX_SLOTS 32 // Guest to dom0.
#define XENKD_SHM_RX_SLOTS 16 // dom0 to guest. Few on purpose: a deep queue only fills up with stale retransmissions.
#define XENKD_SHM_RING_PAGES 24

// Literal array bounds keep these declarations usable by CFFI 1.9.1. The assertions below check the wire geometry.
typedef struct _XENKD_SHM_HEADER {
    // Written by the guest. Signature is 0 while the area is (re)initialized or shut down; Generation changes at every
    // KdInitializeController.
    ULONG Signature;
    ULONG Generation;
    ULONG64 RingGfn[XENKD_SHM_RING_PAGES]; // TX pages, then RX pages. Does not include the header.
    UCHAR Reserved1[0x338];                // 0x400 - 0xC8.

    // Each index in its own cache line.
    ULONG TxProd; // Guest.
    UCHAR Reserved2[60];
    volatile ULONG TxCons; // dom0.
    UCHAR Reserved3[60];
    volatile ULONG RxProd; // dom0.
    UCHAR Reserved4[60];
    ULONG RxCons; // Guest.
    UCHAR Reserved5[60];

    // Written by dom0. The guest uses dom0's fields only while Dom0Generation is Generation and Dom0Heartbeat changes.
    volatile ULONG Dom0Generation; // 0 when detached.
    volatile ULONG Dom0Heartbeat;  // Incremented on every dom0 poll.

    // Zero, for a dom0 event channel later on.
    UCHAR Reserved6[0xAF8]; // PAGE_SIZE - 0x508.
} XENKD_SHM_HEADER, *PXENKD_SHM_HEADER;

typedef struct _XENKD_SHM_SLOT {
    // Read once and checked by the consumer: the other side may be broken.
    volatile ULONG Length;
    UCHAR Data[2044]; // XENKD_SHM_SLOT_SIZE - sizeof(ULONG).
} XENKD_SHM_SLOT, *PXENKD_SHM_SLOT;

typedef struct _XENKD_SHM {
    XENKD_SHM_HEADER Header;               // Page 0.
    XENKD_SHM_SLOT Tx[XENKD_SHM_TX_SLOTS]; // Pages 1-16.
    XENKD_SHM_SLOT Rx[XENKD_SHM_RX_SLOTS]; // Pages 17-24.
} XENKD_SHM, *PXENKD_SHM;
"""
ffi.cdef(SHM_CDEF)
# Literal constants are exposed through a library namespace without looking up C symbols. Use the process handle
# on dom0; an explicit C runtime library also lets the offline tests import this module on Windows.
# Its attributes come from the cdefs above, which type checkers can't see.
cdefs: CData = ffi.dlopen("msvcrt.dll" if sys.platform == "win32" else None)


# What CFFI exposes of the structures declared above, for annotations only: never instantiated, as at run time these
# are CFFI pointers, whose fields read and write Xen's or the guest's memory. Keep them in step with the declarations.
class Ioreq:
    """ioreq_t."""

    addr: int
    data: int
    count: int
    size: int
    vp_eport: int
    state: int
    data_is_ptr: int
    dir: int
    df: int
    type: int


class IoreqPage:
    """ioreq_t *, to the server's request page: one request per vCPU."""

    def __getitem__(self, cpu: int) -> Ioreq: ...


class ShmHeader:
    """PXENKD_SHM_HEADER."""

    Signature: int
    Generation: int
    RingGfn: Sequence[int]
    TxProd: int
    TxCons: int
    RxProd: int
    RxCons: int
    Dom0Generation: int
    Dom0Heartbeat: int


class ShmSlot:
    """XENKD_SHM_SLOT."""

    Length: int
    Data: CData


class ShmSlots:
    """PXENKD_SHM_SLOT, to an array of slots."""

    def __getitem__(self, index: int) -> ShmSlot: ...

    # Quoted: the class doesn't exist yet when Python 3.6 evaluates its own annotations.
    def __add__(self, count: int) -> "ShmSlots": ...


def xen_error(operation: str) -> OSError:
    error = ffi.errno
    return OSError(error, "%s: %s" % (operation, os.strerror(error)))


def xen_check(result: int, operation: str) -> int:
    if result < 0:
        raise xen_error(operation)
    return result


def xen_library(name: str) -> CData:
    return ffi.dlopen("lib%s.so.1" % name)


class ForeignMemory:
    """Guest pages mapped into dom0, through libxenforeignmemory."""

    def __init__(self) -> None:
        self.lib = xen_library("xenforeignmemory")
        self.handle: CData = self.lib.xenforeignmemory_open(ffi.NULL, 0)
        if not self.handle:
            raise xen_error("xenforeignmemory_open")

    def map(self, domid: int, gfns: List[int]) -> CData:
        """Map the guest frames gfns (in this order), writable, and return the address of the first. Either every page
        is mapped, or none is and OSError is raised."""
        count = len(gfns)
        errors = ffi.new("int[]", count)
        address = self.lib.xenforeignmemory_map(
            self.handle,
            domid,
            PROT_READ_WRITE,
            count,
            ffi.new("xen_pfn_t[]", gfns),
            errors,
        )
        if not address:
            error = ffi.errno
            raise OSError(error, "cannot map guest memory: %s" % os.strerror(error))
        for gfn, error in zip(gfns, errors):
            if error:
                self.unmap(address, count)
                error = abs(error)
                raise OSError(
                    error, "cannot map gfn %x: %s" % (gfn, os.strerror(error))
                )
        return address

    def unmap(self, address: CData, pages: int) -> None:
        self.lib.xenforeignmemory_unmap(self.handle, address, pages)

    def map_ioreq(self, domid: int, server_id: int) -> Tuple[CData, IoreqPage]:
        """Map Xen's ioreq resource, which is not an ordinary guest GFN when the server is enabled."""
        address = ffi.new("void **")
        # memory.h: frame_ioreq(0) = 1 (frame 0 is the buffered ring). CFFI cannot declare function-like macros.
        resource = self.lib.xenforeignmemory_map_resource(
            self.handle,
            domid,
            cdefs.XENMEM_resource_ioreq_server,
            server_id,
            1,
            1,
            address,
            PROT_READ_WRITE,
            0,
        )
        if not resource:
            raise xen_error("xenforeignmemory_map_resource")
        return resource, cast(IoreqPage, ffi.cast("ioreq_t *", address[0]))

    def unmap_ioreq(self, resource: CData) -> None:
        xen_check(
            self.lib.xenforeignmemory_unmap_resource(self.handle, resource),
            "xenforeignmemory_unmap_resource",
        )

    def close(self) -> None:
        self.lib.xenforeignmemory_close(self.handle)


class RingError(Exception):
    """The shared area can't be used (any more)."""


class SharedRings:
    """
    dom0's end of xenkd's rings (see xenkd/xenkd_shm.h). GuestLink owns the separate header and ring mappings;
    these pointers are valid only until detach().

    x86 is TSO, so aligned 32-bit loads and stores done in program order are all the ordering needed. dom0's own
    indices are kept here, and only written to the header: the guest can't confuse us by changing them.
    """

    def __init__(self, header: ShmHeader, area: ShmSlots, generation: int) -> None:
        """Attach to a header that GuestLink.announce() has just checked (check_header())."""
        self.expected_signature: int = cdefs.XENKD_SHM_SIGNATURE
        self.tx_slots: int = cdefs.XENKD_SHM_TX_SLOTS
        self.rx_slots: int = cdefs.XENKD_SHM_RX_SLOTS
        self.header = header
        self.tx = area
        # The RX slots follow the TX slots.
        self.rx = area + self.tx_slots
        self.generation = generation

        # Drop anything stale, and rewrite all of our fields before claiming the area, so that a stale write from an
        # earlier attachment is harmless.
        self.tx_cons = header.TxProd
        header.TxCons = self.tx_cons
        self.rx_prod = header.RxCons
        header.RxProd = self.rx_prod
        self.beats = (header.Dom0Heartbeat + 1) & INDEX_MASK
        header.Dom0Heartbeat = self.beats
        header.Dom0Generation = generation

    @staticmethod
    def check_header(header: ShmHeader, generation: int) -> None:
        """
        The complete signature fixes all geometry; generation identifies this initialization.
        """
        signature, actual_generation = header.Signature, header.Generation
        if signature != cdefs.XENKD_SHM_SIGNATURE:
            raise RingError("unsupported shared area signature %08x" % signature)
        if generation == 0 or actual_generation != generation:
            raise RingError(
                "generation %x, not %x as announced" % (actual_generation, generation)
            )

    def check(self) -> None:
        """
        Make sure the guest still uses the area as announced: called before every batch of writes, to keep the
        window in which we could write into pages Windows has reused as small as possible.
        """
        signature = self.header.Signature
        generation = self.header.Generation
        if signature != self.expected_signature or generation != self.generation:
            raise RingError(
                "the guest let go of it (signature %08x, generation %x)"
                % (signature, generation)
            )

    def receive(self) -> List[bytes]:
        """Heartbeat, and take the frames the guest sent."""
        self.check()
        self.beats = (self.beats + 1) & INDEX_MASK
        self.header.Dom0Heartbeat = self.beats
        prod = self.header.TxProd
        if prod == self.tx_cons:
            return []
        if (prod - self.tx_cons) & INDEX_MASK > self.tx_slots:
            raise RingError("bad TX producer %d (consumer %d)" % (prod, self.tx_cons))
        frames: List[bytes] = []
        while self.tx_cons != prod:
            slot = self.tx[self.tx_cons % self.tx_slots]
            length = slot.Length
            if length > MAX_FRAME:
                raise RingError("the guest sent a frame of %d bytes" % length)
            # Empty slots are skipped, but consumed.
            if length:
                frames.append(bytes(ffi.buffer(slot.Data, length)))
            self.tx_cons = (self.tx_cons + 1) & INDEX_MASK
        self.header.TxCons = self.tx_cons
        return frames

    def send(self, frame: bytes) -> bool:
        """
        Queue a frame for the guest. Returns False when the RX ring is full, so the caller drops the frame.
        """
        if len(frame) > MAX_FRAME:
            raise ValueError("%d-byte frame" % len(frame))
        self.check()
        cons = self.header.RxCons
        pending = (self.rx_prod - cons) & INDEX_MASK
        if pending > self.rx_slots:
            raise RingError("bad RX consumer %d (producer %d)" % (cons, self.rx_prod))
        if pending == self.rx_slots:
            return False
        slot = self.rx[self.rx_prod % self.rx_slots]
        ffi.memmove(slot.Data, frame, len(frame))
        slot.Length = len(frame)
        self.rx_prod = (self.rx_prod + 1) & INDEX_MASK
        self.header.RxProd = self.rx_prod
        return True

    def detach(self) -> None:
        """
        Tell the guest right away, if the area is still its. The caller then unmaps the area and drops this object.
        """
        try:
            self.check()
            self.header.Dom0Generation = 0
        except RingError:
            pass


class DropCounter:
    def __init__(self, what: str) -> None:
        self.what = what
        self.count = 0

    def drop(self) -> None:
        self.count += 1
        if self.count == 1 or self.count % 100 == 0:
            log("%s, %d dropped so far" % (self.what, self.count))


class GuestLink:
    """The guest's rings: attached by a PFN write, detached by all ones or when the area goes away."""

    def __init__(self, memory: ForeignMemory, fast: bool = False) -> None:
        self.reply_spin = FAST_SPIN if fast else REPLY_SPIN
        self.burst_spin = FAST_SPIN if fast else BURST_SPIN
        self.memory = memory
        # What the guest announced (IO_DETACH: nothing), and the rings and mappings while attached. Inside this class,
        # attachment is tested as rings is not None, which type checkers understand, rather than with attached.
        self.domid: Optional[int] = None
        self.gfn = IO_DETACH
        self.rings: Optional[SharedRings] = None
        self.mapping: List[PageMapping] = []
        # The last attachment failure, logged once.
        self.error: Optional[str] = None
        # Until when to poll continuously: the guest is expected to send.
        self.spin_until = 0.0
        self.full = DropCounter("guest RX ring full")
        self.too_large = DropCounter("frame too large for the guest")

    @property
    def attached(self) -> bool:
        return self.rings is not None

    def accepted_pfn(self, domid: int) -> int:
        """Readback acknowledges an attached, still-valid header, not merely receipt of a port write."""
        if self.rings is not None and self.domid == domid:
            try:
                self.rings.check()
                return self.gfn
            except RingError as e:
                self.detach(str(e))
        return IO_DETACH

    def announce(self, domid: int, gfn: int) -> None:
        if gfn == IO_DETACH:
            self.detach("the guest closed the rings")
            self.error = None
            return
        if self.rings is not None and self.domid == domid and self.gfn == gfn:
            try:
                self.rings.check()
                return
            except RingError as e:
                self.detach(str(e))

        mappings: List[PageMapping] = []
        ring_pages = cdefs.XENKD_SHM_RING_PAGES
        try:
            # Retain the header mapping; the PFN array contains only packet-ring pages.
            address = self.memory.map(domid, [gfn])
            mappings.append((address, 1))
            shared_header = cast(ShmHeader, ffi.cast("XENKD_SHM_HEADER *", address))
            generation = shared_header.Generation
            SharedRings.check_header(shared_header, generation)
            gfns = list(shared_header.RingGfn)
            duplicates = len(set(gfns)) != len(gfns)
            if gfn in gfns or duplicates:
                raise RingError("ring PFNs overlap each other or the header")
            if self.rings is not None:
                self.detach("the guest announced generation %x" % generation)
            address = self.memory.map(domid, gfns)
            mappings.append((address, ring_pages))
            # Both mappings are now live. Validate the retained header again before publishing attachment.
            SharedRings.check_header(shared_header, generation)
            current_gfns = list(shared_header.RingGfn)
            if current_gfns != gfns:
                raise RingError("the page list changed while mapping the shared area")
            slots = cast(ShmSlots, ffi.cast("PXENKD_SHM_SLOT", address))
            rings = SharedRings(shared_header, slots, generation)
        except (OSError, RingError) as e:
            self.unmap_all(mappings)
            # The guest announces every second until we attach, so say it once.
            error = "cannot attach to the shared area at gfn %x: %s" % (gfn, e)
            if error != self.error:
                self.error = error
                log(error)
            return
        except BaseException:
            # Even interrupted, never leave the guest's pages mapped.
            self.unmap_all(mappings)
            raise
        self.domid, self.gfn, self.rings, self.error = domid, gfn, rings, None
        self.mapping = mappings
        log(
            "attached to the shared area at gfn %x (generation %x, %d ring pages,"
            " %d TX and %d RX slots)"
            % (
                gfn,
                generation,
                ring_pages,
                cdefs.XENKD_SHM_TX_SLOTS,
                cdefs.XENKD_SHM_RX_SLOTS,
            )
        )

    def detach(self, reason: str) -> None:
        if self.rings is None:
            return
        self.rings.detach()
        self.unmap_all(self.mapping)
        self.rings = None
        self.mapping = []
        log("detached from the shared area: %s" % reason)

    def unmap_all(self, mappings: List[PageMapping]) -> None:
        """Unmap (address, pages) mappings, the latest first."""
        for address, pages in reversed(mappings):
            self.memory.unmap(address, pages)

    def follow(self, domain: Domain) -> None:
        """Detach when the domain we're attached to goes away."""
        if self.rings is not None and domain.domid != self.domid:
            self.detach("domain %s went away" % self.domid)

    def timeout(self, limit: float) -> float:
        """How long select() may wait before the rings need polling: at most limit."""
        if self.rings is None:
            return limit
        if time.monotonic() < self.spin_until:
            return 0.0
        return min(limit, POLL_INTERVAL)

    def poll(self) -> List[bytes]:
        """Heartbeat, and return the frames from the guest."""
        if self.rings is None:
            return []
        try:
            frames = self.rings.receive()
        except RingError as e:
            self.detach(str(e))
            return []
        if frames:
            # The guest answered: what's left to wait for is the rest of its burst.
            self.spin_until = time.monotonic() + self.burst_spin
        return frames

    def send(self, frame: bytes) -> None:
        """Pass a frame to the guest, or drop it if the guest can't take it now."""
        if self.rings is None:
            return
        if len(frame) > MAX_FRAME:
            self.too_large.drop()
            return
        try:
            sent = self.rings.send(frame)
        except RingError as e:
            self.detach(str(e))
            return
        if sent:
            self.spin_until = max(self.spin_until, time.monotonic() + self.reply_spin)
        else:
            self.full.drop()


class IoreqServer:
    """A secondary emulator for one four-byte rendezvous register. It never acquires guest xenbus bindings."""

    # Set once the constructor succeeds, and only used until close().
    requests: IoreqPage
    fd: int

    def __init__(self, domid: int, io_port: int, memory: ForeignMemory) -> None:
        self.domid, self.io_port, self.memory = domid, io_port, memory
        # What close() releases, as far as the constructor got.
        self.dm_handle: Optional[CData] = None
        self.evt_handle: Optional[CData] = None
        self.server_id: Optional[int] = None
        self.resource: Optional[CData] = None
        self.enabled = False
        # Our event channel ports, and the vCPU each is bound to.
        self.ports: Dict[int, int] = {}
        self.next_bind_check = 0.0
        self.dm = xen_library("xendevicemodel")
        self.evt = xen_library("xenevtchn")
        try:
            self.dm_handle = self.dm.xendevicemodel_open(ffi.NULL, 0)
            if not self.dm_handle:
                raise xen_error("xendevicemodel_open")
            self.evt_handle = self.evt.xenevtchn_open(ffi.NULL, 0)
            if not self.evt_handle:
                raise xen_error("xenevtchn_open")
            server_id = ffi.new("ioservid_t *")
            xen_check(
                self.dm.xendevicemodel_create_ioreq_server(
                    self.dm_handle,
                    self.domid,
                    cdefs.HVM_IOREQSRV_BUFIOREQ_OFF,
                    server_id,
                ),
                "xendevicemodel_create_ioreq_server",
            )
            self.server_id = server_id[0]
            self.resource, self.requests = memory.map_ioreq(self.domid, server_id[0])
            # Xen fills vp_eport only when enabled. Map the range last, once all response paths are ready.
            xen_check(
                self.dm.xendevicemodel_set_ioreq_server_state(
                    self.dm_handle, self.domid, self.server_id, 1
                ),
                "xendevicemodel_set_ioreq_server_state",
            )
            self.enabled = True
            self.refresh_ports()
            self.fd = xen_check(self.evt.xenevtchn_fd(self.evt_handle), "xenevtchn_fd")
            xen_check(
                self.dm.xendevicemodel_map_io_range_to_ioreq_server(
                    self.dm_handle, self.domid, self.server_id, 0, io_port, io_port + 3
                ),
                "xendevicemodel_map_io_range_to_ioreq_server",
            )
        except BaseException:
            self.close()
            raise
        log("listening on i/o port %#x (domain %s)" % (io_port, domid))

    def refresh_ports(self) -> None:
        """Bind Xen's per-vCPU endpoints, including vCPUs added after startup."""
        if time.monotonic() < self.next_bind_check:
            return
        self.next_bind_check = time.monotonic() + 1.0
        bound = set(self.ports.values())
        # The request page holds one ioreq_t per vCPU slot.
        for cpu in range(PAGE_SIZE // ffi.sizeof("ioreq_t")):
            remote = self.requests[cpu].vp_eport
            if remote and cpu not in bound:
                local = xen_check(
                    self.evt.xenevtchn_bind_interdomain(
                        self.evt_handle, self.domid, remote
                    ),
                    "xenevtchn_bind_interdomain",
                )
                self.ports[local] = cpu

    def notify(self, port: int) -> None:
        xen_check(self.evt.xenevtchn_notify(self.evt_handle, port), "xenevtchn_notify")

    def unmask(self, port: int) -> None:
        xen_check(self.evt.xenevtchn_unmask(self.evt_handle, port), "xenevtchn_unmask")

    def dispatch(self, cpu: int, link: GuestLink) -> None:
        """Complete even unsupported requests so a stray access cannot leave a vCPU blocked."""
        request = self.requests[cpu]
        if request.state != cdefs.STATE_IOREQ_READY:
            return
        request.state = cdefs.STATE_IOREQ_INPROCESS
        try:
            scalar = (
                request.type == cdefs.IOREQ_TYPE_PIO
                and request.addr == self.io_port
                and request.size == 4
                and request.count == 1
                and not request.data_is_ptr
            )
            if scalar:
                if request.dir == cdefs.IOREQ_READ:
                    request.data = link.accepted_pfn(self.domid)
                else:
                    # Keep the issuing vCPU stopped until mapping/unmapping finishes, especially on shutdown.
                    link.announce(self.domid, request.data & INDEX_MASK)
            elif request.dir == cdefs.IOREQ_READ and not request.data_is_ptr:
                request.data = UNCLAIMED_READ
        finally:
            # Aligned fields and x86 TSO: data is visible before the response state and notification.
            request.state = cdefs.STATE_IORESP_READY

    def service(self, link: GuestLink) -> None:
        # xenevtchn_pending may block even with O_NONBLOCK on some kernels. Always select before calling it.
        while select.select([self.fd], [], [], 0)[0]:
            local = xen_check(
                self.evt.xenevtchn_pending(self.evt_handle), "xenevtchn_pending"
            )
            # Even if handling the request fails, notify its vCPU (if the port is one of ours), then unmask the port:
            # either missing would leave the vCPU blocked. Callbacks run last registered first.
            with contextlib.ExitStack() as stack:
                stack.callback(self.unmask, local)
                cpu = self.ports.get(local)
                if cpu is not None:
                    stack.callback(self.notify, local)
                    self.dispatch(cpu, link)

    def drain(self) -> None:
        """After disabling new requests, wake vCPUs waiting for a response, including an interrupted notification."""
        self.next_bind_check = 0.0
        self.refresh_ports()
        pending = []
        for local, cpu in self.ports.items():
            request = self.requests[cpu]
            state = request.state
            if state not in (
                cdefs.STATE_IOREQ_READY,
                cdefs.STATE_IOREQ_INPROCESS,
                cdefs.STATE_IORESP_READY,
            ):
                continue
            if state != cdefs.STATE_IORESP_READY:
                # Don't attach new rings during exit. An unfinished scalar IN sees a detached register.
                if request.dir == cdefs.IOREQ_READ and not request.data_is_ptr:
                    request.data = UNCLAIMED_READ
                request.state = cdefs.STATE_IORESP_READY
            self.notify(local)
            pending.append(cpu)
        if not pending:
            return
        log("completing %d pending i/o requests before exit" % len(pending))
        deadline = time.monotonic() + DRAIN_TIMEOUT
        while True:
            pending = [
                cpu
                for cpu in pending
                if self.requests[cpu].state != cdefs.STATE_IOREQ_NONE
            ]
            if not pending:
                return
            if time.monotonic() >= deadline:
                log(
                    "timed out waiting for %d i/o responses to be consumed"
                    % len(pending)
                )
                return
            time.sleep(0.001)

    def close(self) -> None:
        # Destroying a server frees its event channels; it isn't a substitute for notifying a blocked vCPU.
        # Disable first so no new requests race with the final responses, and retain the request page until done.
        if self.enabled:
            try:
                xen_check(
                    self.dm.xendevicemodel_set_ioreq_server_state(
                        self.dm_handle, self.domid, self.server_id, 0
                    ),
                    "xendevicemodel_set_ioreq_server_state",
                )
                self.enabled = False
                self.drain()
            except OSError as e:
                if e.errno not in (errno.ESRCH, errno.ENOENT):
                    log("cannot drain ioreq server: %s" % e)
        # A server owned by dom0 outlives its process unless explicitly destroyed.
        if self.server_id is not None:
            result = self.dm.xendevicemodel_destroy_ioreq_server(
                self.dm_handle, self.domid, self.server_id
            )
            if result < 0 and ffi.errno not in (errno.ESRCH, errno.ENOENT):
                log(
                    "cannot destroy ioreq server: %s"
                    % xen_error("destroy_ioreq_server")
                )
            elif result >= 0:
                log("stopped ioreq server (domain %s)" % self.domid)
            self.server_id = None
            self.enabled = False
        try:
            if self.resource is not None:
                self.memory.unmap_ioreq(self.resource)
                self.resource = None
        finally:
            if self.evt_handle:
                self.evt.xenevtchn_close(self.evt_handle)
                self.evt_handle = None
            if self.dm_handle:
                self.dm.xendevicemodel_close(self.dm_handle)
                self.dm_handle = None


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071) of data."""
    if len(data) % 2:
        data += b"\0"
    # 2**16 is 1 modulo 0xFFFF, so the ones' complement sum of the 16-bit words is data, read as one big number, modulo
    # 0xFFFF: computed in C rather than word by word. Except that end-around carry never gives 0 for a nonzero sum.
    number = int.from_bytes(data, "big")
    total = number % 0xFFFF or (0xFFFF if number else 0)
    return ~total & 0xFFFF


class StreamEnded(Exception):
    """The other end of the debugger's stream is gone, and the bridge has to exit."""


class DatagramStream:
    """The debugger's datagrams over a pair of pipes, with the methods of a non-blocking connected socket that the
    bridge uses.

    Neither direction may block, as the bridge also completes the guest's I/O requests: waiting for a stalled ssh would
    stop a vCPU. Like UDP, it drops what can't be sent.
    """

    def __init__(self, reader: int, writer: int) -> None:
        self.reader, self.writer = reader, writer
        os.set_blocking(reader, False)
        os.set_blocking(writer, False)
        # The part of a frame read so far.
        self.received = bytearray()
        # What the pipe didn't take yet: always the end of a frame, then whole frames.
        self.unsent = bytearray()
        self.stalled = DropCounter("the stream to the debugger is stalled")

    def fileno(self) -> int:
        """For select(), when reading."""
        return self.reader

    def recv(self, size: int) -> bytes:
        """Return the next datagram, or raise BlockingIOError until all of it is there. size is a socket's, and unused:
        a frame's length limits it already."""
        while True:
            wanted = STREAM_HEADER.size
            if len(self.received) >= wanted:
                wanted += STREAM_HEADER.unpack_from(self.received)[0]
                if len(self.received) == wanted:
                    datagram = bytes(self.received[STREAM_HEADER.size :])
                    self.received.clear()
                    return datagram
            # Never read past this frame: select() reports what's left in the pipe, but not what we'd keep here.
            try:
                chunk = os.read(self.reader, wanted - len(self.received))
            except BlockingIOError:
                raise
            except OSError as e:
                raise StreamEnded(str(e))
            if not chunk:
                raise StreamEnded("end of file")
            self.received += chunk

    def send(self, datagram: bytes) -> None:
        """Send a datagram, now or from flush(), or drop it if too much is waiting already."""
        frame = STREAM_HEADER.pack(len(datagram)) + datagram
        if len(self.unsent) + len(frame) > STREAM_BUFFER:
            self.stalled.drop()
            return
        self.unsent += frame
        self.flush()

    def flush(self) -> None:
        """Write what the pipe takes. To be called again once it's writable, while there's something unsent."""
        while self.unsent:
            try:
                written = os.write(self.writer, self.unsent)
            except BlockingIOError:
                return
            except OSError as e:
                raise StreamEnded(str(e))
            del self.unsent[:written]

    def close(self) -> None:
        """Nothing to do: both pipes close as the process exits."""


class UdpProxy:
    """Stand in for KDNET's network: answer its ARP and carry its UDP traffic over a dom0 socket, or over stdin and
    stdout.

    Restarting the bridge mustn't break a debug session, so the socket uses a fixed port: WinDbg keeps seeing the target
    at the same address. A restarted bridge knows the debugger's addresses from the command line (where it runs, and
    --destination, the guest's HOST_IP and port) and the guest's from --guest-ip (its TARGET_IP), if given, and learns
    the rest again from its next ARP or UDP packet.
    """

    # Set by open_socket(), before any traffic.
    socket: Union[socket.socket, DatagramStream]

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        # The guest's end (MAC, IP, UDP port), learned from its frames unless given.
        self.guest_mac: Optional[bytes] = None
        self.guest_ip: Optional[bytes] = None
        self.guest_port: Optional[int] = None
        self.ip_id = 0
        self.dhcp_logged = False
        self.corrupted = DropCounter("damaged frame from the guest")

        if args.guest_ip:
            self.guest_ip = socket.inet_aton(args.guest_ip)
        # The debugger as the guest addresses it, its HOST_IP and port: the only address its frames may go to, and
        # where replies come from. It's a label on the bridge's private network: where the debugger really is is
        # decided in dom0 (self.debugger), never by the guest, as dom0 can reach networks the guest can't.
        try:
            self.host_ip = socket.inet_aton(socket.gethostbyname(args.destination[0]))
        except OSError as e:
            raise SystemExit("bad --destination %s: %s" % (args.destination[0], e))
        self.host_port = args.destination[1]
        log(
            "only forwarding UDP the guest sends to %s:%d"
            % (socket.inet_ntoa(self.host_ip), self.host_port)
        )
        if self.guest_ip is not None:
            log("only talking to guest %s" % socket.inet_ntoa(self.guest_ip))
        else:
            log("talking to any guest address")
        # Where the debugger really is, independent of where the guest thinks it is. Resolved once, so that DNS can't
        # move it during a session. None if it's at the other end of stdin and stdout.
        self.debugger: Optional[Address] = None
        self.debugger_name = "stdout"
        if args.debugger is not None:
            try:
                ip = socket.inet_aton(socket.gethostbyname(args.debugger[0]))
            except OSError as e:
                raise SystemExit("bad debugger address %s: %s" % (args.debugger[0], e))
            self.debugger = (socket.inet_ntoa(ip), args.debugger[1])
            self.debugger_name = "%s:%d" % self.debugger
        self.refused = DropCounter("the debugger isn't listening")

    def open_socket(self) -> None:
        """Talk to the debugger from a fixed port, so that a restarted bridge keeps its address. The socket is
        connected: the kernel drops datagrams from anyone else before they reach the bridge, or the guest."""
        if self.debugger is None:
            self.open_stream()
            return
        debugger_ip, debugger_port = self.debugger
        port = self.args.local_port or debugger_port
        # No SO_REUSEADDR: UDP has no TIME_WAIT, so a restarted bridge rebinds right away without it, and with it a
        # second bridge (or any other socket that sets it) could bind the same port and get the debugger's datagrams.
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.socket.bind(("0.0.0.0", port))
            self.socket.connect(self.debugger)
        except OSError as e:
            raise SystemExit(
                "cannot talk to the debugger at %s:%d from udp port %d: %s (if another"
                " bridge or the debugger uses that port in dom0, pick another one with"
                " --local-port)" % (debugger_ip, debugger_port, port, e)
            )
        self.socket.setblocking(False)
        log(
            "talking to the debugger at %s:%d from dom0 udp port %d"
            % (debugger_ip, debugger_port, port)
        )

    def open_stream(self) -> None:
        """Talk to the debugger through whoever started the bridge."""
        reader, stdout = sys.stdin.fileno(), sys.stdout.fileno()
        if os.isatty(reader) or os.isatty(stdout):
            raise SystemExit(
                'with "-" as the debugger, stdin and stdout carry its datagrams, and can\'t'
                " be a terminal: start the bridge with xenkd-relay.py"
            )
        # Keep the stream to ourselves, and send anything else written to stdout to the log: a stray message, even from
        # one of Xen's libraries, would break the framing for good. dup()'s descriptor isn't inherited by commands.
        writer = os.dup(stdout)
        os.dup2(sys.stderr.fileno(), stdout)
        self.socket = DatagramStream(reader, writer)
        # The log goes over the same ssh connection, and mustn't block either: log() loses what can't be written.
        if not os.isatty(sys.stderr.fileno()):
            os.set_blocking(sys.stderr.fileno(), False)
        log("talking to the debugger over stdin and stdout")

    @staticmethod
    def check_udp(frame: bytes, header_length: int, length: int) -> Optional[str]:
        """Check a guest frame's IPv4 and UDP headers, and return what's wrong with it (or None)."""
        ip = frame[14 : 14 + header_length]
        total_length = struct.unpack("!H", ip[2:4])[0]
        if header_length < 20 or len(frame) < 14 + total_length:
            return "truncated"
        # A zero checksum means it wasn't filled in (left to an offload that doesn't exist here), not that it's wrong.
        if ip[10:12] != b"\0\0" and checksum(ip) != 0:
            return "bad IPv4 header checksum"
        if length < 8 or header_length + length > total_length:
            return "bad UDP length"
        udp = frame[14 + header_length : 14 + header_length + length]
        if udp[6:8] != b"\0\0":
            pseudo_header = ip[12:20] + struct.pack("!BBH", 0, IPPROTO_UDP, length)
            if checksum(pseudo_header + udp) != 0:
                return "bad UDP checksum"
        return None

    def from_guest(self, frame: bytes) -> List[bytes]:
        """Handle a frame from the guest, and return the frames to send back to it."""
        ethertype = frame[12:14]
        if ethertype == ETHERTYPE_ARP and len(frame) >= 42:
            return self.arp(frame)
        if ethertype != ETHERTYPE_IPV4 or len(frame) < 34 or frame[23] != IPPROTO_UDP:
            return []
        header_length = (frame[14] & 0x0F) * 4
        udp = 14 + header_length
        if len(frame) < udp + 8:
            return []
        source_port, destination_port, length = struct.unpack(
            "!HHH", frame[udp : udp + 6]
        )
        # The guest's other traffic (NetBIOS, mDNS...) isn't for the debugger, and must not change where replies go.
        if self.guest_ip is not None and frame[26:30] != self.guest_ip:
            return []
        problem = self.check_udp(frame, header_length, length)
        if problem is not None:
            # Don't hand the debugger something it can only reject ("Bad packet sent from ...").
            self.corrupted.drop()
            if self.args.verbose:
                log("dropping a damaged frame from the guest (%s)" % problem)
            return []
        if destination_port == DHCP_SERVER_PORT:
            if not self.dhcp_logged:
                self.dhcp_logged = True
                log(
                    "the guest is asking for DHCP, which the bridge doesn't answer: give it"
                    " NO_DHCP (and TARGET_IP) to skip the wait for a link-local address"
                )
            return []
        if (frame[30:34], destination_port) != (self.host_ip, self.host_port):
            return []

        guest = frame[6:12], frame[26:30], source_port
        if guest != (self.guest_mac, self.guest_ip, self.guest_port):
            self.guest_mac, self.guest_ip, self.guest_port = guest
            log(
                "guest %s:%d talks to %s:%d, forwarding to %s"
                % (
                    socket.inet_ntoa(self.guest_ip),
                    self.guest_port,
                    socket.inet_ntoa(self.host_ip),
                    self.host_port,
                    self.debugger_name,
                )
            )
        try:
            self.socket.send(frame[udp + 8 : udp + length])
        except ConnectionRefusedError:
            # The connected socket reports the debugger's port as unreachable: it isn't running (yet).
            self.refused.drop()
        except OSError as e:
            log("cannot send to the debugger: %s" % e)
        return []

    def arp(self, frame: bytes) -> List[bytes]:
        operation = struct.unpack("!H", frame[20:22])[0]
        sender_mac, sender_ip, target_ip = frame[22:28], frame[28:32], frame[38:42]
        if operation != ARP_REQUEST:
            return []
        # Don't answer probes (no sender address yet) or announcements (asking for its own address): they check that
        # nobody else owns that address.
        if sender_ip == b"\0\0\0\0" or sender_ip == target_ip:
            return []
        # Only the guest's KDNET address, asking for the debugger's, is answered, so that other hosts' ARP doesn't
        # change where replies go.
        if self.guest_ip is not None and sender_ip != self.guest_ip:
            return []
        if target_ip != self.host_ip:
            return []
        # A restarted bridge may see ARP before any UDP, when it has to learn the guest's address (--guest-ip '').
        self.guest_mac, self.guest_ip = sender_mac, sender_ip
        reply = (
            sender_mac
            + PROXY_MAC
            + ETHERTYPE_ARP
            + struct.pack("!HHBBH", 1, 0x0800, 6, 4, ARP_REPLY)
            + PROXY_MAC
            + target_ip
            + sender_mac
            + sender_ip
        )
        return [reply.ljust(60, b"\0")]

    def frame_for_guest(self, payload: bytes) -> Optional[bytes]:
        """Wrap a datagram from the debugger in the frame the guest would get if the debugger sent it directly, or
        return None while the guest's addresses are unknown."""
        if self.guest_mac is None or self.guest_ip is None:
            return None
        # KDNET uses the same port on both ends, so that's the best guess until the guest says otherwise.
        guest_port = self.guest_port or self.host_port
        length = 8 + len(payload)
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        addresses = self.host_ip + self.guest_ip
        ip = struct.pack(
            "!BBHHHBB", 0x45, 0, 20 + length, self.ip_id, 0, 64, IPPROTO_UDP
        )
        udp = struct.pack("!HHH", self.host_port, guest_port, length)
        # Each checksum is computed with its own field zeroed. UDP's also covers a pseudo-header (the addresses,
        # protocol and length).
        ip_checksum = checksum(ip + b"\0\0" + addresses)
        pseudo_header = addresses + struct.pack("!BBH", 0, IPPROTO_UDP, length)
        udp_checksum = checksum(pseudo_header + udp + b"\0\0" + payload)
        if udp_checksum == 0:
            # 0 would mean "no checksum"; 0xFFFF is the same value in ones' complement.
            udp_checksum = 0xFFFF
        return (
            self.guest_mac
            + PROXY_MAC
            + ETHERTYPE_IPV4
            + ip
            + struct.pack("!H", ip_checksum)
            + addresses
            + udp
            + struct.pack("!H", udp_checksum)
            + payload
        )

    def from_debugger(self) -> List[bytes]:
        """Read the datagrams waiting from the debugger, and return them as frames for the guest. Reads at most what
        the guest's RX ring holds: the rest waits for the next call."""
        frames: List[bytes] = []
        for _ in range(cdefs.XENKD_SHM_RX_SLOTS):
            try:
                payload = self.socket.recv(65535)
            except (BlockingIOError, ConnectionRefusedError):
                break
            frame = self.frame_for_guest(payload)
            if frame is not None:
                frames.append(frame)
            elif self.args.verbose:
                log("dropping %d bytes from the debugger: no guest yet" % len(payload))
        return frames


class Bridge:
    """The domain followed, its rendezvous and rings, and the debugger's socket, tied together."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        # What identifies a domain across reboots: its UUID with XAPI, its name with xl (see the module's docstring).
        self.key = "vm" if os.path.exists(XAPI_INVENTORY) else "name"
        self.domain = Domain(self.key, resolve_domain(args.domain, self.key))
        # Held until the process exits.
        self.claim = claim_domain(self.domain.value)
        self.proxy = UdpProxy(args)
        # Should the rest fail, the socket closes as the process exits: nothing of it outlives the bridge.
        self.proxy.open_socket()
        # Last: from here on, close() must run. Shared by the rings and the ioreq server, so closed after both.
        try:
            self.memory = ForeignMemory()
        except OSError as e:
            raise SystemExit("cannot map guest memory: %s" % e)
        self.link = GuestLink(self.memory, fast=args.fast)
        self.server: Optional[IoreqServer] = None
        # The last failure to create the server, logged once.
        self.error: Optional[str] = None

    def follow_domain(self) -> None:
        """Catch up with the domain: detach from a domain that went away, and serve the rendezvous of the current one.
        Returns right away until a check is due, so it doesn't slow spinning down."""
        changed = self.domain.poll()
        self.link.follow(self.domain)
        if self.server is not None and self.server.domid != self.domain.domid:
            self.server.close()
            self.server = None
        if changed and self.domain.domid is not None:
            smbios_uuid = read_domain(self.domain.domid, "vm")
            if smbios_uuid and UUID_FORMAT.match(smbios_uuid):
                self.proxy.guest_mac = kdnet_mac(smbios_uuid)
                log(
                    "guest MAC is %s (from domain UUID %s)"
                    % (":".join("%02x" % b for b in self.proxy.guest_mac), smbios_uuid)
                )
        if self.server is None and self.domain.domid is not None:
            try:
                self.server = IoreqServer(
                    self.domain.domid, self.args.io_port, self.memory
                )
                self.error = None
            except OSError as e:
                # A domain can disappear between the identity check and server creation.
                if e.errno not in (errno.ESRCH, errno.ENOENT):
                    raise
                message = "waiting for domain %s: %s" % (self.domain.domid, e)
                if self.error != message:
                    log(message)
                    self.error = message
                self.domain.domid = None
        if self.server is not None:
            self.server.refresh_ports()

    def send_to_guest(self, frame: bytes) -> None:
        if not self.link.attached:
            return
        if self.args.verbose:
            log("proxy > guest: %s" % describe_frame(frame))
        self.link.send(frame)

    def serve(self) -> None:
        """Wait for the debugger, an I/O request or the next poll (no wait while spinning), and pass frames along."""
        debugger = self.proxy.socket
        readers: List[Union[int, socket.socket, DatagramStream]] = [debugger]
        if self.server is not None:
            readers.append(self.server.fd)
        writers: List[int] = []
        if isinstance(debugger, DatagramStream) and debugger.unsent:
            writers.append(debugger.writer)
        timeout = self.link.timeout(self.domain.time_to_poll())
        readable, writable, _ = select.select(readers, writers, [], timeout)
        if isinstance(debugger, DatagramStream) and writable:
            debugger.flush()
        if self.server is not None and self.server.fd in readable:
            try:
                self.server.service(self.link)
            except OSError:
                if read_domain(self.server.domid, self.key) == self.domain.value:
                    raise
                # The target vanished while a response was being sent. follow_domain() detaches, closes the server and
                # creates one for the domain's next domid.
                self.domain.lose()
                return
        for frame in self.link.poll():
            if self.args.verbose:
                log("guest > proxy: %s" % describe_frame(frame))
            for reply in self.proxy.from_guest(frame):
                self.send_to_guest(reply)
        if debugger in readable:
            for frame in self.proxy.from_debugger():
                self.send_to_guest(frame)

    def close(self) -> None:
        # Every step runs even if an earlier one fails, last registered first: release the shared rings, then the ioreq
        # server (whose close() completes any outstanding shutdown OUT), then the memory both used, then the socket.
        with contextlib.ExitStack() as stack:
            stack.callback(self.proxy.socket.close)
            stack.callback(self.memory.close)
            if self.server is not None:
                stack.callback(self.server.close)
            stack.callback(self.link.detach, "the bridge is exiting")


def parse_address(text: str) -> Address:
    host, separator, port = text.rpartition(":")
    if not separator or not host or not port.isdigit():
        raise argparse.ArgumentTypeError("expected HOST:PORT, got %r" % text)
    return host, int(port)


def parse_debugger(text: str) -> Optional[Address]:
    """The debugger's address, or None for stdin and stdout."""
    return None if text == "-" else parse_address(text)


def parse_io_port(text: str) -> int:
    try:
        port = int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("expected an I/O port, such as 0xec")
    if port <= 0 or port > 0xFFFC or port % 4 != 0:
        raise argparse.ArgumentTypeError(
            "I/O port must be nonzero and four-byte aligned, at most 0xfffc"
        )
    return port


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    # The docstring's first paragraph comes before the options in --help, the rest after. python -OO strips it.
    summary, _, details = (__doc__ or "").partition("\n\n")
    parser = argparse.ArgumentParser(
        description=summary,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=details,
    )
    parser.add_argument(
        "domain",
        help="the domain to follow: its UUID with XAPI or name with xl, or its"
        " domid or other identifier while it runs",
    )
    parser.add_argument(
        "debugger",
        type=parse_debugger,
        metavar="HOST:PORT",
        help="where the debugger runs, as dom0 reaches it: the only address the bridge"
        ' sends to and accepts datagrams from. Or "-", when started by xenkd-relay.py on'
        " the debug host, to exchange datagrams over stdin and stdout",
    )
    parser.add_argument(
        "--guest-ip",
        metavar="IP",
        help="only talk to this guest address, its TARGET_IP as set by Enable-XenKd.ps1"
        " -TargetIp (default: any, learned from the guest's first packet)",
    )
    parser.add_argument(
        "--destination",
        type=parse_address,
        default=DEFAULT_DESTINATION,
        metavar="IP:PORT",
        help="the debugger's address as the guest sees it, on the bridge's private"
        " network: its HOST_IP and port, as set by Enable-XenKd.ps1 -HostIp and -Port."
        " The guest's frames for other addresses are dropped (default: %(default)s)",
    )
    parser.add_argument(
        "--local-port",
        type=int,
        metavar="PORT",
        help="the dom0 UDP port to talk to the debugger from (default: the"
        " debugger's port). It stays the same across restarts of the bridge, so that"
        " the debugger keeps seeing the target at the same address",
    )
    parser.add_argument(
        "--io-port",
        type=parse_io_port,
        default=DEFAULT_IO_PORT,
        metavar="PORT",
        help="rendezvous I/O port (default: 0xec); must match the guest's XENKD_IOPORT"
        " load option and have four reserved, unused bytes",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="while frames flow, poll the guest's rings continuously, not only while"
        " the guest is expected to send: faster memory dumps, but keeps a dom0 CPU busy"
        " for a moment after the last frame",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="log every frame passed in either direction",
    )
    args = parser.parse_args(argv)
    if args.debugger is None and args.local_port is not None:
        parser.error(
            '--local-port: there\'s no UDP port in dom0 when the debugger is "-"'
        )
    return args


def main() -> None:
    """Run the bridge until a signal asks it to stop, or the debugger's stream ends, then release everything."""
    args = parse_args()
    stop_requested = False

    def request_stop(signum: int, frame: object) -> None:
        nonlocal stop_requested
        # Don't raise inside an ioreq update, mapping operation or cleanup. Finish the current operation first.
        stop_requested = True

    # Ctrl+C sets the flag instead of raising KeyboardInterrupt. Losing the terminal would otherwise kill the bridge
    # without cleanup; Windows, where the tests also run, has no SIGHUP, and type checkers understand this test, unlike
    # hasattr().
    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    if sys.platform != "win32":
        signal.signal(signal.SIGHUP, request_stop)
    try:
        bridge = Bridge(args)
        try:
            while not stop_requested:
                bridge.follow_domain()
                bridge.serve()
        except StreamEnded as e:
            # Only raised between operations, when passing datagrams along.
            log("stopping, as the stream to the debugger ended: %s" % e)
        finally:
            bridge.close()
    except (OSError, AttributeError) as e:
        # AttributeError: a Xen library without a function the bridge needs.
        raise SystemExit("cannot run the bridge: %s" % e)


if __name__ == "__main__":
    main()
