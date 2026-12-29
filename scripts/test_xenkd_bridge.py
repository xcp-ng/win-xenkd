#!/usr/bin/env python3
"""Tests for xenkd-bridge.py's shared rings, without a guest: a fake xenkd (following xenkd/xenkd.c) works on a
bytearray that stands in for guest memory.

Run with `python3 test_xenkd_bridge.py` from anywhere.
"""

import errno
import importlib.util
import io
import os
import random
import re
import struct
import subprocess
import sys
import types
import unittest
from typing import Optional
from unittest import mock

BRIDGE_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "xenkd-bridge.py"
)
spec = importlib.util.spec_from_file_location("xenkd_bridge", BRIDGE_PATH)
if spec is None or spec.loader is None:
    raise ImportError("cannot load %s" % BRIDGE_PATH)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

PAGE_SIZE = bridge.PAGE_SIZE
SLOT_SIZE = 2048
TX_SLOTS = 32
RX_SLOTS = 16
PAGES = 1 + (TX_SLOTS + RX_SLOTS) * SLOT_SIZE // PAGE_SIZE
TX_OFFSET = PAGE_SIZE
RX_OFFSET = PAGE_SIZE + TX_SLOTS * SLOT_SIZE
BASE_GFN = 0x1000
DOMID = 7
SHM_HEADER_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "xenkd", "xenkd_shm.h"
)

# Independent wire offsets: the fake guest must catch a mistake in the bridge's CFFI declarations.
SHM_SIGNATURE_OFFSET = 0x000
SHM_GENERATION_OFFSET = 0x004
SHM_GFN_OFFSET = 0x008
SHM_TX_PROD = 0x400
SHM_TX_CONS = 0x440
SHM_RX_PROD = 0x480
SHM_RX_CONS = 0x4C0
SHM_DOM0_GENERATION = 0x500
SHM_DOM0_HEARTBEAT = 0x504

# Independent Xen x86 wire layout. These flags are encoded bits, not the C direction bitfield's 0/1 values.
IOREQ_WIRE = struct.Struct("<QQIIIHBB")
IOREQ_STATE_OFFSET = 30
IOREQ_READY = 1
IOREQ_INPROCESS = 2
IORESP_READY = 3
IOREQ_READ = 0x20
IOREQ_DATA_IS_PTR = 0x10
IOREQ_TYPE_PIO = 0


class FakeGuest:
    """xenkd's end of the shared area, in memory whose pages are guest frames BASE_GFN onwards."""

    def __init__(self, generation=0x1234):
        self.memory = bytearray((PAGES + 2) * PAGE_SIZE)
        # CFFI 1.9.1 accepts bytearray in from_buffer(), but not arbitrary memoryviews.
        self.cdata = bridge.ffi.from_buffer(self.memory)
        # The area starts a page in, as it would inside XENKD_ADAPTER.
        self.area = memoryview(self.memory)[PAGE_SIZE : (PAGES + 1) * PAGE_SIZE]
        self.words = self.area.cast("I")
        # Deliberately scattered guest PFNs: the bridge must use the array, not assume physical contiguity.
        self.ring_gfns = [BASE_GFN + 2 + 3 * index for index in range(PAGES - 1)]
        self.initialize(generation)

    def get(self, offset):
        return self.words[offset // 4]

    def set(self, offset, value):
        self.words[offset // 4] = value & 0xFFFFFFFF

    def initialize(self, generation):
        """XenKdInitializeShm."""
        self.set(SHM_SIGNATURE_OFFSET, 0)
        self.area[0:PAGE_SIZE] = bytes(PAGE_SIZE)
        for index, gfn in enumerate(self.ring_gfns):
            struct.pack_into("<Q", self.area, SHM_GFN_OFFSET + 8 * index, gfn)
        self.generation = generation
        self.set(SHM_GENERATION_OFFSET, generation)
        self.set(SHM_SIGNATURE_OFFSET, bridge.cdefs.XENKD_SHM_SIGNATURE)

    def shutdown(self):
        self.set(SHM_SIGNATURE_OFFSET, 0)
        self.set(SHM_GENERATION_OFFSET, 0)

    def announce(self):
        return BASE_GFN + 1

    @property
    def attached(self):
        return self.get(SHM_DOM0_GENERATION) == self.generation

    def send(self, frame):
        """XenKdSendFrame, without the wait: False if the TX ring is full."""
        prod = self.get(SHM_TX_PROD)
        if (prod - self.get(SHM_TX_CONS)) & 0xFFFFFFFF >= TX_SLOTS:
            return False
        offset = TX_OFFSET + (prod % TX_SLOTS) * SLOT_SIZE
        self.set(offset, len(frame))
        self.area[offset + 4 : offset + 4 + len(frame)] = frame
        self.set(SHM_TX_PROD, prod + 1)
        return True

    def receive(self):
        """XenKdReceiveFrame: the next frame, or None."""
        cons = self.get(SHM_RX_CONS)
        if cons == self.get(SHM_RX_PROD):
            return None
        offset = RX_OFFSET + (cons % RX_SLOTS) * SLOT_SIZE
        frame = bytes(self.area[offset + 4 : offset + 4 + self.get(offset)])
        self.set(SHM_RX_CONS, cons + 1)
        return frame


class FakeMemory:
    """ForeignMemory over a FakeGuest."""

    def __init__(self, guest):
        self.guest = guest
        self.mapped = 0
        self.ioreq = bytearray(PAGE_SIZE)
        self.ioreq_cdata = bridge.ffi.from_buffer(self.ioreq)
        self.resource_mapped = False
        self.map_calls = []
        self.mappings = {}
        self.unmap_calls = []

    def map_ioreq(self, domid, server_id):
        self.resource_mapped = True
        return 17, bridge.ffi.cast("ioreq_t *", self.ioreq_cdata)

    def unmap_ioreq(self, resource):
        assert resource == 17
        self.resource_mapped = False

    def map(self, domid, gfns):
        assert domid == DOMID
        self.map_calls.append(list(gfns))
        if gfns == [self.guest.announce()]:
            first, count = 1, 1
        elif gfns == self.guest.ring_gfns:
            first, count = 2, PAGES - 1
        else:
            raise OSError(14, "cannot map PFNs %s" % gfns)
        self.mapped += 1
        address = bridge.ffi.cast("void *", self.guest.cdata + first * PAGE_SIZE)
        # Two retained header maps can refer to the same fake address during a generation change.
        self.mappings[id(address)] = count
        return address

    def unmap(self, address, pages):
        assert self.mappings.pop(id(address)) == pages
        self.unmap_calls.append(pages)
        self.mapped -= 1


class FakeDomain:
    domid: Optional[int] = DOMID


def frame(number, length=100):
    return bytes([number & 0xFF]) * length


class SharedLayoutTest(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(SHM_HEADER_PATH), "source header not present")
    def test_declarations_match_header(self):
        with open(SHM_HEADER_PATH, encoding="utf-8-sig") as source:
            header = source.read()
        declarations = bridge.SHM_CDEF
        section = re.search(r"// ----8<----\n(.*?)// ---->8----", header, re.S)
        if section is None:
            self.fail("missing scissored shared-memory declarations")
        self.assertEqual(declarations, "\n" + section.group(1))
        for name in (
            "SIGNATURE",
            "SLOT_SIZE",
            "TX_SLOTS",
            "RX_SLOTS",
            "RING_PAGES",
        ):
            constant_name = "XENKD_SHM_" + name
            constant = re.search(
                r"#define " + constant_name + r"\s+(0[xX][0-9a-fA-F]+|\d+)", header
            )
            if constant is None:
                self.fail(name)
            self.assertEqual(
                int(constant.group(1), 0), getattr(bridge.cdefs, constant_name), name
            )

    def test_wire_layout(self):
        self.assertEqual(bridge.cdefs.XENKD_SHM_SIGNATURE, 0x02444B58)
        self.assertEqual(bridge.ffi.sizeof("XENKD_SHM_HEADER"), PAGE_SIZE)
        self.assertEqual(bridge.cdefs.XENKD_SHM_SLOT_SIZE, SLOT_SIZE)
        self.assertEqual(bridge.cdefs.XENKD_SHM_TX_SLOTS, TX_SLOTS)
        self.assertEqual(bridge.cdefs.XENKD_SHM_RX_SLOTS, RX_SLOTS)
        self.assertEqual(bridge.cdefs.XENKD_SHM_RING_PAGES, PAGES - 1)
        self.assertEqual(
            (bridge.cdefs.XENKD_SHM_TX_SLOTS + bridge.cdefs.XENKD_SHM_RX_SLOTS)
            * bridge.cdefs.XENKD_SHM_SLOT_SIZE,
            bridge.cdefs.XENKD_SHM_RING_PAGES * PAGE_SIZE,
        )
        self.assertEqual(bridge.ffi.sizeof("XENKD_SHM"), PAGES * PAGE_SIZE)
        for name in ("XENKD_SHM_HEADER", "XENKD_SHM_SLOT", "XENKD_SHM"):
            self.assertEqual(
                bridge.ffi.typeof("P" + name).item, bridge.ffi.typeof(name)
            )
        for name, offset in (
            ("Signature", SHM_SIGNATURE_OFFSET),
            ("Generation", SHM_GENERATION_OFFSET),
            ("RingGfn", SHM_GFN_OFFSET),
            ("Reserved1", 0x0C8),
            ("TxProd", SHM_TX_PROD),
            ("TxCons", SHM_TX_CONS),
            ("RxProd", SHM_RX_PROD),
            ("RxCons", SHM_RX_CONS),
            ("Dom0Generation", SHM_DOM0_GENERATION),
            ("Dom0Heartbeat", SHM_DOM0_HEARTBEAT),
            ("Reserved6", 0x508),
        ):
            self.assertEqual(bridge.ffi.offsetof("XENKD_SHM_HEADER", name), offset)
        self.assertEqual(bridge.ffi.offsetof("XENKD_SHM_SLOT", "Data"), 4)
        self.assertEqual(bridge.ffi.offsetof("XENKD_SHM", "Tx"), TX_OFFSET)
        self.assertEqual(bridge.ffi.offsetof("XENKD_SHM", "Rx"), RX_OFFSET)


class SharedRingsTest(unittest.TestCase):
    def setUp(self):
        self.guest = FakeGuest()
        self.memory = FakeMemory(self.guest)
        self.link = bridge.GuestLink(self.memory)

    def attach(self):
        self.link.announce(DOMID, self.guest.announce())
        self.assertTrue(self.link.attached)
        self.assertTrue(self.guest.attached)

    def test_attach(self):
        # Frames from before dom0 attached are stale: dropped.
        self.guest.set(SHM_TX_PROD, 5)
        self.guest.set(SHM_RX_CONS, 9)
        self.attach()
        self.assertEqual(self.guest.get(SHM_TX_CONS), 5)
        self.assertEqual(self.guest.get(SHM_RX_PROD), 9)
        self.assertEqual(self.link.poll(), [])
        # Header and packet rings have independent, retained mappings; the header PFN is never in the payload map.
        self.assertEqual(
            self.memory.map_calls, [[self.guest.announce()], self.guest.ring_gfns]
        )
        self.assertEqual(self.memory.mapped, 2)
        self.assertEqual(self.memory.unmap_calls, [])

    def test_poll_timeout(self):
        # Detached, only the caller's limit counts.
        self.assertEqual(self.link.timeout(1.0), 1.0)
        self.attach()
        self.assertEqual(self.link.timeout(1.0), bridge.POLL_INTERVAL)
        self.assertEqual(self.link.timeout(0.001), 0.001)

    def check_spinning(self, reply_spin, burst_spin):
        self.attach()
        now = [100.0]
        with mock.patch.object(bridge.time, "monotonic", lambda: now[0]):
            # While the guest is expected to answer a frame passed to it...
            self.link.send(frame(1))
            self.assertEqual(self.link.timeout(1.0), 0.0)
            now[0] += reply_spin
            self.assertEqual(self.link.timeout(1.0), bridge.POLL_INTERVAL)
            # ...and once it answers, for the rest of its burst.
            self.link.send(frame(2))
            self.guest.send(frame(3))
            self.assertEqual(self.link.poll(), [frame(3)])
            self.assertEqual(self.link.timeout(1.0), 0.0)
            now[0] += burst_spin
            self.assertEqual(self.link.timeout(1.0), bridge.POLL_INTERVAL)
            # Never while detached.
            self.link.send(frame(4))
            self.link.detach("the test is over")
            self.assertEqual(self.link.timeout(1.0), 1.0)

    def test_spinning(self):
        self.check_spinning(bridge.REPLY_SPIN, bridge.BURST_SPIN)

    def test_fast_spins_longer(self):
        self.link = bridge.GuestLink(self.memory, fast=True)
        self.check_spinning(bridge.FAST_SPIN, bridge.FAST_SPIN)

    def test_empty_slots(self):
        # Frames of length 0 are skipped, but still consumed.
        self.attach()
        self.guest.send(b"")
        self.guest.send(b"")
        self.assertEqual(self.link.poll(), [])
        self.assertEqual(self.guest.get(SHM_TX_CONS), self.guest.get(SHM_TX_PROD))
        self.guest.send(frame(1))
        self.assertEqual(self.link.poll(), [frame(1)])
        self.assertEqual(len(self.memory.map_calls), 2)

    def test_heartbeat(self):
        self.attach()
        before = self.guest.get(SHM_DOM0_HEARTBEAT)
        self.link.poll()
        self.link.poll()
        self.assertEqual(self.guest.get(SHM_DOM0_HEARTBEAT), (before + 2) & 0xFFFFFFFF)

    def test_announce_while_attached(self):
        self.attach()
        self.guest.send(frame(1))
        self.link.announce(DOMID, self.guest.announce())
        # Same generation: the rings aren't reset.
        self.assertEqual(self.link.poll(), [frame(1)])
        self.assertEqual(len(self.memory.map_calls), 2)

    def test_uninitialized_announce(self):
        self.guest.set(SHM_GENERATION_OFFSET, 0)
        self.link.announce(DOMID, self.guest.announce())
        self.assertFalse(self.link.attached)
        self.assertEqual(self.memory.mapped, 0)

    def test_close_write(self):
        self.attach()
        self.link.announce(DOMID, bridge.IO_DETACH)
        self.assertFalse(self.link.attached)
        self.assertFalse(self.guest.attached)
        self.assertEqual(self.memory.mapped, 0)
        self.assertEqual(self.memory.unmap_calls, [PAGES - 1, 1])
        # Repeated closes are harmless; a later PFN write can attach again.
        self.link.announce(DOMID, bridge.IO_DETACH)
        self.attach()

    def test_same_pfn_new_generation(self):
        self.attach()
        self.guest.initialize(0x5678)
        self.link.announce(DOMID, self.guest.announce())
        self.assertTrue(self.link.attached)
        self.assertEqual(self.link.rings.generation, 0x5678)
        self.assertEqual(self.memory.mapped, 2)

    def test_bad_signature(self):
        for signature in (
            0,
            0x53444B58,
            bridge.cdefs.XENKD_SHM_SIGNATURE ^ 1,
            bridge.cdefs.XENKD_SHM_SIGNATURE ^ (1 << 24),
        ):
            with self.subTest(signature=signature):
                self.guest.set(SHM_SIGNATURE_OFFSET, signature)
                self.link.announce(DOMID, self.guest.announce())
                self.assertFalse(self.link.attached)
                self.assertEqual(self.memory.mapped, 0)

    def test_overlapping_pfns(self):
        for gfn in (self.guest.announce(), self.guest.ring_gfns[1]):
            with self.subTest(gfn=gfn):
                self.guest.initialize(0x1234)
                struct.pack_into("<Q", self.guest.area, SHM_GFN_OFFSET, gfn)
                self.link.announce(DOMID, self.guest.announce())
                self.assertFalse(self.link.attached)
                self.assertEqual(self.memory.mapped, 0)
                self.assertFalse(self.guest.attached)
                # Rejected before asking to map any ring pages.
                self.assertTrue(all(len(call) == 1 for call in self.memory.map_calls))

    def test_ring_map_failure_releases_header(self):
        original = self.memory.map

        def fail_ring_map(domid, gfns):
            if len(gfns) > 1:
                raise OSError(errno.EFAULT, "cannot map the ring pages")
            return original(domid, gfns)

        with mock.patch.object(self.memory, "map", side_effect=fail_ring_map):
            self.link.announce(DOMID, self.guest.announce())
        self.assertFalse(self.link.attached)
        self.assertFalse(self.guest.attached)
        self.assertEqual(self.memory.mapped, 0)
        self.assertEqual(self.memory.unmap_calls, [1])

    def test_header_changes_during_ring_map(self):
        original = self.memory.map
        for field in ("signature", "generation", "pfns"):
            with self.subTest(field=field):
                self.guest.initialize(0x1234)

                def change_header(domid, gfns):
                    mapping = original(domid, gfns)
                    if len(gfns) > 1:
                        if field == "signature":
                            self.guest.set(SHM_SIGNATURE_OFFSET, 0)
                        elif field == "generation":
                            self.guest.set(SHM_GENERATION_OFFSET, 0x5678)
                        else:
                            struct.pack_into(
                                "<Q",
                                self.guest.area,
                                SHM_GFN_OFFSET,
                                self.guest.ring_gfns[0] + 1,
                            )
                    return mapping

                with mock.patch.object(self.memory, "map", side_effect=change_header):
                    self.link.announce(DOMID, self.guest.announce())
                self.assertFalse(self.link.attached)
                self.assertEqual(self.guest.get(SHM_DOM0_GENERATION), 0)
                self.assertEqual(self.memory.mapped, 0)
                self.assertEqual(self.memory.unmap_calls[-2:], [PAGES - 1, 1])

    def test_64_bit_ring_pfn(self):
        self.guest.ring_gfns[0] += 1 << 40
        self.guest.initialize(0x1234)
        self.attach()
        self.guest.send(frame(1))
        self.assertEqual(self.link.poll(), [frame(1)])

    def test_frames_both_ways(self):
        self.attach()
        # Several times around both rings.
        for number in range(100):
            self.assertTrue(self.guest.send(frame(number, 60 + number)))
            self.assertTrue(self.guest.send(frame(number + 1, bridge.MAX_FRAME)))
            self.assertEqual(
                self.link.poll(),
                [frame(number, 60 + number), frame(number + 1, bridge.MAX_FRAME)],
            )
            self.link.send(frame(number, 42 + number))
            self.assertEqual(self.guest.receive(), frame(number, 42 + number))
            self.assertIsNone(self.guest.receive())

    def test_tx_ring_full(self):
        self.attach()
        sent = 0
        while self.guest.send(frame(sent)):
            sent += 1
        self.assertEqual(sent, TX_SLOTS)
        self.assertEqual(
            self.link.poll(), [frame(number) for number in range(TX_SLOTS)]
        )
        self.assertTrue(self.guest.send(frame(0)))

    def test_rx_ring_full(self):
        self.attach()
        for number in range(RX_SLOTS + 3):
            self.link.send(frame(number))
        self.assertEqual(self.link.full.count, 3)
        self.assertEqual(
            [self.guest.receive() for _ in range(RX_SLOTS)],
            [frame(n) for n in range(RX_SLOTS)],
        )
        self.assertIsNone(self.guest.receive())
        self.link.send(frame(1))
        self.assertEqual(self.guest.receive(), frame(1))

    def test_frame_too_large(self):
        self.attach()
        self.link.send(frame(1, bridge.MAX_FRAME + 1))
        self.assertEqual(self.link.too_large.count, 1)
        self.assertIsNone(self.guest.receive())
        self.assertTrue(self.link.attached)

    def test_generation_change(self):
        self.attach()
        self.guest.initialize(0x5678)
        self.guest.send(frame(1))
        self.assertEqual(self.link.poll(), [])
        self.assertFalse(self.link.attached)
        self.assertEqual(self.memory.mapped, 0)
        # The new generation's announce attaches again.
        self.attach()

    def test_signature_invalidation(self):
        self.attach()
        # Signature alone invalidates the mapping, before Generation is cleared or changed.
        self.guest.set(SHM_SIGNATURE_OFFSET, 0)
        self.assertEqual(self.link.poll(), [])
        self.assertFalse(self.link.attached)
        self.assertEqual(self.memory.mapped, 0)
        # Once invalidated, even the detach path must stop writing into the header.
        self.assertEqual(self.guest.get(SHM_DOM0_GENERATION), self.guest.generation)

    def test_guest_shutdown(self):
        self.attach()
        self.guest.shutdown()
        self.link.send(frame(1))
        self.assertFalse(self.link.attached)
        self.assertIsNone(self.guest.receive())

    def test_bad_length(self):
        self.attach()
        self.guest.send(frame(1))
        self.guest.set(TX_OFFSET, bridge.MAX_FRAME + 1)
        self.assertEqual(self.link.poll(), [])
        self.assertFalse(self.link.attached)
        # It tells the guest, which announces again.
        self.assertFalse(self.guest.attached)

    def test_bad_indices(self):
        self.attach()
        self.guest.set(SHM_TX_PROD, self.guest.get(SHM_TX_PROD) + TX_SLOTS + 1)
        self.assertEqual(self.link.poll(), [])
        self.assertFalse(self.link.attached)

        self.attach()
        self.guest.set(SHM_RX_CONS, self.guest.get(SHM_RX_CONS) + 1)
        self.link.send(frame(1))
        self.assertFalse(self.link.attached)

    def test_domain_gone(self):
        self.attach()
        domain = FakeDomain()
        domain.domid = None
        self.link.follow(domain)
        self.assertFalse(self.link.attached)
        self.assertFalse(self.guest.attached)


class ForeignMemoryTest(unittest.TestCase):
    def setUp(self):
        self.lib = mock.Mock()
        self.handle = bridge.ffi.cast("xenforeignmemory_handle *", 1)
        self.resource = bridge.ffi.cast("xenforeignmemory_resource_handle *", 2)
        self.lib.xenforeignmemory_open.return_value = self.handle
        self.lib.xenforeignmemory_unmap.return_value = 0
        self.lib.xenforeignmemory_unmap_resource.return_value = 0
        patch = mock.patch.object(bridge, "xen_library", return_value=self.lib)
        patch.start()
        self.addCleanup(patch.stop)
        self.memory = bridge.ForeignMemory()
        self.addCleanup(self.memory.close)

    def test_mapping_returns_the_mapped_address(self):
        raw = bridge.ffi.new("unsigned char[]", 2 * PAGE_SIZE)
        gfns = [BASE_GFN + 4, BASE_GFN + 19]

        def map_pages(handle, domid, prot, pages, array, errors):
            self.assertEqual(handle, self.handle)
            # Linux's PROT_READ | PROT_WRITE.
            self.assertEqual((domid, prot, pages), (DOMID, 0x3, 2))
            self.assertEqual(list(array), gfns)
            self.assertEqual(list(errors), [0, 0])
            return raw

        self.lib.xenforeignmemory_map.side_effect = map_pages
        address = self.memory.map(DOMID, gfns)
        # Used in place: nothing is copied out of the mapping.
        self.assertIs(address, raw)
        self.memory.unmap(address, 2)
        self.lib.xenforeignmemory_unmap.assert_called_once_with(self.handle, raw, 2)

    def test_page_error_releases_mapping(self):
        raw = bridge.ffi.new("unsigned char[]", 2 * PAGE_SIZE)

        def map_pages(handle, domid, prot, pages, array, errors):
            errors[1] = -errno.EACCES
            return raw

        self.lib.xenforeignmemory_map.side_effect = map_pages
        with self.assertRaises(OSError) as raised:
            self.memory.map(DOMID, [BASE_GFN, BASE_GFN + 3])
        self.assertEqual(raised.exception.errno, errno.EACCES)
        self.lib.xenforeignmemory_unmap.assert_called_once_with(self.handle, raw, 2)

    def test_null_mapping_reports_ffi_errno(self):
        def map_pages(*args):
            bridge.ffi.errno = errno.ENOMEM
            return bridge.ffi.NULL

        self.lib.xenforeignmemory_map.side_effect = map_pages
        with self.assertRaises(OSError) as raised:
            self.memory.map(DOMID, [BASE_GFN])
        self.assertEqual(raised.exception.errno, errno.ENOMEM)
        self.lib.xenforeignmemory_unmap.assert_not_called()

    def test_resource_mapping_uses_output_pointer(self):
        raw = bridge.ffi.new("unsigned char[]", PAGE_SIZE)

        def map_resource(
            handle, domid, kind, server, frame, pages, address, prot, flags
        ):
            self.assertEqual(handle, self.handle)
            self.assertEqual(
                (domid, kind, server, frame, pages, prot, flags),
                (DOMID, 0, 7, 1, 1, 0x3, 0),
            )
            self.assertEqual(address[0], bridge.ffi.NULL)
            address[0] = raw
            return self.resource

        self.lib.xenforeignmemory_map_resource.side_effect = map_resource
        resource, requests = self.memory.map_ioreq(DOMID, 7)
        requests[0].vp_eport = 0x1234
        self.assertEqual(bytes(bridge.ffi.buffer(raw + 24, 4)), b"\x34\x12\x00\x00")
        self.memory.unmap_ioreq(resource)
        self.lib.xenforeignmemory_unmap_resource.assert_called_once_with(
            self.handle, self.resource
        )

    def test_null_resource_reports_ffi_errno(self):
        def map_resource(*args):
            bridge.ffi.errno = errno.EINVAL
            return bridge.ffi.NULL

        self.lib.xenforeignmemory_map_resource.side_effect = map_resource
        with self.assertRaises(OSError) as raised:
            self.memory.map_ioreq(DOMID, 7)
        self.assertEqual(raised.exception.errno, errno.EINVAL)
        self.lib.xenforeignmemory_unmap_resource.assert_not_called()


class IoreqLayoutTest(unittest.TestCase):
    def test_layout_and_state_bits_match_xen_wire_format(self):
        self.assertEqual(bridge.ffi.sizeof("ioreq_t"), IOREQ_WIRE.size)
        for name, offset in (
            ("addr", 0),
            ("data", 8),
            ("count", 16),
            ("size", 20),
            ("vp_eport", 24),
            ("_pad0", 28),
            ("type", 31),
        ):
            self.assertEqual(bridge.ffi.offsetof("ioreq_t", name), offset)
        for name, value in (
            ("STATE_IOREQ_NONE", 0),
            ("STATE_IOREQ_READY", IOREQ_READY),
            ("STATE_IOREQ_INPROCESS", IOREQ_INPROCESS),
            ("STATE_IORESP_READY", IORESP_READY),
            ("IOREQ_READ", 1),
            ("IOREQ_WRITE", 0),
            ("IOREQ_TYPE_PIO", IOREQ_TYPE_PIO),
        ):
            self.assertEqual(getattr(bridge.cdefs, name), value, name)

        request = bridge.ffi.new("ioreq_t *")
        view = memoryview(bridge.ffi.buffer(request, IOREQ_WIRE.size))
        IOREQ_WIRE.pack_into(
            view, 0, 0xEC, 0x123456789ABCDEF0, 1, 4, 11, 0x1122, 0xF1, 8
        )
        self.assertEqual(request.addr, 0xEC)
        self.assertEqual(request.data, 0x123456789ABCDEF0)
        self.assertEqual(request.vp_eport, 11)
        self.assertEqual(request._pad0, 0x1122)
        self.assertEqual(request.state, IOREQ_READY)
        self.assertEqual(request.data_is_ptr, 1)
        self.assertEqual(request.dir, bridge.cdefs.IOREQ_READ)
        self.assertEqual(request.df, 1)
        self.assertEqual(request._pad1, 1)
        request.state = bridge.cdefs.STATE_IORESP_READY
        self.assertEqual(view[IOREQ_STATE_OFFSET], 0xF3)
        request.dir = bridge.cdefs.IOREQ_WRITE
        self.assertEqual(view[IOREQ_STATE_OFFSET], 0xD3)
        self.assertEqual(request.type, 8)
        self.assertEqual(request._pad0, 0x1122)
        view.release()


class IoreqTest(unittest.TestCase):
    def setUp(self):
        self.guest = FakeGuest()
        self.memory = FakeMemory(self.guest)
        self.link = bridge.GuestLink(self.memory)
        self.dm = mock.Mock()
        self.evt = mock.Mock()
        self.dm.xendevicemodel_open.return_value = 1
        self.evt.xenevtchn_open.return_value = 2
        self.evt.xenevtchn_fd.return_value = 3
        self.evt.xenevtchn_bind_interdomain.side_effect = lambda handle, domid, remote: (
            remote + 100
        )
        self.dm.xendevicemodel_create_ioreq_server.side_effect = self.create
        self.dm.xendevicemodel_set_ioreq_server_state.side_effect = self.enable
        self.dm.xendevicemodel_map_io_range_to_ioreq_server.return_value = 0
        self.dm.xendevicemodel_destroy_ioreq_server.return_value = 0
        self.evt.xenevtchn_notify.return_value = 0
        self.evt.xenevtchn_notify.side_effect = self.notify
        self.evt.xenevtchn_unmask.return_value = 0
        patch = mock.patch.object(
            bridge, "xen_library", side_effect=[self.dm, self.evt]
        )
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.link.detach, "the test is over")

    def create(self, handle, domid, buffered, server_id):
        self.assertEqual(buffered, 0)
        server_id[0] = 7
        return 0

    def enable(self, handle, domid, server_id, enabled):
        self.assertTrue(self.memory.resource_mapped)
        if enabled:
            for cpu in range(2):
                struct.pack_into(
                    "<I", self.memory.ioreq, cpu * IOREQ_WIRE.size + 24, 11 + cpu
                )
        return 0

    def notify(self, handle, local):
        # Xen consumes the published response when the notified vCPU resumes.
        offset = (local - 111) * IOREQ_WIRE.size + IOREQ_STATE_OFFSET
        self.assertEqual(self.memory.ioreq[offset] & 0xF, IORESP_READY)
        self.memory.ioreq[offset] &= 0xF0
        return 0

    def server(self, port=bridge.DEFAULT_IO_PORT):
        server = bridge.IoreqServer(DOMID, port, self.memory)
        self.addCleanup(server.close)
        return server

    def request(self, server, cpu=0, **changes):
        fields = dict(
            addr=server.io_port,
            data=self.guest.announce(),
            count=1,
            size=4,
            remote=11 + cpu,
            pad=0,
            flags=IOREQ_READY,
            kind=IOREQ_TYPE_PIO,
        )
        fields.update(changes)
        offset = cpu * IOREQ_WIRE.size
        names = ("addr", "data", "count", "size", "remote", "pad", "flags", "kind")
        IOREQ_WIRE.pack_into(
            self.memory.ioreq, offset, *(fields[name] for name in names)
        )
        return cpu

    def test_registration_and_teardown(self):
        server = self.server(0xE0)
        self.assertEqual(server.ports, {111: 0, 112: 1})
        self.dm.xendevicemodel_map_io_range_to_ioreq_server.assert_called_once_with(
            1, DOMID, 7, 0, 0xE0, 0xE3
        )
        server.close()
        self.dm.xendevicemodel_set_ioreq_server_state.assert_called_with(1, DOMID, 7, 0)
        self.dm.xendevicemodel_destroy_ioreq_server.assert_called_once_with(1, DOMID, 7)
        self.assertFalse(self.memory.resource_mapped)
        # close() is idempotent, including cleanup callbacks.
        server.close()
        self.dm.xendevicemodel_destroy_ioreq_server.assert_called_once()

    def test_close_completes_pending_requests_before_destroy(self):
        server = self.server()
        self.request(server)
        self.request(server, cpu=1, flags=IOREQ_INPROCESS | IOREQ_READ)
        # A response may have been published just before an exception skipped its notification.
        self.request(server, cpu=2, flags=IORESP_READY, data=0x1234)
        notifications = []

        def notify(handle, local):
            self.dm.xendevicemodel_set_ioreq_server_state.assert_called_with(
                1, DOMID, 7, 0
            )
            self.dm.xendevicemodel_destroy_ioreq_server.assert_not_called()
            self.assertTrue(self.memory.resource_mapped)
            notifications.append(local)
            return self.notify(handle, local)

        self.evt.xenevtchn_notify.side_effect = notify
        server.close()
        self.assertEqual(notifications, [111, 112, 113])
        self.assertEqual(
            struct.unpack_from("<Q", self.memory.ioreq, 40)[0], 0xFFFFFFFFFFFFFFFF
        )
        self.assertEqual(struct.unpack_from("<Q", self.memory.ioreq, 72)[0], 0x1234)
        self.assertFalse(self.link.attached)
        self.assertFalse(self.memory.resource_mapped)

    def test_close_waits_for_response_consumption(self):
        server = self.server()
        self.request(server, flags=IOREQ_READY | IOREQ_READ)
        self.evt.xenevtchn_notify.side_effect = None

        def consume(delay):
            # Xen consumes the response while the bridge waits, however long that is: the server isn't destroyed yet.
            self.dm.xendevicemodel_destroy_ioreq_server.assert_not_called()
            self.memory.ioreq[30] &= 0xF0

        with mock.patch.object(bridge.time, "sleep", side_effect=consume) as sleep:
            server.close()
        sleep.assert_called()
        self.dm.xendevicemodel_destroy_ioreq_server.assert_called_once()

    def test_close_reports_unconsumed_response_without_waiting_forever(self):
        server = self.server()
        self.request(server)
        self.evt.xenevtchn_notify.side_effect = None
        with mock.patch.object(bridge, "DRAIN_TIMEOUT", 0):
            with mock.patch.object(bridge, "log") as log:
                server.close()
        messages = [call[0][0] for call in log.call_args_list]
        self.assertTrue(any("timed out" in message for message in messages), messages)
        self.dm.xendevicemodel_destroy_ioreq_server.assert_called_once()

    def test_pfns_and_close_on_different_vcpus(self):
        server = self.server()
        self.request(server)
        server.dispatch(0, self.link)
        self.assertTrue(self.link.attached)
        self.assertEqual(self.memory.ioreq[30] & 0xF, IORESP_READY)
        self.request(server, cpu=1, data=bridge.IO_DETACH)
        # The guest must remain stopped throughout unmapping its shared pages.
        unmap = self.memory.unmap

        def check_unmap(*args):
            self.assertEqual(self.memory.ioreq[62] & 0xF, IOREQ_INPROCESS)
            unmap(*args)

        with mock.patch.object(self.memory, "unmap", side_effect=check_unmap):
            server.dispatch(1, self.link)
        self.assertFalse(self.link.attached)
        self.assertEqual(self.memory.mapped, 0)
        self.assertEqual(self.memory.ioreq[62] & 0xF, IORESP_READY)

    def test_invalid_accesses_complete_without_mapping(self):
        server = self.server()
        for changes in (
            {"size": 1},
            {"count": 2},
            {"count": 0},
            {"addr": server.io_port + 1},
            {"kind": 1},
            {"flags": IOREQ_READY | IOREQ_DATA_IS_PTR},
            {"flags": IOREQ_READY | IOREQ_READ},
        ):
            with self.subTest(changes=changes):
                self.request(server, **changes)
                server.dispatch(0, self.link)
                self.assertFalse(self.link.attached)
                self.assertEqual(self.memory.mapped, 0)
                self.assertEqual(self.memory.ioreq[30] & 0xF, IORESP_READY)
        self.assertEqual(
            struct.unpack_from("<Q", self.memory.ioreq, 8)[0], bridge.IO_DETACH
        )

    def test_readback_acknowledges_mapping(self):
        server = self.server()

        def readback():
            self.request(server, flags=IOREQ_READY | IOREQ_READ)
            server.dispatch(0, self.link)
            return struct.unpack_from("<Q", self.memory.ioreq, 8)[0]

        self.assertEqual(readback(), bridge.IO_DETACH)
        self.request(server)
        server.dispatch(0, self.link)
        self.assertEqual(readback(), self.guest.announce())
        # A generation change invalidates the acknowledgement even before the next packet poll.
        self.guest.initialize(0x5678)
        self.assertEqual(readback(), bridge.IO_DETACH)
        self.assertEqual(self.memory.mapped, 0)
        # A rejected map must never echo the requested PFN as success.
        self.guest.set(SHM_SIGNATURE_OFFSET, 0)
        self.request(server)
        server.dispatch(0, self.link)
        self.assertEqual(readback(), bridge.IO_DETACH)

    def test_event_response_and_unmask(self):
        server = self.server()
        self.request(server)
        self.evt.xenevtchn_pending.return_value = 111
        with mock.patch.object(
            bridge.select, "select", side_effect=[([3], [], []), ([], [], [])]
        ):
            server.service(self.link)
        self.assertTrue(self.link.attached)
        self.evt.xenevtchn_notify.assert_called_once_with(2, 111)
        self.evt.xenevtchn_unmask.assert_called_once_with(2, 111)

    def test_registration_failure_cleans_up(self):
        bridge.ffi.errno = errno.EINVAL
        self.dm.xendevicemodel_map_io_range_to_ioreq_server.return_value = -1
        with self.assertRaises(OSError):
            bridge.IoreqServer(DOMID, bridge.DEFAULT_IO_PORT, self.memory)
        self.assertFalse(self.memory.resource_mapped)
        self.dm.xendevicemodel_destroy_ioreq_server.assert_called_once()
        self.evt.xenevtchn_close.assert_called_once()
        self.dm.xendevicemodel_close.assert_called_once()

    def test_port_validation(self):
        for value, expected in (("0xec", 0xEC), ("236", 0xEC), ("0xfffc", 0xFFFC)):
            self.assertEqual(bridge.parse_io_port(value), expected)
        for value in ("0", "-4", "0xed", "0xffff", "0x10000", "hello"):
            with self.assertRaises(bridge.argparse.ArgumentTypeError):
                bridge.parse_io_port(value)


class ShutdownTest(unittest.TestCase):
    def test_signals_request_shutdown_without_interrupting_an_operation(self):
        handlers = {}
        calls = []

        def set_signal(which, handler):
            handlers[which] = handler

        def follow_domain(this):
            calls.append("follow_domain")
            # Signals during an operation, repeated ones too, don't interrupt it.
            handlers[bridge.signal.SIGINT](bridge.signal.SIGINT, None)
            handlers[bridge.signal.SIGTERM](bridge.signal.SIGTERM, None)

        # Only main() and its loop are real: nothing touches Xen, the network or the command line.
        patches = mock.patch.multiple(
            bridge.Bridge,
            __init__=lambda this, args: None,
            follow_domain=follow_domain,
            serve=lambda this: calls.append("serve"),
            close=lambda this: calls.append("close"),
        )
        signals = mock.patch.object(bridge.signal, "signal", side_effect=set_signal)
        args = mock.patch.object(
            bridge, "parse_args", return_value=types.SimpleNamespace()
        )
        with patches, signals, args:
            bridge.main()
        # The current iteration finishes, then the bridge closes.
        self.assertEqual(calls, ["follow_domain", "serve", "close"])
        # Losing the terminal stops the bridge the same way.
        if sys.platform != "win32":
            self.assertEqual(
                handlers[bridge.signal.SIGHUP], handlers[bridge.signal.SIGINT]
            )

    def test_end_of_the_stream_closes_the_bridge(self):
        calls = []

        def serve(this):
            calls.append("serve")
            raise bridge.StreamEnded("end of file")

        patches = mock.patch.multiple(
            bridge.Bridge,
            __init__=lambda this, args: None,
            follow_domain=lambda this: calls.append("follow_domain"),
            serve=serve,
            close=lambda this: calls.append("close"),
        )
        signals = mock.patch.object(bridge.signal, "signal")
        args = mock.patch.object(bridge, "parse_args")
        with patches, signals, args, mock.patch.object(bridge, "log"):
            bridge.main()
        self.assertEqual(calls, ["follow_domain", "serve", "close"])


class FakeXenstore:
    """xenstore-list and xenstore-read over a dict of paths, standing in for bridge.query."""

    def __init__(self):
        self.entries = {"/local/domain/0/name": "Domain-0"}

    def add_domain(self, domid, smbios_uuid, name):
        base = "/local/domain/%d" % domid
        self.entries[base + "/vm"] = "/vm/%s" % smbios_uuid
        self.entries[base + "/name"] = name

    def remove_domain(self, domid):
        base = "/local/domain/%d/" % domid
        for path in [path for path in self.entries if path.startswith(base)]:
            del self.entries[path]

    def __call__(self, *command):
        if command[0] == "xenstore-list":
            prefix = command[1] + "/"
            children = {
                path[len(prefix) :].split("/")[0]
                for path in self.entries
                if path.startswith(prefix)
            }
            return "\n".join(sorted(children, key=int)) or None
        assert command[0] == "xenstore-read"
        # Like xenstore-read, fail if any of the paths is missing.
        if not all(path in self.entries for path in command[1:]):
            return None
        return "\n".join(self.entries[path] for path in command[1:])


UUID_A = "0b8e6a3c-1d2f-4e5a-9b7c-123456789abc"
UUID_B = "d4c3b2a1-0f9e-4d8c-8b7a-fedcba987654"
UUID_C = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9"


class DomainTest(unittest.TestCase):
    def setUp(self):
        self.xenstore = FakeXenstore()
        self.xenstore.add_domain(3, UUID_A, "win11")
        self.xenstore.add_domain(4, UUID_B, "linux")
        patch = mock.patch.object(bridge, "query", self.xenstore)
        patch.start()
        self.addCleanup(patch.stop)

    def test_resolve_xapi(self):
        self.assertEqual(bridge.resolve_domain(str(UUID_A).upper(), "vm"), UUID_A)
        self.assertEqual(bridge.resolve_domain("4", "vm"), UUID_B)
        self.assertEqual(bridge.resolve_domain("win11", "vm"), UUID_A)
        # A UUID needn't be running.
        self.xenstore.remove_domain(3)
        self.assertEqual(bridge.resolve_domain(str(UUID_A), "vm"), UUID_A)

    def test_resolve_xl(self):
        self.assertEqual(bridge.resolve_domain(str(UUID_A), "name"), "win11")
        self.assertEqual(bridge.resolve_domain("4", "name"), "linux")
        # A name needn't be running.
        self.xenstore.remove_domain(3)
        self.assertEqual(bridge.resolve_domain("win11", "name"), "win11")

    def test_resolve_failures(self):
        self.xenstore.remove_domain(3)
        for domain, key in (
            ("3", "vm"),
            ("0", "vm"),
            ("win11", "vm"),
            ("Domain-0", "vm"),
            ("3", "name"),
            (str(UUID_A), "name"),
        ):
            with self.assertRaises(SystemExit, msg=(domain, key)):
                bridge.resolve_domain(domain, key)
        # XAPI lets names repeat.
        self.xenstore.add_domain(7, UUID_A, "linux")
        with self.assertRaises(SystemExit):
            bridge.resolve_domain("linux", "vm")

    def follow(self, key, value, rebooted_uuid):
        domain = bridge.Domain(key, value)
        self.assertTrue(domain.poll())
        self.assertEqual(domain.domid, 3)
        domain.next_check = 0.0
        self.assertFalse(domain.poll())
        self.xenstore.remove_domain(3)
        self.xenstore.add_domain(9, rebooted_uuid, "win11")
        domain.next_check = 0.0
        self.assertTrue(domain.poll())
        self.assertEqual(domain.domid, 9)
        self.xenstore.remove_domain(9)
        domain.next_check = 0.0
        self.assertTrue(domain.poll())
        self.assertIsNone(domain.domid)

    def test_follow_xapi(self):
        self.follow("vm", UUID_A, UUID_A)

    def test_follow_xl(self):
        # xl gives the recreated domain a new UUID.
        self.follow("name", "win11", UUID_C)

    def test_xapi_ignores_names(self):
        domain = bridge.Domain("vm", UUID_A)
        self.xenstore.remove_domain(3)
        self.xenstore.add_domain(5, UUID_C, "win11")
        self.assertFalse(domain.poll())
        self.assertIsNone(domain.domid)


def reference_checksum(data):
    """RFC 1071's checksum, word by word."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class ChecksumTest(unittest.TestCase):
    def assertMatchesReference(self, data):
        self.assertEqual(
            bridge.checksum(data),
            reference_checksum(data),
            "%d bytes: %s" % (len(data), data.hex()),
        )

    def test_rfc1071_example(self):
        self.assertEqual(
            bridge.checksum(bytes.fromhex("0001f203f4f5f6f7")), ~0xDDF2 & 0xFFFF
        )

    def test_edge_cases(self):
        # A sum of 0 is all zeros, a multiple of 0xFFFF sums to 0xFFFF: they differ.
        for data in (b"", b"\0", b"\0\0\0\0", b"\xff\xff", b"\xff\xff\xff\xff"):
            self.assertEqual(bridge.checksum(data), reference_checksum(data))
        self.assertEqual(bridge.checksum(b"\0\0"), 0xFFFF)
        self.assertEqual(bridge.checksum(b"\xff\xff"), 0)
        self.assertEqual(bridge.checksum(b"\x00\x01\xff\xfe"), 0)
        # Odd lengths are padded with a zero byte at the end.
        self.assertEqual(bridge.checksum(b"\x12"), ~0x1200 & 0xFFFF)

    def test_random(self):
        generator = random.Random(1071)
        for length in range(bridge.MAX_FRAME + 1):
            data = bytes(generator.getrandbits(8) for _ in range(length))
            self.assertMatchesReference(data)

    def test_carry(self):
        # Every word but the last is 0xffff: the end-around carry decides the result.
        for length in range(1, 1025):
            self.assertMatchesReference(b"\xff" * (length - 1) + b"\x01")

    def test_frames_verify(self):
        # What the bridge builds for the guest is what it accepts from the guest.
        proxy = bridge.UdpProxy(
            types.SimpleNamespace(
                guest_ip="169.254.0.2",
                destination=("169.254.0.1", 50000),
                debugger=("192.0.2.7", 50000),
                local_port=None,
            )
        )
        proxy.guest_mac = b"\x02" * 6
        payload = (bytes(range(256)) * 6)[: bridge.MAX_FRAME - 42]
        for length in (0, 1, 2, 63, 1000, len(payload)):
            frame = proxy.frame_for_guest(payload[:length])
            self.assertEqual(len(frame), 42 + length)
            self.assertEqual(frame[42:], payload[:length])
            self.assertEqual(bridge.checksum(frame[14:34]), 0)
            self.assertIsNone(proxy.check_udp(frame, 20, len(frame) - 34))


class FilterTest(unittest.TestCase):
    GUEST = b"\xa9\xfe\x00\x02"
    OTHER = b"\xa9\xfe\x77\x28"
    HOST = b"\xa9\xfe\x00\x01"

    def make_proxy(
        self,
        guest_ip="169.254.0.2",
        destination=("169.254.0.1", 5364),
        debugger=("192.0.2.7", 50000),
    ):
        proxy = bridge.UdpProxy(
            types.SimpleNamespace(
                guest_ip=guest_ip,
                destination=destination,
                debugger=debugger,
                local_port=None,
            )
        )
        proxy.guest_mac = b"\x02" * 6
        proxy.sent = []
        # Connected to the debugger: no address to send to.
        proxy.socket = types.SimpleNamespace(send=proxy.sent.append)
        return proxy

    def guest_frame(self, source_ip, payload=b"hello"):
        # The proxy's frames for the guest, with the addresses swapped, make the guest's frames for the proxy.
        builder = self.make_proxy()
        builder.host_ip, builder.host_port = source_ip, 5364
        builder.guest_ip, builder.guest_port = self.HOST, 5364
        return builder.frame_for_guest(payload)

    def arp_request(self, sender_ip):
        mac = b"\x02" * 6
        return (
            b"\xff" * 6
            + mac
            + bridge.ETHERTYPE_ARP
            + struct.pack("!HHBBH", 1, 0x0800, 6, 4, bridge.ARP_REQUEST)
            + mac
            + sender_ip
            + bytes(6)
            + self.HOST
        ).ljust(60, b"\0")

    def test_forwards_the_guest(self):
        proxy = self.make_proxy()
        proxy.from_guest(self.guest_frame(self.GUEST))
        self.assertEqual(proxy.sent, [b"hello"])
        self.assertEqual((proxy.host_ip, proxy.host_port), (self.HOST, 5364))

    def test_debugger_is_decided_in_dom0(self):
        # Where the debugger really is and where the guest thinks it is are independent, and the guest's frames change
        # neither.
        proxy = self.make_proxy()
        proxy.from_guest(self.guest_frame(self.GUEST))
        self.assertEqual(proxy.sent, [b"hello"])
        self.assertEqual(proxy.debugger, ("192.0.2.7", 50000))
        self.assertEqual((proxy.host_ip, proxy.host_port), (self.HOST, 5364))

    def test_socket_is_connected_to_the_debugger(self):
        proxy = self.make_proxy()
        with mock.patch.object(bridge.socket, "socket") as socket_type:
            proxy.open_socket()
        connection = socket_type.return_value
        # From the debugger's port (no --local-port), and connected, so that the kernel drops anyone else's datagrams.
        connection.bind.assert_called_once_with(("0.0.0.0", 50000))
        connection.connect.assert_called_once_with(("192.0.2.7", 50000))
        # Not shared: no SO_REUSEADDR, so a second bridge on the same port fails instead of taking datagrams.
        connection.setsockopt.assert_not_called()
        order = [call[0] for call in connection.mock_calls]
        self.assertLess(order.index("bind"), order.index("connect"))

    def test_counts_refused_sends(self):
        proxy = self.make_proxy()

        def refuse(data):
            raise ConnectionRefusedError

        proxy.socket = types.SimpleNamespace(send=refuse)
        proxy.from_guest(self.guest_frame(self.GUEST))
        proxy.from_guest(self.guest_frame(self.GUEST))
        self.assertEqual(proxy.refused.count, 2)

    def test_reads_every_waiting_datagram(self):
        proxy = self.make_proxy()
        waiting = [b"%d" % number for number in range(RX_SLOTS + 2)]

        def recv(size):
            if not waiting:
                raise BlockingIOError
            return waiting.pop(0)

        proxy.socket = types.SimpleNamespace(recv=recv)
        # No more at once than the guest's RX ring holds.
        self.assertEqual(
            [frame[42:] for frame in proxy.from_debugger()],
            [b"%d" % number for number in range(RX_SLOTS)],
        )
        self.assertEqual(
            [frame[42:] for frame in proxy.from_debugger()], [b"16", b"17"]
        )
        self.assertEqual(proxy.from_debugger(), [])

    def test_stream_replaces_the_socket(self):
        proxy = self.make_proxy(debugger=None)
        proxy.from_guest(self.guest_frame(self.GUEST))
        self.assertEqual(proxy.sent, [b"hello"])
        opened = mock.patch.object(proxy, "open_stream")
        with opened as open_stream, mock.patch.object(bridge.socket, "socket") as udp:
            proxy.open_socket()
        open_stream.assert_called_once_with()
        udp.assert_not_called()

    def test_stream_refuses_a_terminal(self):
        proxy = self.make_proxy(debugger=None)
        std = types.SimpleNamespace(fileno=lambda: 0)
        with mock.patch.multiple(bridge.sys, stdin=std, stdout=std):
            with mock.patch.object(bridge.os, "isatty", return_value=True):
                with self.assertRaises(SystemExit):
                    proxy.open_socket()

    def test_stray_output_stays_out_of_the_stream(self):
        # In a process of its own, as it replaces the real stdout.
        code = """
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("xenkd_bridge", sys.argv[1])
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
proxy = bridge.UdpProxy(bridge.parse_args(["domain", "-"]))
proxy.open_socket()
print("stray print", flush=True)
os.write(1, b"stray write")
proxy.socket.send(b"hello")
"""
        process = subprocess.Popen(
            [sys.executable, "-c", code, BRIDGE_PATH],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        output, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, errors)
        self.assertEqual(output, b"\x00\x05hello")
        self.assertIn(b"stray print", errors)
        self.assertIn(b"stray write", errors)

    def test_ignores_other_hosts(self):
        proxy = self.make_proxy()
        proxy.from_guest(self.guest_frame(self.OTHER))
        self.assertEqual(proxy.sent, [])
        self.assertIsNone(proxy.guest_port)

    def test_ignores_other_arp(self):
        proxy = self.make_proxy()
        self.assertEqual(proxy.arp(self.arp_request(self.OTHER)), [])
        self.assertEqual(len(proxy.arp(self.arp_request(self.GUEST))), 1)

    def test_filters_by_destination(self):
        # The guest's frames are for HOST:5364.
        for address, port, host_ip in (
            ("169.254.0.1", 1234, self.HOST),
            ("169.254.119.40", 5364, self.OTHER),
        ):
            proxy = self.make_proxy(destination=(address, port))
            proxy.from_guest(self.guest_frame(self.GUEST))
            self.assertEqual(proxy.sent, [])
            # Only the destination is known, from the options.
            self.assertEqual((proxy.host_ip, proxy.host_port), (host_ip, port))
            self.assertIsNone(proxy.guest_port)

        proxy = self.make_proxy(destination=("169.254.0.1", 5364))
        proxy.from_guest(self.guest_frame(self.GUEST))
        self.assertEqual(proxy.sent, [b"hello"])
        self.assertEqual(proxy.guest_port, 5364)

    def test_answers_arp_for_the_destination_only(self):
        proxy = self.make_proxy(destination=("169.254.119.40", 5364))
        self.assertEqual(proxy.arp(self.arp_request(self.GUEST)), [])
        proxy = self.make_proxy(destination=("169.254.0.1", 5364))
        self.assertEqual(len(proxy.arp(self.arp_request(self.GUEST))), 1)

    def test_learns_the_guest_without_an_address(self):
        proxy = self.make_proxy(guest_ip="")
        self.assertIsNone(proxy.guest_ip)
        proxy.from_guest(self.guest_frame(self.OTHER))
        self.assertEqual(proxy.sent, [b"hello"])
        self.assertEqual(proxy.guest_ip, self.OTHER)


class FakePipes:
    """os.read and os.write on two non-blocking pipes, one each way."""

    READER, WRITER = 100, 101

    def __init__(self, capacity=1 << 20):
        self.incoming, self.outgoing = b"", b""
        self.capacity = capacity
        self.ended = False

    def read(self, fd, size):
        assert fd == self.READER and size > 0
        data, self.incoming = self.incoming[:size], self.incoming[size:]
        if not data and not self.ended:
            raise BlockingIOError
        return data

    def write(self, fd, data):
        assert fd == self.WRITER
        if self.ended:
            raise BrokenPipeError
        taken = bytes(data[: self.capacity - len(self.outgoing)])
        if not taken:
            raise BlockingIOError
        self.outgoing += taken
        return len(taken)


def stream_frame(datagram):
    # Independent of STREAM_HEADER.
    return bytes([len(datagram) >> 8, len(datagram) & 0xFF]) + datagram


class DatagramStreamTest(unittest.TestCase):
    def open(self, **options):
        pipes = FakePipes(**options)
        patcher = mock.patch.multiple(
            bridge.os, read=pipes.read, write=pipes.write, set_blocking=mock.DEFAULT
        )
        self.set_blocking = patcher.start()["set_blocking"]
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(bridge, "log")
        patcher.start()
        self.addCleanup(patcher.stop)
        return pipes, bridge.DatagramStream(pipes.READER, pipes.WRITER)

    def receive_all(self, stream):
        datagrams = []
        while True:
            try:
                datagrams.append(stream.recv(65535))
            except BlockingIOError:
                return datagrams

    def test_never_blocks(self):
        self.open()
        self.set_blocking.assert_has_calls(
            [mock.call(FakePipes.READER, False), mock.call(FakePipes.WRITER, False)]
        )

    def test_boundaries_survive_both_ways(self):
        datagrams = [b"a", b"", b"bc" * 700, b"x" * 65535, b"\0\0"]
        for size in (1, 2, 3, 1000, 1 << 20):
            pipes, stream = self.open()
            data = b"".join(map(stream_frame, datagrams))
            got = []
            # However the stream is cut up.
            for start in range(0, len(data), size):
                pipes.incoming += data[start : start + size]
                got += self.receive_all(stream)
            self.assertEqual(got, datagrams)

        pipes, stream = self.open()
        for datagram in datagrams[:3]:
            stream.send(datagram)
        self.assertEqual(pipes.outgoing, b"".join(map(stream_frame, datagrams[:3])))

    def test_leaves_the_next_frame_in_the_pipe(self):
        # Where select() still reports it, when the caller stops at a full RX ring.
        pipes, stream = self.open()
        pipes.incoming = stream_frame(b"one") + stream_frame(b"two")
        self.assertEqual(stream.recv(65535), b"one")
        self.assertEqual(pipes.incoming, stream_frame(b"two"))
        self.assertEqual(stream.received, b"")

    def test_stalled_pipe_drops_whole_frames(self):
        pipes, stream = self.open(capacity=1000)
        datagrams = [bytes([number]) * 1400 for number in range(60)]
        for datagram in datagrams:
            stream.send(datagram)
        self.assertLessEqual(len(stream.unsent), bridge.STREAM_BUFFER)
        self.assertGreater(stream.stalled.count, 0)

        # Once the pipe drains, what was kept comes out whole and in order.
        while stream.unsent:
            pipes.capacity += 777
            stream.flush()
        kept = datagrams[: len(datagrams) - stream.stalled.count]
        self.assertEqual(pipes.outgoing, b"".join(map(stream_frame, kept)))

    def test_buffer_holds_a_full_ring(self):
        _, stream = self.open(capacity=0)
        for _ in range(TX_SLOTS):
            stream.send(b"x" * (bridge.MAX_FRAME - 42))
        self.assertEqual(stream.stalled.count, 0)

    def test_end_of_the_stream(self):
        pipes, stream = self.open()
        # What arrived before the end is still passed on, but not a frame cut short.
        pipes.incoming = stream_frame(b"last") + b"\x00\x05abc"
        pipes.ended = True
        self.assertEqual(stream.recv(65535), b"last")
        with self.assertRaises(bridge.StreamEnded):
            stream.recv(65535)
        with self.assertRaises(bridge.StreamEnded):
            stream.send(b"too late")

    @unittest.skipIf(sys.platform == "win32", "select() needs sockets on Windows")
    def test_bridge_serves_real_pipes(self):
        debugger_reader, writer = os.pipe()
        reader, debugger_writer = os.pipe()
        for fd in (debugger_reader, writer, reader):
            self.addCleanup(os.close, fd)
        frames = []
        this = bridge.Bridge.__new__(bridge.Bridge)
        this.args = types.SimpleNamespace(verbose=False)
        this.server = None
        this.domain = types.SimpleNamespace(time_to_poll=lambda: 1.0)
        this.link = types.SimpleNamespace(
            timeout=lambda limit: limit,
            poll=lambda: [],
            attached=True,
            send=frames.append,
        )
        stream = bridge.DatagramStream(reader, writer)
        this.proxy = FilterTest().make_proxy(debugger=None)
        this.proxy.socket = stream

        count = RX_SLOTS + 2
        sent = [b"%d" % number for number in range(count)]
        os.write(debugger_writer, b"".join(map(stream_frame, sent)))
        this.serve()
        self.assertEqual(len(frames), RX_SLOTS)
        # The rest was left for select() to report.
        this.serve()
        self.assertEqual([frame[42:] for frame in frames], sent)

        # Fill the pipe until some is left over, which serve() writes once there's room.
        while not stream.unsent:
            stream.send(b"x" * 1000)
        while stream.unsent:
            os.read(debugger_reader, 65536)
            this.serve()

        os.close(debugger_writer)
        with self.assertRaises(bridge.StreamEnded):
            this.serve()


class ClaimTest(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "abstract unix sockets")
    def test_one_bridge_per_domain(self):
        name = "test-%d" % os.getpid()
        claim = bridge.claim_domain(name)
        with self.assertRaises(SystemExit):
            bridge.claim_domain(name)
        bridge.claim_domain(name + "-other").close()
        claim.close()
        bridge.claim_domain(name).close()


class ArgumentTest(unittest.TestCase):
    def parse(self, *argv):
        with mock.patch.object(sys, "stderr", io.StringIO()):
            return bridge.parse_args(list(argv))

    def test_debugger(self):
        args = self.parse("guest", "192.0.2.7:50000", "--local-port", "50001")
        self.assertEqual(args.debugger, ("192.0.2.7", 50000))
        self.assertEqual(args.local_port, 50001)
        self.assertIsNone(self.parse("guest", "-").debugger)
        self.assertIsNone(self.parse("--fast", "guest", "-", "-v").debugger)

    def test_bad_arguments(self):
        for argv in (
            ["guest"],
            ["guest", "50000"],
            ["guest", "-", "--local-port", "1"],
        ):
            with self.assertRaises(SystemExit):
                self.parse(*argv)


if __name__ == "__main__":
    unittest.main()
