#!/usr/bin/env python3
"""Tests for xenkd-relay.py: its framing, and both ends joined by pipes in one process, with loopback UDP sockets
standing in for the bridge and WinDbg.

Run with `python3 test_xenkd_relay.py` from anywhere.
"""

import importlib.util
import io
import os
import socket
import sys
import threading
import unittest
from unittest import mock

RELAY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "xenkd-relay.py")
spec = importlib.util.spec_from_file_location("xenkd_relay", RELAY_PATH)
if spec is None or spec.loader is None:
    raise ImportError("cannot load %s" % RELAY_PATH)
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)

LOOPBACK = "127.0.0.1"


def udp_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOOPBACK, 0))
    sock.settimeout(5)
    return sock


class FramingTests(unittest.TestCase):
    def roundtrip(self, datagrams):
        stream = io.BytesIO()
        for datagram in datagrams:
            relay.write_frame(stream, datagram)
        stream.seek(0)
        return [relay.read_frame(stream) for _ in datagrams], relay.read_frame(stream)

    def test_datagrams_keep_their_boundaries(self):
        datagrams = [b"abc", b"", b"x" * relay.MAX_DATAGRAM, b"\0\0", b"d"]
        got, end = self.roundtrip(datagrams)
        self.assertEqual(got, datagrams)
        self.assertIsNone(end)

    def test_length_is_big_endian(self):
        stream = io.BytesIO()
        relay.write_frame(stream, b"x" * 0x102)
        self.assertEqual(stream.getvalue()[:2], b"\x01\x02")

    def test_a_frame_cut_short_ends_the_stream(self):
        for data in (b"\x00", b"\x00\x05abc"):
            with mock.patch.object(relay, "log"):
                self.assertIsNone(relay.read_frame(io.BytesIO(data)))

    def test_reads_that_return_less_are_retried(self):
        class Dribble(io.RawIOBase):
            def __init__(self, data):
                self.data = data

            def readable(self):
                return True

            def read(self, size=-1):
                chunk, self.data = self.data[:1], self.data[1:]
                return chunk

        stream = Dribble(b"\x00\x03abc\x00\x00")
        self.assertEqual(relay.read_frame(stream), b"abc")
        self.assertEqual(relay.read_frame(stream), b"")
        self.assertIsNone(relay.read_frame(stream))


class RelayTests(unittest.TestCase):
    """bridge socket <-> server relay <-> pipes <-> client relay <-> debugger socket."""

    def setUp(self):
        patcher = mock.patch.object(relay, "log")
        self.log = patcher.start()
        self.addCleanup(patcher.stop)

        self.bridge = udp_socket()
        self.debugger = udp_socket()
        self.server_sock = udp_socket()
        self.client_sock = udp_socket()
        for sock in (self.bridge, self.debugger, self.server_sock, self.client_sock):
            self.addCleanup(sock.close)

        to_server_r, to_server_w = os.pipe()
        to_client_r, to_client_w = os.pipe()
        self.client_end = (os.fdopen(to_client_r, "rb"), os.fdopen(to_server_w, "wb"))
        self.server_end = (os.fdopen(to_server_r, "rb"), os.fdopen(to_client_w, "wb"))
        for stream in self.client_end + self.server_end:
            self.addCleanup(self.close_quietly, stream)

        self.server = relay.Relay(
            self.server_sock, *self.server_end, peer=None, learn_peer=True
        )
        self.client = relay.Relay(
            self.client_sock,
            *self.client_end,
            peer=self.debugger.getsockname(),
            learn_peer=False,
        )
        self.threads = []
        for r in (self.server, self.client):
            thread = threading.Thread(target=r.run, daemon=True)
            thread.start()
            self.threads.append(thread)
        self.addCleanup(self.stop)

    @staticmethod
    def close_quietly(stream):
        try:
            stream.close()
        except OSError:
            pass

    def stop(self):
        # Closing a relay's writer ends the other's reader, which ends it, and so on.
        self.close_quietly(self.client_end[1])
        self.close_quietly(self.server_end[1])
        for thread in self.threads:
            thread.join(5)

    def test_bridge_to_debugger_and_back(self):
        self.bridge.sendto(b"to windbg", self.server_sock.getsockname())
        data, source = self.debugger.recvfrom(relay.MAX_DATAGRAM)
        self.assertEqual(data, b"to windbg")
        # The debugger sees the client's socket, which it can reply to.
        self.assertEqual(source, self.client_sock.getsockname())

        self.debugger.sendto(b"to target", source)
        data, source = self.bridge.recvfrom(relay.MAX_DATAGRAM)
        self.assertEqual(data, b"to target")
        self.assertEqual(source, self.server_sock.getsockname())

    def test_boundaries_and_order_survive(self):
        datagrams = [b"a", b"", b"bc" * 700, b"d", b"\0" * 1500]
        for datagram in datagrams:
            self.bridge.sendto(datagram, self.server_sock.getsockname())
        got = [self.debugger.recvfrom(relay.MAX_DATAGRAM)[0] for _ in datagrams]
        self.assertEqual(got, datagrams)

    def test_server_follows_a_bridge_that_moves(self):
        self.bridge.sendto(b"one", self.server_sock.getsockname())
        self.debugger.recvfrom(relay.MAX_DATAGRAM)
        other = udp_socket()
        self.addCleanup(other.close)
        other.sendto(b"two", self.server_sock.getsockname())
        _, source = self.debugger.recvfrom(relay.MAX_DATAGRAM)

        self.debugger.sendto(b"reply", source)
        self.assertEqual(other.recvfrom(relay.MAX_DATAGRAM)[0], b"reply")

    def test_client_ignores_anyone_but_the_debugger(self):
        stranger = udp_socket()
        self.addCleanup(stranger.close)
        self.bridge.sendto(b"hello", self.server_sock.getsockname())
        self.debugger.recvfrom(relay.MAX_DATAGRAM)

        stranger.sendto(b"spoof", self.client_sock.getsockname())
        self.debugger.sendto(b"real", self.client_sock.getsockname())
        # The bridge gets the debugger's datagram first and only: the stranger's was dropped, not just delayed.
        self.assertEqual(self.bridge.recvfrom(relay.MAX_DATAGRAM)[0], b"real")
        self.bridge.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            self.bridge.recvfrom(relay.MAX_DATAGRAM)

    def test_frames_before_the_bridge_is_known_are_dropped(self):
        self.debugger.sendto(b"too early", self.client_sock.getsockname())
        self.debugger.settimeout(0.3)
        self.bridge.sendto(b"now", self.server_sock.getsockname())
        self.assertEqual(self.debugger.recvfrom(relay.MAX_DATAGRAM)[0], b"now")
        self.bridge.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            self.bridge.recvfrom(relay.MAX_DATAGRAM)

    def test_the_relay_ends_with_its_stream(self):
        self.close_quietly(self.server_end[1])
        self.threads[1].join(5)
        self.assertFalse(self.threads[1].is_alive())
        self.close_quietly(self.client_end[1])
        self.threads[0].join(5)
        self.assertFalse(self.threads[0].is_alive())


class ArgumentTests(unittest.TestCase):
    def parse(self, *argv):
        with mock.patch.object(sys, "stderr", io.StringIO()):
            return relay.parse_args(list(argv))

    def test_client_command_follows_the_dashes(self):
        args = self.parse("client", "127.0.0.1:50000", "--", "ssh", "root@dom0", "-T")
        self.assertEqual(args.debugger, ("127.0.0.1", 50000))
        self.assertEqual(args.command, ["ssh", "root@dom0", "-T"])

    def test_client_needs_a_command(self):
        with self.assertRaises(SystemExit):
            self.parse("client", "127.0.0.1:50000", "--")

    def test_server_defaults(self):
        args = self.parse("server")
        self.assertEqual(args.listen, ("127.0.0.1", 5365))

    def test_local_port_defaults_next_to_the_debugger(self):
        self.assertEqual(relay.default_local_port(50000), 50001)
        self.assertEqual(relay.default_local_port(65535), 65534)


if __name__ == "__main__":
    unittest.main()
