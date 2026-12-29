#!/usr/bin/env python3
"""Tests for xenkd-relay.py: its framing, and the relay between a loopback UDP socket standing in for WinDbg and pipes
standing in for ssh and the bridge.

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
    """debugger socket <-> relay <-> pipes, whose other end stands in for the bridge."""

    def setUp(self):
        patcher = mock.patch.object(relay, "log")
        self.log = patcher.start()
        self.addCleanup(patcher.stop)

        self.debugger = udp_socket()
        self.sock = udp_socket()
        for sock in (self.debugger, self.sock):
            self.addCleanup(sock.close)

        relay_reader, bridge_writer = os.pipe()
        bridge_reader, relay_writer = os.pipe()
        self.relay_end = (os.fdopen(relay_reader, "rb"), os.fdopen(relay_writer, "wb"))
        self.reader = os.fdopen(bridge_reader, "rb")
        self.writer = os.fdopen(bridge_writer, "wb")
        for stream in self.relay_end + (self.reader, self.writer):
            self.addCleanup(self.close_quietly, stream)

        self.relay = relay.Relay(
            self.sock, *self.relay_end, debugger=self.debugger.getsockname()
        )
        self.thread = threading.Thread(target=self.relay.run, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    @staticmethod
    def close_quietly(stream):
        try:
            stream.close()
        except OSError:
            pass

    def stop(self):
        self.close_quietly(self.writer)
        self.thread.join(5)

    def test_bridge_to_debugger_and_back(self):
        relay.write_frame(self.writer, b"to windbg")
        data, source = self.debugger.recvfrom(relay.MAX_DATAGRAM)
        self.assertEqual(data, b"to windbg")
        # The debugger sees the relay's socket, which it can reply to.
        self.assertEqual(source, self.sock.getsockname())

        self.debugger.sendto(b"to target", source)
        self.assertEqual(relay.read_frame(self.reader), b"to target")

    def test_boundaries_and_order_survive(self):
        datagrams = [b"a", b"", b"bc" * 700, b"d", b"\0" * 1500]
        for datagram in datagrams:
            relay.write_frame(self.writer, datagram)
        got = [self.debugger.recvfrom(relay.MAX_DATAGRAM)[0] for _ in datagrams]
        self.assertEqual(got, datagrams)

        for datagram in datagrams:
            self.debugger.sendto(datagram, self.sock.getsockname())
        self.assertEqual([relay.read_frame(self.reader) for _ in datagrams], datagrams)

    def test_ignores_anyone_but_the_debugger(self):
        stranger = udp_socket()
        self.addCleanup(stranger.close)
        stranger.sendto(b"spoof", self.sock.getsockname())
        self.debugger.sendto(b"real", self.sock.getsockname())
        # The bridge gets the debugger's datagram first and only: the stranger's was dropped, not just delayed.
        self.assertEqual(relay.read_frame(self.reader), b"real")

    def test_ends_with_the_stream(self):
        self.close_quietly(self.writer)
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())


class CommandTests(unittest.TestCase):
    """run(), with this Python as the command, in place of ssh."""

    def run_command(self, code):
        args = relay.parse_args(["127.0.0.1:50000", "--", sys.executable, "-c", code])
        # Any free port.
        opened = mock.patch.object(
            relay, "open_socket", side_effect=lambda *_: udp_socket()
        )
        with opened, mock.patch.object(relay, "log"):
            return relay.run(args)

    def test_exits_with_the_command(self):
        self.assertEqual(self.run_command("pass"), 0)
        self.assertEqual(self.run_command("raise SystemExit(3)"), 1)

    def test_the_command_can_clean_up(self):
        # It closed its stdout, but gets to exit by itself once its stdin ends, rather than being killed.
        code = "import os, sys; os.close(1); sys.stdin.read(); os._exit(0)"
        self.assertEqual(self.run_command(code), 0)

    def test_command_not_found(self):
        args = relay.parse_args(["127.0.0.1:50000", "--", "no-such-command-here"])
        opened = mock.patch.object(
            relay, "open_socket", side_effect=lambda *_: udp_socket()
        )
        with opened, mock.patch.object(relay, "log"):
            with self.assertRaises(SystemExit):
                relay.run(args)


class ArgumentTests(unittest.TestCase):
    def parse(self, *argv):
        with mock.patch.object(sys, "stderr", io.StringIO()):
            return relay.parse_args(list(argv))

    def test_command_follows_the_dashes(self):
        args = self.parse("127.0.0.1:50000", "--", "ssh", "root@dom0", "-v", "--", "-")
        self.assertEqual(args.debugger, ("127.0.0.1", 50000))
        self.assertEqual(args.command, ["ssh", "root@dom0", "-v", "--", "-"])
        self.assertFalse(args.verbose)

    def test_options_on_either_side_of_the_address(self):
        for argv in (
            ["-v", "--local-port", "5", "127.0.0.1:50000"],
            ["127.0.0.1:50000", "-v", "--local-port", "5"],
        ):
            args = self.parse(*(argv + ["--", "ssh"]))
            self.assertEqual((args.verbose, args.local_port), (True, 5))
            self.assertEqual(args.command, ["ssh"])

    def test_needs_a_command(self):
        for argv in (["127.0.0.1:50000"], ["127.0.0.1:50000", "--"]):
            with self.assertRaises(SystemExit):
                self.parse(*argv)

    def test_local_port_defaults_next_to_the_debugger(self):
        self.assertEqual(relay.default_local_port(50000), 50001)
        self.assertEqual(relay.default_local_port(65535), 65534)


if __name__ == "__main__":
    unittest.main()
