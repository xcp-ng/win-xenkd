#!/usr/bin/env python3
"""Run the bridge over ssh, and carry its datagrams to WinDbg, when dom0 can't reach the debug host.

Runs on the debug host (Windows is fine), with WinDbg listening on <port>, and starts xenkd-bridge.py in dom0:

    python xenkd-relay.py 127.0.0.1:<port> -- ssh root@dom0 /root/xenkd-bridge.py <domain> -

Everything after "--" is the command that starts the bridge. It can be any program that connects its stdin and stdout to
the bridge's, such as ssh with an identity file or through a jump host. The bridge's last argument, "-", makes it use
them instead of a UDP socket. ssh doesn't need any port forwarding.

ssh carries a stream of bytes, which doesn't keep the boundaries between datagrams, as KDNET needs. So each datagram
follows its length (two bytes, big-endian), which is why netcat can't replace this script.

The command's stderr is the bridge's log. The relay exits when the command does, and the other way around.
"""

import argparse
import socket
import struct
import subprocess
import sys
import threading
from typing import BinaryIO, List, Optional, Tuple

Address = Tuple[str, int]

# What a frame's two-byte length can hold, and so the largest datagram. The bridge has the other end (STREAM_HEADER
# there): keep the two the same.
MAX_DATAGRAM = 0xFFFF
FRAME_HEADER = struct.Struct("!H")
# How often the UDP thread looks up from recvfrom to see whether it should stop.
POLL_SECONDS = 0.2


def log(message: str) -> None:
    try:
        print(message, file=sys.stderr, flush=True)
    except OSError:
        # The terminal went away: losing the message beats failing the relay.
        pass


def read_frame(stream: BinaryIO) -> Optional[bytes]:
    """Read one datagram from the stream, or None when the stream ends. A frame cut short ends it too."""
    header = read_exactly(stream, FRAME_HEADER.size)
    if header is None:
        return None
    (length,) = FRAME_HEADER.unpack(header)
    if length == 0:
        return b""
    payload = read_exactly(stream, length)
    if payload is None:
        log("the stream ended in the middle of a frame")
    return payload


def read_exactly(stream: BinaryIO, size: int) -> Optional[bytes]:
    data = b""
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def write_frame(stream: BinaryIO, datagram: bytes) -> None:
    stream.write(FRAME_HEADER.pack(len(datagram)) + datagram)
    stream.flush()


class Notice:
    """Log a recurring problem once, and again only after it has gone away and come back."""

    def __init__(self, message: str) -> None:
        self.message = message
        self.active = False

    def raised(self, detail: object) -> None:
        if not self.active:
            self.active = True
            log("%s (%s)" % (self.message, detail))

    def cleared(self) -> None:
        self.active = False


class Relay:
    """Pass datagrams between the debugger, over a UDP socket, and the bridge, over a stream, until the stream ends.

    The debugger's address is where datagrams from the stream go, and the only source accepted on the socket.
    """

    def __init__(
        self,
        sock: socket.socket,
        reader: BinaryIO,
        writer: BinaryIO,
        debugger: Address,
        verbose: bool = False,
    ) -> None:
        self.sock = sock
        self.reader = reader
        self.writer = writer
        self.debugger = debugger
        self.verbose = verbose
        self.stopping = threading.Event()
        self.unreachable = Notice("the debugger isn't listening")
        self.stranger = Notice("dropping datagrams that aren't from the debugger")

    def run(self) -> None:
        """Relay until the stream ends. The caller owns the socket, and closes it."""
        self.sock.settimeout(POLL_SECONDS)
        thread = threading.Thread(
            target=self.datagrams_to_stream, name="udp", daemon=True
        )
        thread.start()
        try:
            self.stream_to_datagrams()
        finally:
            self.stopping.set()
            thread.join(POLL_SECONDS * 10)

    def datagrams_to_stream(self) -> None:
        while not self.stopping.is_set():
            try:
                datagram, source = self.sock.recvfrom(MAX_DATAGRAM)
            except socket.timeout:
                continue
            except (ConnectionResetError, ConnectionRefusedError) as e:
                # Windows reports an ICMP port unreachable for an earlier send as an error from the next receive.
                self.unreachable.raised(e)
                continue
            except OSError:
                return
            if source != self.debugger:
                self.stranger.raised("%s:%d" % source)
                continue
            self.unreachable.cleared()
            if self.verbose:
                log("debugger > bridge: %d bytes" % len(datagram))
            try:
                write_frame(self.writer, datagram)
            except (OSError, ValueError):
                # The stream is gone, and the other thread sees its end too.
                return

    def stream_to_datagrams(self) -> None:
        while True:
            datagram = read_frame(self.reader)
            if datagram is None:
                log("the stream ended")
                return
            if self.verbose:
                log("bridge > debugger: %d bytes" % len(datagram))
            try:
                self.sock.sendto(datagram, self.debugger)
            except OSError as e:
                self.unreachable.raised(e)


def open_socket(debugger: Address, local_port: int) -> socket.socket:
    # Only loopback needs to be reachable when WinDbg is on this machine at 127.0.0.1. Otherwise its replies come to
    # whichever address it sees us at.
    local_ip = "127.0.0.1" if debugger[0].startswith("127.") else "0.0.0.0"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((local_ip, local_port))
    except OSError as e:
        sock.close()
        raise SystemExit("cannot use udp %s:%d: %s" % (local_ip, local_port, e))
    return sock


def run(args: argparse.Namespace) -> int:
    """Start the command, and relay between it and the debugger until it ends. Returns the exit status."""
    try:
        debugger = socket.gethostbyname(args.debugger[0]), args.debugger[1]
    except OSError as e:
        raise SystemExit("bad debugger address %s: %s" % (args.debugger[0], e))
    local_port = args.local_port or default_local_port(debugger[1])
    sock = open_socket(debugger, local_port)
    log(
        "sending to the debugger at %s:%d from udp port %d" % (debugger + (local_port,))
    )
    log("running: %s" % " ".join(args.command))
    try:
        process = subprocess.Popen(
            args.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
    except OSError as e:
        sock.close()
        raise SystemExit("cannot run %s: %s" % (args.command[0], e))
    assert process.stdin is not None and process.stdout is not None
    try:
        with sock:
            Relay(sock, process.stdout, process.stdin, debugger, args.verbose).run()
    except KeyboardInterrupt:
        log("stopping")
    finally:
        stop_process(process)
    if process.returncode:
        log("the command exited with status %d" % process.returncode)
        return 1
    return 0


def stop_process(process: "subprocess.Popen[bytes]") -> None:
    """End the bridge by closing its stdin, and give it time to let go of the guest before resorting to more."""
    for stream in (process.stdin, process.stdout):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def default_local_port(debugger_port: int) -> int:
    """A port next to WinDbg's, which usually holds it already. Fixed, so that a restarted relay is the same target to
    WinDbg."""
    return debugger_port + 1 if debugger_port < 0xFFFF else debugger_port - 1


def parse_address(text: str) -> Address:
    host, separator, port = text.rpartition(":")
    if not separator or not host or not port.isdigit():
        raise argparse.ArgumentTypeError("expected HOST:PORT, got %r" % text)
    return host, int(port)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    summary, _, details = (__doc__ or "").partition("\n\n")
    parser = argparse.ArgumentParser(
        usage="%(prog)s [-h] [--local-port PORT] [-v] HOST:PORT -- COMMAND...",
        description=summary,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=details,
    )
    parser.add_argument(
        "debugger",
        type=parse_address,
        metavar="HOST:PORT",
        help="where WinDbg listens, as this machine reaches it: the only address the"
        " relay sends to and accepts datagrams from",
    )
    parser.add_argument(
        "--local-port",
        type=int,
        metavar="PORT",
        help="the UDP port to talk to the debugger from (default: the debugger's plus"
        " one). It stays the same across restarts, so that WinDbg keeps seeing the"
        " target at the same address",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="log every datagram passed in either direction",
    )
    # Split off the command first: argparse would take our own options after HOST:PORT for a part of it.
    if argv is None:
        argv = sys.argv[1:]
    end = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:end])
    args.command = argv[end + 1 :]
    if not args.command:
        parser.error("give the command that starts the bridge after --")
    return args


def main() -> None:
    try:
        status = run(parse_args())
    except KeyboardInterrupt:
        status = 0
    sys.exit(status)


if __name__ == "__main__":
    main()
