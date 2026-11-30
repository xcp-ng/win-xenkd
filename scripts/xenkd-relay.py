#!/usr/bin/env python3
"""Carry the bridge's UDP over an ssh connection, when dom0 can't reach the debugger but the debug host can reach dom0.

The bridge sends KDNET's datagrams to one address, as dom0 reaches it. Here that is a relay in dom0, on its loopback. The
relay wraps each datagram in a frame (two bytes of length, then the datagram) and writes it to its stdout, which is an ssh
session started by the relay on the debug host. That relay unwraps the frames and sends the datagrams to WinDbg, and
does the same for WinDbg's replies in the other direction. Datagram boundaries survive, which a plain TCP forward would
lose. ssh doesn't need any port forwarding: the relays talk over the session's stdin and stdout.

On the debug host (Windows is fine), with WinDbg listening on <port>, and this script copied to dom0 with LF endings:

    python xenkd-relay.py client 127.0.0.1:<port> -- ssh root@dom0 python3 /root/xenkd-relay.py server

In dom0, the bridge talks to the relay as if it were the debugger. The bridge's own socket must not use the relay's port
(it defaults to the debugger's), hence --local-port:

    xenkd-bridge.py <domain> 127.0.0.1:5365 --local-port <port>

Everything after "--" is the command that starts the dom0 end. It can be any program that connects its stdin and stdout
to "xenkd-relay.py server" in dom0, such as ssh with an identity file or through a jump host. The command's stderr is
the relays' log. A failed ssh, or either relay exiting, stops the other.
"""

import argparse
import socket
import struct
import subprocess
import sys
import threading
from typing import BinaryIO, List, Optional, Tuple

Address = Tuple[str, int]

# What a frame's two-byte length can hold, and so the largest datagram.
MAX_DATAGRAM = 0xFFFF
FRAME_HEADER = struct.Struct("!H")
DEFAULT_LISTEN = "127.0.0.1:5365"
# How often a relay's UDP thread looks up from recvfrom to see whether it should stop.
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
    """Pass datagrams between a UDP socket and a stream of frames, until the stream ends.

    The peer is where datagrams from the stream go, and the only source accepted on the socket. With learn_peer it's
    whoever sent the last datagram, and is unknown until one arrives: that is the bridge, which this relay can't be told
    the port of, as it may change between runs. It's a loopback socket, so only dom0's own processes can be that peer.
    """

    def __init__(
        self,
        sock: socket.socket,
        reader: BinaryIO,
        writer: BinaryIO,
        peer: Optional[Address],
        learn_peer: bool,
        verbose: bool = False,
    ) -> None:
        self.sock = sock
        self.reader = reader
        self.writer = writer
        self.peer = peer
        self.learn_peer = learn_peer
        self.verbose = verbose
        self.stopping = threading.Event()
        self.unreachable = Notice("the peer isn't listening")
        self.no_peer = Notice(
            "dropping frames: no datagram has arrived yet to say where to send them"
        )
        self.stranger = Notice("dropping datagrams from a source that isn't the peer")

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
            if self.learn_peer:
                if source != self.peer:
                    log("talking to %s:%d" % source)
                    self.peer = source
            elif source != self.peer:
                self.stranger.raised("%s:%d" % source)
                continue
            self.unreachable.cleared()
            if self.verbose:
                log("%d bytes from %s:%d" % ((len(datagram),) + source))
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
            if self.peer is None:
                self.no_peer.raised("%d bytes" % len(datagram))
                continue
            self.no_peer.cleared()
            if self.verbose:
                log("%d bytes to %s:%d" % ((len(datagram),) + self.peer))
            try:
                self.sock.sendto(datagram, self.peer)
            except OSError as e:
                self.unreachable.raised(e)
                continue


def resolve(address: Address, what: str) -> Address:
    try:
        return socket.gethostbyname(address[0]), address[1]
    except OSError as e:
        raise SystemExit("bad %s address %s: %s" % (what, address[0], e))


def bind(address: Address, what: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(address)
    except OSError as e:
        sock.close()
        raise SystemExit(
            "cannot listen on udp %s:%d for %s: %s" % (address + (what, e))
        )
    return sock


def run_server(args: argparse.Namespace) -> int:
    """The dom0 end: the bridge's debugger, with the stream on stdin and stdout."""
    listen = resolve(args.listen, "listen")
    sock = bind(listen, "the bridge")
    log("waiting for the bridge to send to udp %s:%d" % listen)
    # Nothing else may be written to stdout: it's the stream.
    with sock:
        Relay(
            sock,
            sys.stdin.buffer,
            sys.stdout.buffer,
            peer=None,
            learn_peer=True,
            verbose=args.verbose,
        ).run()
    return 0


def run_client(args: argparse.Namespace) -> int:
    """The debug host's end: WinDbg's address, with the stream on a command's stdin and stdout."""
    debugger = resolve(args.debugger, "debugger")
    # Only loopback needs to be reachable when WinDbg is on this machine at 127.0.0.1. Otherwise its replies come to
    # whichever address it sees us at.
    local_ip = "127.0.0.1" if debugger[0].startswith("127.") else "0.0.0.0"
    local_port = args.local_port or default_local_port(debugger[1])
    sock = bind((local_ip, local_port), "the debugger")
    log(
        "sending to the debugger at %s:%d from udp port %d" % (debugger + (local_port,))
    )
    command = args.command
    log("running: %s" % " ".join(command))
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
    except OSError as e:
        sock.close()
        raise SystemExit("cannot run %s: %s" % (command[0], e))
    assert process.stdin is not None and process.stdout is not None
    try:
        with sock:
            Relay(
                sock,
                process.stdout,
                process.stdin,
                peer=debugger,
                learn_peer=False,
                verbose=args.verbose,
            ).run()
    except KeyboardInterrupt:
        log("stopping")
    finally:
        stop_process(process)
    status = process.returncode
    if status:
        log("the command exited with status %d" % status)
    return 1 if status else 0


def stop_process(process: "subprocess.Popen[bytes]") -> None:
    for stream in (process.stdin, process.stdout):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass
    try:
        process.wait(2)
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
        description=summary,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=details,
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="log every datagram passed in either direction",
    )
    modes = parser.add_subparsers(dest="mode", metavar="{server,client}")
    modes.required = True
    server = modes.add_parser(
        "server",
        parents=[common],
        help="the dom0 end, run by the client's command; the stream is its stdin and stdout",
    )
    server.add_argument(
        "--listen",
        type=parse_address,
        default=parse_address(DEFAULT_LISTEN),
        metavar="HOST:PORT",
        help="where the bridge sends to, as its debugger argument (default: %s)"
        % DEFAULT_LISTEN,
    )
    client = modes.add_parser(
        "client",
        parents=[common],
        help="the debug host's end: run the command that starts the server, and"
        " forward to the debugger",
    )
    client.add_argument(
        "debugger",
        type=parse_address,
        metavar="HOST:PORT",
        help="where WinDbg listens, as this machine reaches it: the only address the"
        " client sends to and accepts datagrams from",
    )
    client.add_argument(
        "--local-port",
        type=int,
        metavar="PORT",
        help="the UDP port to talk to the debugger from (default: the debugger's plus"
        " one). It stays the same across restarts, so that WinDbg keeps seeing the"
        " target at the same address",
    )
    client.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        metavar="-- COMMAND",
        help="the command that runs 'xenkd-relay.py server' in dom0, such as ssh",
    )
    args = parser.parse_args(argv)
    if args.mode == "client" and args.command[:1] == ["--"]:
        args.command = args.command[1:]
    if args.mode == "client" and not args.command:
        parser.error("client: give the command that starts the server after --")
    return args


def main() -> None:
    args = parse_args()
    try:
        status = run_server(args) if args.mode == "server" else run_client(args)
    except KeyboardInterrupt:
        status = 0
    sys.exit(status)


if __name__ == "__main__":
    main()
