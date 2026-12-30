# xenkd

**Experimental tool, not officially supported.**

Fast Windows kernel debugging for Xen HVM guests, with no emulated NIC.

xenkd is a [KDNET extensibility module](https://learn.microsoft.com/windows-hardware/drivers/debugger/how-to-develop-kdnet-extensibility-modules)
(`kd_08_5853.dll`). It hands KDNET's Ethernet frames to dom0 through rings in guest memory that dom0 maps directly. A
small bridge in dom0 forwards them to WinDbg over UDP. The guest needs no network adapter for the debugger, and the
debug link doesn't depend on the guest's own Xen drivers.

It's fast:

| Transport                                       | `.dump /f /k` of a 405 MiB kernel range |
|-------------------------------------------------|-----------------------------------------|
| hvm_serial                                      | **Too slow, does not complete**         |
| xenkd shared rings, bridge on CPython           | **27.0 MiB/s** (15 s)                   |
| xenkd shared rings, bridge on CPython, `--fast` | **36.9 MiB/s** (11 s)                   |
| xenkd shared rings, bridge on PyPy              | **50.7 MiB/s** (8 s)                    |
| xenkd shared rings, bridge on PyPy, `--fast`    | **57.9 MiB/s** (7 s)                    |

## How it works

```
 Guest (Windows)                         dom0                                  Debug host
┌─────────────────────────────┐        ┌──────────────────────┐              ┌──────────┐
│ kernel ── KDNET ── xenkd    │        │   xenkd-bridge.py    │     UDP      │  WinDbg  │
│                      │      │ shared │                      │◄────────────►│          │
│        TX/RX rings ◄─┴──────┼────────┼─► maps & polls       │              └──────────┘
│                             │ memory │                      │
│        OUT 0xEC, PFN ───────┼────────┼─► ioreq server       │
└─────────────────────────────┘        └──────────────────────┘
```

- **Rings.** xenkd reserves a 25-page area inside the memory KDNET gives it: a header page, a 32-slot ring from the
  guest, and a 16-slot ring to the guest, each slot holding one frame. Both sides poll the packet rings; the guest
  needs no interrupts or event-channel bindings. The layout is in
  [xenkd/xenkd_shm.h](xenkd/xenkd_shm.h).
- **Rendezvous.** While no bridge is attached, xenkd writes the header PFN once a second to I/O port `0xEC` using
  KDNET's `WRITE_PORT_ULONG`. The bridge registers a secondary Xen ioreq server for `0xEC–0xEF` and retains two
  mappings: the header page, and the 24 ring pages listed in its `RingGfn[]` array. The full signature `0x02444B58`
  identifies the fixed slot size and ring counts; its generation identifies the initialization.
  A `READ_PORT_ULONG` returns the accepted header PFN, or `0xFFFFFFFF` if
  detached. Without acknowledgement, xenkd starts with its link down and retries later. Writing `0xFFFFFFFF` closes
  the link: the bridge unmaps before the guest's write completes. The port identifies rendezvous protocol v1; the
  ring layout has its own signature.
- **Liveness.** The bridge bumps a heartbeat on every poll. Without one for 2 s, xenkd treats the link as down (frames
  are dropped, like a NIC without a cable) and announces itself again. Every re-initialization of KDNET gets a new
  generation, so the bridge never writes into a stale area.

The PV console is not used. The bridge can run alongside `xl console`, xencons and xenbus console logging.
The default `0xEC–0xEF` range is covered by the Xen HVM DSDT's motherboard reservation. It must remain unused by
other virtual hardware. To change ports, use `Enable-XenKd.ps1 -IoPort 0x...` in the guest and `--io-port 0x...` on the
bridge. The guest option is stored as hexadecimal `XENKD_IOPORT=0x...` in BCD loadoptions. The base must be nonzero,
four-byte aligned and no greater than `0xFFFC`; reserve all four bytes in guest ACPI when choosing another range.
The current header is incompatible with the earlier layout: update the guest DLL and bridge together. The I/O
register protocol and default port are unchanged.

## Requirements

- A Xen host with a dom0 shell as root (developed on XCP-ng), with Python 3.6 or later, CFFI 1.9.1 or later,
  `libxenforeignmemory` (with resource mapping), `libxendevicemodel` and `libxenevtchn`. The bridge uses CFFI's ABI mode
  to load the libraries and expose mapped memory directly; no compiler, Xen development headers or generated
  extension module is needed at runtime.
- For speed, PyPy3 instead of CPython: it runs the bridge 1.6 to 1.9 times as fast (see the table at the top), and
  bundles CFFI. PyPy3 7.3.23 is the last release that runs on EL7-based dom0s.
- A 64-bit Windows HVM guest with the **xenkd PCI device** (vendor `5853`, device `C201`) attached. KDNET picks its
  extensibility module by PCI class and vendor ID (`kd_08_5853.dll`), and xenkd checks only those two. It never touches
  the device, so any device of class `08` and vendor `5853` will do: pass `-DeviceId <hex>` to `Enable-XenKd.ps1` to
  use another one. Another class or vendor needs the DLL renamed (and the `.def` and project's `TargetName` changed).
- To build: Visual Studio with the WDK.

## Building

Open [xenkd.slnx](xenkd.slnx) in Visual Studio, or:

```powershell
MSBuild.exe xenkd\xenkd.vcxproj /p:Configuration=Release /p:Platform=x64
```

This produces `xenkd\x64\Release\kd_08_5853.dll`, test-signed. Only x64 is supported.

## Setting up the guest

1. Copy `kd_08_5853.dll` and [scripts/Enable-XenKd.ps1](scripts/Enable-XenKd.ps1) into the same folder in the guest.
2. From an elevated PowerShell in that folder:

   ```powershell
   .\Enable-XenKd.ps1 -BootDebug -ComPort 1
   ```

   The script finds the xenkd device, installs the DLL into System32, sets the rendezvous port, and points the kernel
   debugger at KDNET with a fixed address (`TARGET_IP=169.254.0.2`, `NO_DHCP`). Add `-WhatIf` to see what it would
   change first.
3. Reboot.

The DLL is test-signed: winload loads it only while a boot debugger is attached. `-BootDebug` sets up boot debugging
on a serial port for that purpose, while the kernel itself still goes through xenkd. Attach a debugger to that serial
port when the guest boots, and continue (`g`) at the winload break.

| Parameter     | Default        | Meaning                                                                  |
|---------------|----------------|--------------------------------------------------------------------------|
| `-HostIp`     | `169.254.0.1`  | WinDbg's address as the guest sees it (the bridge's `--destination`)     |
| `-Port`       | `5364`         | WinDbg's port as the guest sees it (the bridge's `--destination`)        |
| `-Key`        | random         | KDNET encryption key                                                     |
| `-TargetIp`   | `169.254.0.2`  | The guest's address on the debug link (the bridge's `--guest-ip`)        |
| `-IoPort`     | `0xEC`         | Rendezvous I/O port; must match the bridge's `--io-port`                 |
| `-DeviceId`   | `C201`         | PCI device ID (vendor `5853`) to use as the debug device                 |
| `-BootDebug`  |                | Also debug bootmgr/winload over serial (needed for the test-signed DLL)  |
| `-ComPort`    | `1`            | The serial port for `-BootDebug`                                         |
| `-BaudRate`   | `115200`       | The serial port for `-BootDebug`                                         |
| `-Clear`      |                | Turn debugging off and remove the BCD settings                           |
| `-ClearAll`   |                | Also remove the DLL and give xencons and xenbus the console back         |

## Running the bridge

Copy [scripts/xenkd-bridge.py](scripts/xenkd-bridge.py) to dom0 (with LF line endings) and start it:

```sh
./xenkd-bridge.py <domain UUID, name or domid> <debug host>:<port>
```

or, with PyPy, `pypy3 xenkd-bridge.py <domain> <debug host>:<port>`. The second argument is where WinDbg runs, as dom0
reaches it; if dom0 can't reach it, [see below](#when-dom0-cant-reach-the-debugger).

Only one bridge can follow a domain at a time. It follows the domain across reboots, which change its domid:

- **with XAPI** (XenServer, XCP-ng, detected by `/etc/xensource-inventory`), by its UUID, since names can repeat;
- **with xl**, by its name, since `xl create` gives the domain a new UUID unless its config sets one.

Given that UUID or name, the bridge can start before the guest. Given a domid, or the other one of the two, it looks up
what to follow from the running domain.

On the debug host:

```
windbg -k net:port=<port>,key=<key>
```

with the port given to the bridge, and the key `Enable-XenKd.ps1` printed (bcdedit's) or was given with `-Key`.

dom0 stands in for the network. The bridge answers the guest's ARP, sends KDNET's UDP payloads to WinDbg from an
ordinary socket, and wraps the replies back into frames. No TAP, bridge or routing is needed: WinDbg only has to reach
dom0 on one UDP port, and accept packets from it.

The guest and the bridge share a private network, on which WinDbg's address is the guest's `-HostIp` and `-Port`
(`--destination` on the bridge, `169.254.0.1:5364` on both by default). Where WinDbg really is gets decided in dom0,
never by the guest: it's the bridge's second argument, resolved once at startup. The guest's frames for any other
address are dropped. The socket is connected to WinDbg's address, so the kernel drops datagrams from anyone else
before they reach the bridge or the guest.

| Option                       | Default                    | Meaning                                                  |
|------------------------------|----------------------------|----------------------------------------------------------|
| `--destination IP:PORT`      | `169.254.0.1:5364`         | The guest's `-HostIp` and `-Port`; ignore other traffic  |
| `--guest-ip IP`              | any                        | The guest's `-TargetIp`; ignore other guest addresses    |
| `--local-port PORT`          | WinDbg's port              | dom0's port; set it if WinDbg runs in dom0               |
| `--io-port PORT`             | `0xEC`                     | Rendezvous port; matches the guest's `-IoPort`           |
| `--fast`                     |                            | Spin while frames flow (see Limitations)                 |
| `-v`, `--verbose`            |                            | Log every frame                                          |

### When dom0 can't reach the debugger

If you reach dom0 over ssh or a VPN, but dom0 can't connect back to you, start the bridge from the debug host with
[scripts/xenkd-relay.py](scripts/xenkd-relay.py). The bridge then talks to WinDbg over the ssh session instead of a UDP
socket:

```
debug host                                      dom0
WinDbg ── UDP ── xenkd-relay.py ══ ssh (stdio) ══ xenkd-bridge.py
```

With `xenkd-bridge.py` in dom0 as above (executable, with LF endings), and WinDbg listening on `<port>`, run this on the
debug host:

```
python3 xenkd-relay.py 127.0.0.1:<port> -- ssh root@dom0 python3 /root/xenkd-bridge.py <domain> -
```

The relay runs whatever follows `--`, which can be any ssh command (an identity file, a jump host...). The `-` at the
end takes the place of WinDbg's address, and has the bridge use its stdin and stdout. The bridge's other options work as
usual, except `--local-port`, and its log shows up in the relay's terminal. The relay only needs Python 3.6 or later,
Windows included, and no port forwarding.

ssh carries a stream of bytes, without the boundaries between datagrams that KDNET needs. Each datagram is therefore
sent after its length (two bytes, big-endian), which is why netcat can't replace the relay. ssh's TCP also retransmits
instead of dropping, so a lossy link shows up as delay. If ssh stalls, the bridge drops datagrams rather than wait.

The relay sends to WinDbg from UDP port `<port>` plus one, which its `--local-port` changes. Keep it fixed so that
WinDbg sees a restarted relay at the same address. If WinDbg doesn't answer at `127.0.0.1`, give the relay this
machine's own address instead.

The bridge exits when the ssh session ends, and the relay when the bridge does; run the command again to resume. If the
connection dies without dom0 noticing, the old bridge stays until sshd gives up on it (see its `ClientAliveInterval`),
and a new one refuses to start: `another bridge is already following domain ...`. Stop the old one with
`ssh root@dom0 pkill -f xenkd-bridge.py`, which stops every bridge in that dom0.

### What to expect

The bridge:

- **attaches** within about a second of KDNET starting, and logs `attached to the shared area at gfn ...`;
- **survives clean restarts**: a new bridge reattaches within a few seconds, and the WinDbg session carries on;
- **follows reboots**: it waits for the domain to come back, whatever its new domid, then reattaches;
- **lets go cleanly** on Ctrl+C or SIGTERM, so the guest notices at once.

On a clean exit, the bridge disables new ioreq requests, completes and notifies any pending requests, then destroys
the server. It logs `stopped ioreq server` on success; a timeout waiting for response consumption is logged separately.

For older console-based installations, `-ClearAll` still undoes the old xencons and xenbus console settings; run it
before enabling the new DLL if you want to restore the PV console. It cannot recover the previous console log level.

## Troubleshooting

- **WinDbg never connects.** In the guest, look at `HKLM\SYSTEM\CurrentControlSet\Services\kdnet` for KDNET's init
  status and xenkd's error string (`xenkd: ...`).
- **The bridge never attaches.** Check that it logs `listening on i/o port 0xec`, that the guest and bridge use the
  same port, and that both have been updated to the I/O rendezvous. To check guest-memory mapping separately, run
  [scripts/xenkd-map-test.py](scripts/xenkd-map-test.py) `<domain>` next to the bridge. It maps the guest's console ring
  and prints its indices.
- **`guest RX ring full` drops.** These are normal in small numbers: WinDbg retransmits while the guest is busy.

## Development

- Bridge tests run anywhere with CFFI installed, without Xen: `python -I scripts/test_xenkd_bridge.py`.
- Relay tests need only loopback UDP: `python -I scripts/test_xenkd_relay.py`.
- Copy the scissored section of `xenkd/xenkd_shm.h` verbatim into the bridge's unindented `SHM_CDEF`. It contains
  declarations and literal integer defines directly accepted by CFFI 1.9.1. When the header is present, tests require
  the entire section to match, including comments, and compare geometry constants. Other tests retain an independent
  byte layout and check sizes and field offsets. Shared-memory code accesses fields by name and reads constants
  from CFFI's library namespace rather than defining separate Python values.
- The bridge's `IOREQ_CDEF` mirrors the constants and request structure in `include/xen/hvm/ioreq.h`, including its
  bitfields. Tests check its byte layout against Xen's wire format.

## Limitations

- x64 guests only.
- dom0 polls. It spins only while the guest is expected to send: briefly after passing it a frame, and after each frame
  from it. Otherwise it waits for the debugger on its socket, and polls the guest every few milliseconds. The bridge's
  `--fast` spins all the time while frames flow instead, which saves waking up for each of the debugger's packets:
  faster dumps (see the table at the top), but it keeps a dom0 CPU busy for a moment after the last frame.
- dom0 writes into guest memory that KDNET reserved. If Windows ever reused those pages while the bridge is attached,
  the bridge would corrupt them. The generation check makes that window small, which is acceptable for a debugging
  tool.
- I/O rendezvous is synchronous. A hung bridge can stall the issuing guest vCPU, including in a debugger callback.
  Stop the bridge with Ctrl+C or SIGTERM so it destroys its ioreq server. SIGKILL or a process crash can leave a server
  registered in dom0; restarting the bridge is not guaranteed to recover it. Run only one bridge per guest.
- The header PFN must fit in 32 bits (below 16 TiB, excluding PFN `0xFFFFFFFF`); other ring PFNs remain 64-bit.
- Save/restore and live migration are untested.
