#!/usr/bin/env python3
"""Bulk echo / throughput test against the dongle's accessory gadget (1314:1520).
Dongle side must run: cat /dev/usb_accessory > /dev/usb_accessory  (echo).
Usage: echo_test.py [--ctrl]   (--ctrl: send AOA get-protocol request 51 first)"""
import sys, time, os
import usb.core, usb.util

VID, PID = 0x1314, 0x1520
dev = usb.core.find(idVendor=VID, idProduct=PID)
if dev is None:
    sys.exit("device not found")
print(dev)
cfg = dev.get_active_configuration()
intf = cfg[(0, 0)]
eps = list(intf)
epin = next(e for e in eps if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN)
epout = next(e for e in eps if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
print("IN", hex(epin.bEndpointAddress), epin.wMaxPacketSize, "OUT", hex(epout.bEndpointAddress), epout.wMaxPacketSize)
if dev.is_kernel_driver_active(0):
    dev.detach_kernel_driver(0)
usb.util.claim_interface(dev, 0)
if "--ctrl" in sys.argv:
    r = dev.ctrl_transfer(0xC0, 51, 0, 0, 2)
    print("AOA protocol version", int.from_bytes(bytes(r), "little"))

# latency: small echo
msg = b"hello-bridge"
epout.write(msg, timeout=2000)
echo = bytes(epin.read(64, timeout=2000))
print("echo:", echo)

# throughput: 1 MiB in 16 KiB blocks, echoed back
blk = os.urandom(16384)
total = 1 << 20
t0 = time.time(); sent = got = 0
import threading
def reader():
    global got
    while got < total:
        got += len(epin.read(16384, timeout=5000))
th = threading.Thread(target=reader); th.start()
while sent < total:
    epout.write(blk, timeout=5000); sent += len(blk)
th.join()
dt = time.time() - t0
print(f"{total/dt/1e6:.2f} MB/s each way (echo, {total} bytes, {dt:.2f}s)")
