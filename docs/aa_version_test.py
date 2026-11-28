#!/usr/bin/env python3
"""Acts as the head unit (Avio) against the dongle's USB-C gadget (1314:1520).
Sends an Android Auto VERSION_REQUEST and prints whatever the phone answers through the relay."""
import sys, time
import usb.core, usb.util

dev = usb.core.find(idVendor=int(sys.argv[1], 16), idProduct=int(sys.argv[2], 16))
if dev is None:
    sys.exit("gadget not found")
cfg = dev.get_active_configuration()
intf = cfg[(0, 0)]
epin = next(e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN)
epout = next(e for e in intf if usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
if dev.is_kernel_driver_active(0):
    dev.detach_kernel_driver(0)
usb.util.claim_interface(dev, 0)
# frame: channel 0, flags 0x03 (first+last), length 6, then msg type 1 (VERSION_REQUEST), major 1, minor 7
req = bytes([0x00, 0x03, 0x00, 0x06, 0x00, 0x01, 0x00, 0x01, 0x00, 0x07])
epout.write(req, timeout=2000)
print("sent", req.hex())
t0 = time.time()
while time.time() - t0 < 8:
    try:
        data = bytes(epin.read(16384, timeout=1000))
        print("recv", len(data), data[:64].hex())
        break
    except usb.core.USBTimeoutError:
        pass
else:
    print("no answer within 8 s")
