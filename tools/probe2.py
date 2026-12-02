import ctypes, time
from usbdata import LibUsb
u = LibUsb()
print("ok:", u.ok)
arr, n = u.device_list()
lib = u.lib

def ctl(h, bmt, breq, wv, wi, ln, to=400):
    buf = (ctypes.c_uint8 * ln)()
    r = lib.libusb_control_transfer(h, bmt, breq, wv, wi, buf, ln, to)
    return r, (bytes(buf[:r]) if r >= 0 else None)

for i in range(n):
    dev = arr[i]
    d = u.device_descriptor(dev)
    if not d or (d["vid"], d["pid"]) != (0x0627, 0x0001):
        continue
    print("tablet found:", d)
    h, r = u.open(dev)
    print("open rc:", r, "handle:", h)
    if h is None:
        break
    for wv, ln, tag in [((2 << 8) | 1, 9, "cfg-head"), ((2 << 8) | 1, 255, "cfg-full"),
                        ((6 << 8) | 0, 10, "devqual"), ((3 << 8), 255, "langid")]:
        rc, data = ctl(h, 0x80, 6, wv, 0, ln)
        print(tag, "rc:", rc, "data:", data.hex() if data else None)
    time.sleep(1.0)
    rc, data = ctl(h, 0x80, 6, (2 << 8) | 1, 0, 9, to=2000)
    print("cfg-head slow rc:", rc, data.hex() if data else None)
    u.close(h)
    break
u.exit()
