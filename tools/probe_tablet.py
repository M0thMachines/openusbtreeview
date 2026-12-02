import ctypes
from usbdata import LibUsb
u = LibUsb()
print("ok:", u.ok)
arr, n = u.device_list()
lib = u.lib
for i in range(n):
    dev = arr[i]
    dd = ctypes.create_string_buffer(18)
    r = lib.libusb_get_device_descriptor(dev, ctypes.byref(dd))
    vid = int.from_bytes(dd.raw[8:10], "little"); pid = int.from_bytes(dd.raw[10:12], "little")
    if (vid, pid) == (0x0627, 0x0001):
        bus = lib.libusb_get_bus_number(dev); addr = lib.libusb_get_device_address(dev)
        print("tablet bus/dev:", bus, addr)
        h = ctypes.c_void_p()
        r = lib.libusb_open(dev, ctypes.byref(h))
        print("open rc:", r)
        head = u.control_retry(h, 0x80, 6, (2 << 8) | 1, 0, 9)
        print("cfg head:", head.hex() if head else None)
        full = u.control_retry(h, 0x80, 6, (2 << 8) | 1, 0, 255)
        print("cfg full len:", None if full is None else len(full))
        print("devqual:", u.control_retry(h, 0x80, 6, (6 << 8) | 0, 0, 10))
        # raw USBDEVFS ioctl path on libusb's fd? libusb_control_transfer already used.
        # try detach/claim not needed for std reqs. try again after 1s:
        import time; time.sleep(1)
        print("cfg head retry:", u.control_retry(h, 0x80, 6, (2 << 8) | 1, 0, 9).hex() if u.control_retry(h, 0x80, 6, (2 << 8) | 1, 0, 9) else None)
        break
u.exit()
