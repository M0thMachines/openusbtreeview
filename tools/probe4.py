import ctypes
from usbdata import LibUsb
u = LibUsb()
arr, n = u.device_list()
lib = u.lib
# bus 3 dev 1 root hub
target = None
for i in range(n):
    dev = arr[i]
    bus = lib.libusb_get_bus_number(dev)
    addr = lib.libusb_get_device_address(dev)
    if bus == 3 and addr == 1:
        target = dev
        break
print("root hub dev found:", target is not None)
h, r = u.open(target)
print("open rc:", r)
if h:
    # GET_DESCRIPTOR(HUB) — type 0x29
    d = u.control_in(h, 0xC0, 6, 0x29 << 8, 0, 64)
    print("hub desc:", d.hex() if d else None)
    # GET_STATUS(Port) for port 1: bmRequestType 0xA0 GET_STATUS wIndex=port
    for port in (1, 2, 3):
        st = u.control_in(h, 0xA0, 0, 0, port, 4)
        print("port", port, "status:", st.hex() if st else None)
    # also via standard device GET_STATUS?
    st = u.control_in(h, 0xC0, 0, 0, 0, 2)
    print("dev status:", st.hex() if st else None)
    u.close(h)
u.exit()
