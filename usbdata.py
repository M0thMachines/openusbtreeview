#!/usr/bin/env python3
"""
usbdata.py - data layer for USB Device Tree Viewer (Linux).

Pure-python: sysfs + libusb-1.0 via ctypes. No compiled deps.
Full raw-descriptor / hub-port access requires root (or suitable udev ACLs);
falls back to kernel sysfs information for unprivileged users.
"""
import os
import re
import sys
import time
import glob
import ctypes

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# static USB knowledge
# ---------------------------------------------------------------------------
CLASS_NAMES = {
    0x00: "per-interface", 0x01: "Audio", 0x02: "CDC Communications",
    0x03: "HID", 0x05: "Physical", 0x06: "Still Imaging", 0x07: "Printer",
    0x08: "Mass Storage", 0x09: "Hub", 0x0A: "CDC Data", 0x0B: "Chip/SmartCard",
    0x0C: "Content Security", 0x0D: "Content Security", 0x0E: "Video",
    0x0F: "PhonetCDC", 0x10: "Decvd?", 0x11: "RNDI/HID-Mode", 0x12: "I3C Device",
    0x14: "Billboard", 0x15: "Diagnostic Assert", 0x16: "Msd? Bridge",
    0x17: "USB Type-C Bridge", 0x20: "Serial-ata?", 0x21: "ATM?",
    0x22: "IEEE U1366?", 0x23: "Mass Storage (UAS?)", 0x24: "AV Link",
    0x25: "Content Security", 0x26: "HFIDBC", 0x27: "Accessible Hub",
    0x28: "FTP IPM?", 0x29: "ISP?", 0x2A: "ISC?", 0x30: "Info?",
    0xDC: "Diagnostic", 0xE0: "Wireless Controller", 0xEF: "Misc/Composite",
    0xFE: "Applpliance?", 0xFF: "Vendor Specific",
}
STORAGE_SUBCLASS = {
    0x01: "ATAPI", 0x02: "ATAPI", 0x03: "ExFAT/IEEE1670?", 0x04: "Floppy (UFI)",
    0x05: "SCSI", 0x06: "SSA", 0x07: "SATA (PI)", 0x08: "SATA",
    0x09: "SATA (PI)", 0x0A: "UAS (USB Attached SCSI)",
}
SUBCLASS_BOOT_IF = {0x01: " (boot interface)", 0x02: " (boot interface)"}
SPEEDS = {0: "unknown", 1: "Low-Speed (1.5 Mbit/s)", 2: "Full-Speed (12 Mbit/s)",
          3: "High-Speed (480 Mbit/s)", 4: "SuperSpeed (5 Gbit/s)",
          5: "SuperSpeed+ (10 Gbit/s)"}
SPEED_MBIT = {"1.5": 12, "12": 12, "480": 480, "5000": 5000, "10000": 10000,
              "40000": 40000, "80000": 80000, "0": 0}
# endpoint transfer types
XFER = {0: "Control", 1: "Isochronous", 2: "Bulk", 3: "Interrupt"}
CFG_ATTR = lambda b: (
    ("Bus-Powered" if not (b & 0x40) else "") +
    (" Self-Powered" if (b & 0x40) else "") +
    (" Remote-Wakeup" if (b & 0x20) else "")).strip() or "reserved"
DESC_TYPE_NAMES = {
    0x01: "DEVICE", 0x02: "CONFIGURATION", 0x03: "STRING", 0x04: "INTERFACE",
    0x05: "ENDPOINT", 0x06: "DEVICE_QUALIFIER", 0x07: "OTHER_SPEED_CONFIG",
    0x08: "INTERFACE_POWER", 0x09: "OTG", 0x0B: "BOS", 0x0C: "DEVICE_CAPABILITY",
    0x0D: "SYSCONFIG_DESCRIPTOR",
    0x21: "HID", 0x22: "HID_REPORT", 0x23: "HID_PHYSICAL",
    0x24: "AUDIO/CS_INTERFACE", 0x25: "VIDEO/CS_INTERFACE", 0x26: "CDC_CS_INTERFACE",
    0x27: "DIAGNOSE?", 0x28: "RFIO?", 0x2A: "MPEG2TS?",
    0x29: "HUB", 0x2A: "HUB?", 0x2B: "CCID",
    0x30: "IAD",
    0x0E: "SECURITY", 0x0F: "KEY", 0x10: "ENCRYPTION", 0x11: "IPORT",
    0x12: "IPORTOUT", 0x13: "SIMTRACE?", 0x14: "MTP?", 0x15: "DEBUG",
    0x16: "PLEDGET?", 0x17: "STREAMLINE?",
    0x40: "RESERVED?",
}
# IAD descriptor type is actually 0x0B in the USB-2.0 spec; wire bType = 11
DESC_TYPE_NAMES[0x0B] = "BOS/IAD"

U1U2_TIMEOUT = {0: "no timeout", 1: "1 us", 2: "10 us", 3: "100 us",
                4: "1 ms", 5: "10 ms", 6: "100 ms", 7: "1 s", }


def bcd(v):
    return "%x.%02x" % ((v >> 8) & 0xFF, v & 0xFF)


def field(name, value, width=26):
    return "%-*s : %s" % (width, name, value)


def hexdump(data, base=0, limit=None):
    if data is None:
        return "<none>"
    out = []
    n = len(data) if limit is None else min(len(data), limit)
    for off in range(0, n, 16):
        row = data[off:off + 16]
        hexs = " ".join("%02x" % b for b in row)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        out.append("  %04X: %-47s %s" % (base + off, hexs, asc))
    if n < len(data):
        out.append("  ... (%d more bytes)" % (len(data) - n))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# libusb via ctypes (no pyusb needed)
# ---------------------------------------------------------------------------
class DevDesc(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("bcdUSB", ctypes.c_uint16),
        ("bDeviceClass", ctypes.c_uint8),
        ("bDeviceSubClass", ctypes.c_uint8),
        ("bDeviceProtocol", ctypes.c_uint8),
        ("bMaxPacketSize0", ctypes.c_uint8),
        ("idVendor", ctypes.c_uint16),
        ("idProduct", ctypes.c_uint16),
        ("bcdDevice", ctypes.c_uint16),
        ("iManufacturer", ctypes.c_uint8),
        ("iProduct", ctypes.c_uint8),
        ("iSerialNumber", ctypes.c_uint8),
        ("bNumConfigurations", ctypes.c_uint8),
    ]


class EpDesc(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8), ("bDescriptorType", ctypes.c_uint8),
        ("bEndpointAddress", ctypes.c_uint8), ("bmAttributes", ctypes.c_uint8),
        ("wMaxPacketSize", ctypes.c_uint16), ("bInterval", ctypes.c_uint8),
        ("bRefresh", ctypes.c_uint8), ("bSynchAddress", ctypes.c_uint8),
        ("extra", ctypes.POINTER(ctypes.c_ubyte)),
        ("extra_length", ctypes.c_int),
    ]


class IntfDesc(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8), ("bDescriptorType", ctypes.c_uint8),
        ("bInterfaceNumber", ctypes.c_uint8), ("bAlternateSetting", ctypes.c_uint8),
        ("bNumEndpoints", ctypes.c_uint8), ("bInterfaceClass", ctypes.c_uint8),
        ("bInterfaceSubClass", ctypes.c_uint8), ("bInterfaceProtocol", ctypes.c_uint8),
        ("iInterface", ctypes.c_uint8),
        ("endpoint", ctypes.POINTER(EpDesc)),
        ("extra", ctypes.POINTER(ctypes.c_ubyte)),
        ("extra_descriptor_length", ctypes.c_int),
    ]


class UsbInterface(ctypes.Structure):
    pass


UsbInterface._fields_ = [
    ("altsetting", ctypes.POINTER(IntfDesc)), ("num_altsetting", ctypes.c_int),
]


class CfgDesc(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8), ("bDescriptorType", ctypes.c_uint8),
        ("wTotalLength", ctypes.c_uint16), ("bNumInterfaces", ctypes.c_uint8),
        ("bConfigurationValue", ctypes.c_uint8), ("iConfiguration", ctypes.c_uint8),
        ("bmAttributes", ctypes.c_uint8), ("bMaxPower", ctypes.c_uint8),
        ("interface", ctypes.POINTER(UsbInterface)),
        ("extra", ctypes.POINTER(ctypes.c_ubyte)),
        ("extra_descriptor_length", ctypes.c_int),
    ]


class LibUsb:
    """Minimal ctypes binding to libusb-1.0."""

    def __init__(self):
        self.ok = False
        self.ctx = ctypes.c_void_p()
        self.err = None
        self._strerror = None
        try:
            self.lib = ctypes.CDLL("libusb-1.0.so.0")
        except OSError as e:
            self.err = "libusb-1.0.so.0 not loadable: %s" % e
            return
        lib = self.lib
        lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_init.restype = ctypes.c_int
        lib.libusb_exit.argtypes = [ctypes.c_void_p]
        lib.libusb_exit.restype = None
        lib.libusb_get_device_list.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))]
        lib.libusb_get_device_list.restype = ctypes.c_int
        lib.libusb_free_device_list.argtypes = [
            ctypes.POINTER(ctypes.c_void_p), ctypes.c_int]
        lib.libusb_get_device_descriptor.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(DevDesc)]
        lib.libusb_get_device_descriptor.restype = ctypes.c_int
        lib.libusb_get_bus_number.argtypes = [ctypes.c_void_p]
        lib.libusb_get_bus_number.restype = ctypes.c_uint8
        lib.libusb_get_device_address.argtypes = [ctypes.c_void_p]
        lib.libusb_get_device_address.restype = ctypes.c_uint8
        lib.libusb_get_device_speed.argtypes = [ctypes.c_void_p]
        lib.libusb_get_device_speed.restype = ctypes.c_int
        lib.libusb_get_port_numbers.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
        lib.libusb_get_port_numbers.restype = ctypes.c_int
        lib.libusb_get_parent.argtypes = [ctypes.c_void_p]
        lib.libusb_get_parent.restype = ctypes.c_void_p
        lib.libusb_open.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_open.restype = ctypes.c_int
        lib.libusb_close.argtypes = [ctypes.c_void_p]
        lib.libusb_control_transfer.argtypes = [
            ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint16,
            ctypes.c_uint16, ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint16,
            ctypes.c_uint]
        lib.libusb_control_transfer.restype = ctypes.c_int
        lib.libusb_reset_device.argtypes = [ctypes.c_void_p]
        lib.libusb_reset_device.restype = ctypes.c_int
        lib.libusb_get_config_descriptor.argtypes = [
            ctypes.c_void_p, ctypes.c_uint8, ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_get_config_descriptor.restype = ctypes.c_int
        lib.libusb_free_config_descriptor.argtypes = [ctypes.c_void_p]
        lib.libusb_free_config_descriptor.restype = None
        try:
            lib.libusb_strerror.argtypes = [ctypes.c_int]
            lib.libusb_strerror.restype = ctypes.c_char_p
        except AttributeError:
            pass
        r = lib.libusb_init(ctypes.byref(self.ctx))
        if r == 0:
            self.ok = True
        else:
            self.err = "libusb_init failed: %s" % self.strerror(r)

    def strerror(self, code):
        try:
            return self.lib.libusb_strerror(code).decode()
        except Exception:
            return "libusb error %d" % code

    # -- enumeration ------------------------------------------------------
    def device_list(self):
        arr = ctypes.POINTER(ctypes.c_void_p)()
        n = self.lib.libusb_get_device_list(self.ctx, ctypes.byref(arr))
        if n < 0:
            return None, None
        return arr, n

    def free_device_list(self, arr, unref=1):
        self.lib.libusb_free_device_list(arr, unref)

    def device_descriptor(self, dev):
        d = DevDesc()
        r = self.lib.libusb_get_device_descriptor(dev, ctypes.byref(d))
        if r != 0:
            return None
        return {
            "bcdUSB": d.bcdUSB, "class": d.bDeviceClass, "subclass": d.bDeviceSubClass,
            "protocol": d.bDeviceProtocol, "mps0": d.bMaxPacketSize0,
            "vid": d.idVendor, "pid": d.idProduct, "bcdDevice": d.bcdDevice,
            "iManufacturer": d.iManufacturer, "iProduct": d.iProduct,
            "iSerial": d.iSerialNumber, "bNumConfigurations": d.bNumConfigurations,
        }

    def port_numbers(self, dev):
        buf = (ctypes.c_uint8 * 16)()
        n = self.lib.libusb_get_port_numbers(dev, buf, 16)
        if n <= 0:
            return None
        return list(buf[:n])

    def bus_addr(self, dev):
        return (self.lib.libusb_get_bus_number(dev),
                self.lib.libusb_get_device_address(dev),
                self.lib.libusb_get_device_speed(dev))

    # -- I/O ---------------------------------------------------------------
    def open(self, dev):
        h = ctypes.c_void_p()
        r = self.lib.libusb_open(dev, ctypes.byref(h))
        if r != 0:
            return None, r
        return h.value, 0

    def close(self, handle):
        if handle:
            self.lib.libusb_close(handle)

    def control_in(self, handle, bmt, breq, wvalue, windex, length,
                   timeout=400):
        buf = (ctypes.c_uint8 * length)()
        r = self.lib.libusb_control_transfer(
            handle, bmt, breq, wvalue, windex, buf, length, timeout)
        if r >= 0:
            return bytes(buf[:r])
        return None

    def control_retry(self, handle, bmt, breq, wvalue, windex, length,
                      timeout=400, retries=3):
        """USBTreeView-style retry loop for flaky/stalling requests."""
        for i in range(retries):
            d = self.control_in(handle, bmt, breq, wvalue, windex, length, timeout)
            if d is not None:
                return d
            time.sleep(0.12)
        return None

    def get_devdesc_raw(self, handle):
        return self.control_retry(handle, 0x80, 6, (1 << 8) | 0, 0, 18)

    def get_config_raw(self, handle, cfgval):
        head = self.control_retry(handle, 0x80, 6, (2 << 8) | cfgval, 0, 9)
        if not head or len(head) < 4:
            return None
        total = int.from_bytes(head[2:4], "little")
        if total <= 9:
            return head
        data = self.control_retry(handle, 0x80, 6, (2 << 8) | cfgval, 0,
                                  min(total, 4096))
        return data

    def get_config_cached(self, dev, index):
        """Reconstruct raw config stream from libusb/kernel cached descriptor
        (fallback for devices that reject GET_DESCRIPTOR(Config), rc=-9)."""
        cfgp = ctypes.c_void_p()
        r = self.lib.libusb_get_config_descriptor(dev, index, ctypes.byref(cfgp))
        if r != 0 or not cfgp:
            return None
        cfg = ctypes.cast(cfgp, ctypes.POINTER(CfgDesc)).contents

        def blob(p, n):
            return bytes(p[i] for i in range(n)) if p and n else b""

        body = bytearray()
        for i in range(cfg.bNumInterfaces):
            ui = cfg.interface[i]
            for a in range(ui.num_altsetting):
                it = ui.altsetting[a]
                body += bytes([9, 4, it.bInterfaceNumber, it.bAlternateSetting,
                               it.bNumEndpoints, it.bInterfaceClass,
                               it.bInterfaceSubClass, it.bInterfaceProtocol,
                               it.iInterface])
                for e in range(it.bNumEndpoints):
                    ep = it.endpoint[e]
                    eb = bytearray([ep.bLength or 7, ep.bDescriptorType or 5,
                                    ep.bEndpointAddress, ep.bmAttributes])
                    eb += int(ep.wMaxPacketSize).to_bytes(2, "little")
                    eb += bytes([ep.bInterval])
                    if (ep.bLength or 0) >= 9:
                        eb += bytes([ep.bRefresh, ep.bSynchAddress])
                    body += bytes(eb)
                    body += blob(ep.extra, ep.extra_length)
                body += blob(it.extra, it.extra_descriptor_length)
        tail = blob(cfg.extra, cfg.extra_descriptor_length)
        wtot = 9 + len(body) + len(tail)
        out = (bytearray([9, 2]) + wtot.to_bytes(2, "little") +
               bytes([cfg.bNumInterfaces, cfg.bConfigurationValue,
                      cfg.iConfiguration, cfg.bmAttributes, cfg.bMaxPower]) +
               body + tail)
        self.lib.libusb_free_config_descriptor(cfgp)
        return bytes(out)

    def get_langids(self, handle):
        d = self.control_in(handle, 0x80, 6, 3 << 8, 0, 255)
        if not d or len(d) < 4:
            return [0x0409]
        ids = [int.from_bytes(d[i:i + 2], "little") for i in range(2, len(d), 2)]
        return ids[:4] or [0x0409]

    def get_string(self, handle, idx, langids, retries=3):
        if idx == 0:
            return None
        for lang in langids:
            for _ in range(retries):
                d = self.control_in(handle, 0x80, 6, (3 << 8) | idx, lang, 255)
                if d and len(d) >= 4 and d[0] >= 2:
                    try:
                        return d[2:d[0]].decode("utf-16-le", "replace")
                    except Exception:
                        pass
                time.sleep(0.12)
        return None

    def port_status(self, handle, port, usb3):
        n = 4 if usb3 else 2
        d = self.control_retry(handle, 0x83, 0, 0, port, n, timeout=400, retries=2)
        if d is None:
            return None
        return int.from_bytes(d, "little")

    def reset_device(self, handle):
        return self.lib.libusb_reset_device(handle)

    def exit(self):
        if self.ok:
            self.lib.libusb_exit(self.ctx)
            self.ok = False


def decode_port_status(raw, usb3):
    """Decode hub port status word (USB 2.0 Table 11-14 / USB 3.0 C_PORT_STATUS)."""
    if raw is None:
        return "read failed"
    bits = []
    named = [
        (0x00000001, "connected"), (0x00000002, "enabled"),
        (0x00000004, "suspended"), (0x00000008, "over-current"),
        (0x00000010, "reset"), (0x00000100, "port-power-on"),
    ]
    for m, name in named:
        if raw & m:
            bits.append(name)
    sp = (raw >> 9) & 3
    if raw & 0x00000200 or raw & 0x00000400 or not usb3:
        if usb3:
            speed = {0: "SuperSpeed", 1: "High-Speed", 2: "Full-Speed", 3: "Low-Speed"}[sp]
        else:
            speed = {0: "Full-Speed", 1: "Low-Speed", 2: "High-Speed", 3: "?"}[sp]
        if raw & 0x00000200 or raw & 0x00000400 or (raw & 0x00000002):
            bits.append("link-speed: %s" % speed)
    if raw & 0x00001000:
        bits.append("test-mode")
    if raw & 0x00002000:
        bits.append("L1-residency (USB2)" if not usb3 else "compliance-mode")
    if raw & 0x00004000:
        bits.append("port-indicator-on")
    out = ["raw 0x%08x" % raw]
    if bits:
        out.append("flags: " + ", ".join(bits))
    if usb3:
        u1 = (raw >> 16) & 7
        u2 = (raw >> 19) & 7
        out.append("U1-exit-timeout: %s" % U1U2_TIMEOUT[u1])
        out.append("U2-exit-timeout: %s" % U1U2_TIMEOUT[u2])
        if raw & 0x00400000:
            out.append("soft-error: set")
    return "; ".join(out)


# ---------------------------------------------------------------------------
# descriptor walking / decoding (mirrors USBTreeView detail output)
# ---------------------------------------------------------------------------
def walk_config(raw):
    """Yield (bType, bytes) for every descriptor in a raw config stream."""
    i = 0
    while i < len(raw):
        bLen = raw[i]
        if bLen < 2 or i + bLen > len(raw):
            yield (0xFF, raw[i:i + 1])
            break
        yield (raw[i + 1], raw[i:i + bLen])
        i += bLen


def fmt_endpoint(d, verbose=True):
    addr = d[2]
    attrs = d[3]
    mps = int.from_bytes(d[4:6], "little")
    interval = d[6]
    x = XFER.get(attrs & 3, "?")
    direction = "IN (device->host)" if addr & 0x80 else "OUT (host->device)"
    lines = ["Endpoint: address 0x%02x (%s), transfer %s" % (addr & 0x7F, direction, x)]
    if x == "Isochronous":
        mult = ((mps >> 11) & 3) + 1
        payload = mps & 0x7FF
        lines.append(field("  wMaxPacketSize", "0x%04x (%d bytes x%d)" % (mps, payload, mult)))
    else:
        lines.append(field("  wMaxPacketSize", "0x%04x (%d bytes)" % (mps, mps & 0x7FF)))
    lines.append(field("  bInterval", interval))
    if attrs & ~3:
        lines.append(field("  bmAttributes(synctype)", "0x%02x" % attrs))
    return "\n".join(lines)


def fmt_extra(type_, data, verbosity):
    name = DESC_TYPE_NAMES.get(type_, "class/vendor-specific")
    hdr = "Descriptor 0x%02x (%s), %d bytes" % (type_, name, len(data))
    if type_ == 0x29 and len(data) >= 10:  # HUB descriptor
        ports = data[2]
        wchars = int.from_bytes(data[3:5], "little")
        tt = ["integrated TT (multi-TT)" if (wchars >> 5) & 1 == 0 and (wchars >> 7) & 1 == 0
              else "single-TT", ][0]
        cntt = bool(wchars & 0x400) if len(data) > 10 else False
        pwr2pwr = data[5] * 2
        cur = data[6]
        l = [hdr,
             field("  bNbrPorts", ports),
             field("  wHubCharacteristics", "0x%04x" % wchars)]
        ptype = wchars & 3
        l.append(field("  power switching", {0: "ganged", 1: "individual", 3: "no power switching"}[ptype]))
        if wchars & 4:
            l.append(field("  over-current protection", "no protection"))
        else:
            l.append(field("  over-current protection",
                           "individual" if (wchars & 0x10) else "ganged"))
        l.append(field("  TT thinking", tt))
        if cntt:
            l.append(field("  compound", "yes"))
        l.append(field("  bPwrOn2PwrGood", "%d ms" % pwr2pwr))
        l.append(field("  bHubContrCurrent", "%d mA" % cur))
        if verbosity >= 2:
            l.append(hexdump(data))
        return "\n".join(l)
    if verbosity >= 2 or type_ not in (0x22, 0x23):
        return hdr + "\n" + hexdump(data, limit=64 if verbosity < 2 else None)
    return hdr + " (payload suppressed, verbosity<extended)"


def fmt_config(raw, verbosity, strings):
    out = []
    cur_intf = None
    for t, d in walk_config(raw):
        if t == 0x02 and len(d) >= 9:
            total = int.from_bytes(d[2:4], "little")
            out.append("")
            out.append("Configuration Descriptor: value %d, %d interfaces, total length %d"
                       % (d[4], d[5], total))
            out.append(field("  bmAttributes", "0x%02x (%s)" % (d[6], CFG_ATTR(d[6]))))
            out.append(field("  bMaxPower", "%d mA" % (d[7] * 2)))
            if d[8]:
                out.append(field("  iConfiguration", strings.get(d[8], str(d[8]))))
        elif t == 0x04 and len(d) >= 9:
            cls, sub, proto = d[5], d[6], d[7]
            out.append("")
            out.append("Interface Descriptor: number %d, alt %d" % (d[2], d[3]))
            out.append(field("  class/subclass/protocol", "%02x.%02x.%02x (%s)"
                             % (cls, sub, proto, CLASS_NAMES.get(cls, "?"))))
            if cls in (0x08,) and sub in STORAGE_SUBCLASS:
                out.append(field("  storage subclass", STORAGE_SUBCLASS[sub]))
            if cls == 0x03:
                out.append(field("  HID boot interface", "yes" if sub in SUBCLASS_BOOT_IF else "no"))
            if d[8]:
                out.append(field("  iInterface", strings.get(d[8], str(d[8]))))
        elif t == 0x05 and len(d) >= 7:
            out.append("  " + fmt_endpoint(d).replace("\n", "\n  "))
        elif t == 0x0B and len(d) >= 8:  # IAD
            out.append("")
            out.append("Interface Association: first interface %d, count %d, function class %02x.%02x.%02x"
                       % (d[2], d[3], d[4], d[5], d[6]))
        elif t == 0x07 and len(d) >= 9:
            out.append("OtherSpeed Configuration descriptor present, value %d" % d[4])
        elif t == 0x06 and len(d) >= 10:
            out.append("Device Qualifier present (bcdDevice %s)" % bcd(int.from_bytes(d[7:9], "little")))
        elif len(d) >= 2:
            out.append("  " + fmt_extra(t, d, verbosity).replace("\n", "\n  "))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# sysfs helpers
# ---------------------------------------------------------------------------
SYSFS_USB = "/sys/bus/usb/devices"


def read_file(path, default=None):
    try:
        with open(path, "r") as f:
            return f.read().strip()
    except OSError:
        return default


def read_hex(path, default=None):
    v = read_file(path)
    if v is None:
        return default
    try:
        return int(v, 16)
    except ValueError:
        return default


def read_int(path, default=None):
    v = read_file(path)
    if v is None:
        return default
    try:
        return int(v)
    except ValueError:
        return default


class PCIIds:
    _inst = None

    def __init__(self):
        self.names = {}
        path = "/usr/share/misc/pci.ids"
        if not os.path.exists(path):
            path = "/usr/share/hwdata/pci.ids"
        if not os.path.exists(path):
            return
        cur = None
        try:
            with open(path, "r") as f:
                for line in f:
                    if line.startswith("#") or not line.strip():
                        continue
                    if line[0] not in " \t":
                        if len(line) > 5 and line[4] == " ":
                            cur = line[:4].lower()
                            self.names[cur] = line[5:].strip()
                    else:
                        s = line.strip()
                        if cur and len(s) >= 5 and s[4] == " ":
                            vid = cur + ":" + s[:4]
                            self.names[vid] = s[5:].strip()
        except OSError:
            pass

    @classmethod
    def inst(cls):
        if cls._inst is None:
            cls._inst = cls()
        return cls._inst

    def name(self, vid, pid):
        return self.names.get("%04x:%04x" % (vid, pid)) or self.names.get("%04x" % vid)


def driver_name(devpath):
    try:
        return os.path.basename(os.readlink(os.path.join(devpath, "driver")))
    except OSError:
        return None


def child_devices(sysfs_dir):
    """Find block / tty / net child devices under a USB device's sysfs tree."""
    out = {"block": [], "tty": [], "net": [], "other": []}
    for depth_pat, kind in (("*/block/*", "block"), ("*/*/block/*", "block"),
                            ("*/*/*/block/*", "block"),
                            ("*/tty/*", "tty"), ("*/*/tty/*", "tty"),
                            ("*/*/*/tty/*", "tty"),
                            ("*/net/*", "net"), ("*/*/net/*", "net"),
                            ("*/*/*/net/*", "net")):
        for p in glob.glob(os.path.join(sysfs_dir, depth_pat)):
            name = os.path.basename(p)
            if name not in out[kind]:
                out[kind].append(name)
    return out


def mounts_for(blocks):
    if not blocks:
        return []
    try:
        with open("/proc/mounts") as f:
            mnt = f.read().splitlines()
    except OSError:
        return []
    res = []
    for line in mnt:
        parts = line.split()
        if len(parts) < 2:
            continue
        dev, mp = parts[0], parts[1]
        for b in blocks:
            if dev.startswith("/dev/" + b):
                res.append("%s -> %s" % (dev, mp))
                break
    return res


# ---------------------------------------------------------------------------
# node model
# ---------------------------------------------------------------------------
class UsbNode:
    def __init__(self, kind, key):
        self.kind = kind            # host | roothub | device | intf
        self.key = key
        self.sys = {}               # sysfs values
        self.sysdir = None
        self.lb = None              # libusb device ptr (int)
        self.speed = None
        self.desc = None            # device descriptor dict (libusb or sysfs)
        self.ifs = []               # sysfs interface dicts
        self.children = []
        self.parent = None
        self.raw_cfgs = {}          # cfgval -> raw bytes
        self.cfg_cached = False     # raw_cfgs reconstructed from kernel cache
        self.devdesc_raw = None
        self.strings = {}           # idx -> string
        self.port_status = {}       # port -> int or None
        self.access_note = None
        self.ghost = False          # removed since last refresh
        self.new = False            # arrived since last refresh
        self.renamed = None

    # convenience ----------------------------------------------------------
    def vidpid(self):
        vid = self.sys.get("idVendor") or (self.desc or {}).get("vid")
        pid = self.sys.get("idProduct") or (self.desc or {}).get("pid")
        if vid is None:
            return None
        return "%04x:%04x" % (vid, pid)

    def product_name(self):
        return self.sys.get("product") or self.sys.get("manufacturer") or \
            (self.strings.get((self.desc or {}).get("iProduct", 0))) or \
            (self.kind + " " + self.key)

    def busnum(self):
        return self.sys.get("busnum")

    def devnum(self):
        return self.sys.get("devnum")

    def speed_str(self):
        s = self.sys.get("speed")
        return s + " Mbit/s" if s else (SPEEDS.get(self.speed, "unknown") if self.speed is not None else "unknown")

    def suspended(self):
        return self.sys.get("state") == "suspended"

    def configured(self):
        cv = self.sys.get("bConfigurationValue")
        return cv is not None and cv != "" and cv != "-1"

    def search_text(self):
        parts = [self.label(), str(self.vidpid()), self.sys.get("product", ""),
                 self.sys.get("manufacturer", ""), self.sys.get("serial", ""),
                 self.sys.get("devpath", ""), self.sys.get("driver", "")]
        parts += [self.strings.get(k, "") for k in list(self.strings)[:6]]
        return " ".join(str(p) for p in parts).lower()

    def label(self):
        vp = self.vidpid()
        if self.kind == "host":
            drv = self.sys.get("driver") or "?"
            return "PCI [%s] %s (%s)" % (vp, self.sys.get("product") or "USB controller", drv)
        if self.kind == "roothub":
            spd = self.sys.get("speed", "")
            sname = {"1.5": "Low-Speed", "12": "Full-Speed", "480": "High-Speed",
                     "5000": "SuperSpeed", "10000": "SuperSpeed+"}.get(spd, spd + " ")
            vp = self.vidpid()
            vps = "" if vp in (None, "0000:0000") else " [%s]" % vp
            return "[%.2d.001] %s USB root hub%s" % (
                self.sys.get("busnum", 0), sname.strip(), vps)
        if self.kind == "intf":
            cls = self.sys.get("bInterfaceClass", "??")
            sub = self.sys.get("bInterfaceSubClass", "??")
            pr = self.sys.get("bInterfaceProtocol", "??")
            drv = self.sys.get("driver") or "unbound"
            return "Interface %s (class %s.%s.%s) [%s]" % (
                self.key.split(":")[-1], cls, sub, pr, drv)
        # device
        port = self.sys.get("devpath", "")
        tail = ""
        if port and "-" in port:
            tail = " port " + port.split("-", 1)[1]
        prod = self.product_name()
        if not self.configured() and "device" in self.kind:
            if not self.sys.get("product"):
                prod = "(not configured)"
        return "[%.2d.%03d] %s [%s]%s" % (
            self.sys.get("busnum", 0), self.sys.get("devnum", 0),
            prod, vp or "?", tail)

    # detail text ----------------------------------------------------------
    def detail(self, verbosity=1):
        L = []
        sep = "=" * 68
        head = self.renamed or self.label()
        if self.kind == "host":
            head = "USB Host Controller " + head
        L.append(sep)
        L.append(head)
        L.append(sep)
        if self.ghost:
            L.append(field("Status", "device was REMOVED (shown for reference, will disappear on next refresh)"))
        if self.new:
            L.append(field("Status", "device ARRIVED since previous refresh"))
        if self.kind == "host":
            self._detail_host(L)
        elif self.kind == "roothub":
            self._detail_roothub(L, verbosity)
        elif self.kind == "intf":
            self._detail_intf(L, verbosity)
        else:
            self._detail_device(L, verbosity)
        return "\n".join(L)

    def _detail_host(self, L):
        s = self.sys
        L.append(field("Sysfs path", self.sysdir))
        L.append(field("PCI class", s.get("class")))
        L.append(field("PCI device", "%s:%s" % (s.get("vendor_hex"), s.get("device_hex"))))
        n = PCIIds.inst().name(s.get("vendor_hex_i", 0) if isinstance(s.get("vendor_hex_i"), int) else 0,
                               s.get("device_hex_i", 0) if isinstance(s.get("device_hex_i"), int) else 0)
        if n:
            L.append(field("PCI name (pci.ids)", n))
        L.append(field("Subsystem", "%s:%s" % (s.get("subvendor_hex"), s.get("subdevice_hex"))))
        L.append(field("Kernel driver", s.get("driver") or "none"))
        L.append(field("Power state", s.get("power_state")))
        L.append(field("Runtime status", s.get("runtime_status")))
        if s.get("numa") is not None:
            L.append(field("NUMA node", s.get("numa")))
        if s.get("cpulist") is not None:
            L.append(field("CPU affinity", s.get("cpulist")))
        if s.get("irqs") is not None:
            L.append(field("MSI interrupts", s.get("irqs")))
        if s.get("iommu") is not None:
            L.append(field("IOMMU group", s.get("iommu")))
        if s.get("link_speed") is not None:
            L.append(field("PCIe link", "%s x%s" % (s.get("link_speed"), s.get("link_width"))))

    def _detail_roothub(self, L, verbosity):
        self._summary(L)
        kids = self._all_attached()
        L.append(field("Attached devices", len(kids)))
        mA = 0
        for n in kids:
            bp = n.sys.get("maxpower_mA")
            if bp:
                mA += bp
        L.append(field("Total power requested", "%d mA (bus-power budget per port: %s)"
                       % (mA, {"480": "500 mA", "5000": "900 mA", "10000": "900 mA",
                               "12": "500 mA", "1.5": "500 mA"}.get(self.sys.get("speed"), "?"))))
        if self.access_note:
            L.append(field("Note", self.access_note))
        if verbosity >= 1:
            L.append("")
            L.append("Root hub port status is not exposed by the kernel over sysfs;")
            L.append("hub port status is shown for real hubs only (requires root).")

    def _all_attached(self):
        out = []
        def rec(n):
            for c in n.children:
                if c.kind == "device":
                    out.append(c)
                rec(c)
        rec(self)
        return out

    def _detail_intf(self, L, verbosity):
        s = self.sys
        L.append(field("Interface", self.key))
        L.append(field("class/subclass/protocol", "%s.%s.%s (%s)"
                       % (s.get("bInterfaceClass"), s.get("bInterfaceSubClass"),
                          s.get("bInterfaceProtocol"),
                          CLASS_NAMES.get(int(s.get("bInterfaceClass", "0x00") or 0, 16), "?"))))
        L.append(field("Kernel driver", s.get("driver") or "unbound"))
        L.append(field("Modalias", s.get("modalias")))
        if s.get("drvbind") is not None:
            L.append(field("Driver binding", s.get("drvbind")))
        p = self.parent
        if p and p.raw_cfgs:
            cur = p.sys.get("bConfigurationValue")
            raw = p.raw_cfgs.get(cur) or next(iter(p.raw_cfgs.values()), None)
            if raw:
                L.append("")
                L.append("Interface descriptor(s) from configuration stream:")
                for t, d in walk_config(raw):
                    if t == 0x04 and len(d) >= 9 and str(d[2]) == str(s.get("bInterfaceNumber")):
                        L.append(fmt_config(raw, verbosity, p.strings).split(
                            "Interface Descriptor: number " + str(d[2]))[0] or "")
                        # simpler: reformat just this interface chain
                        L.append(self._fmt_intf_only(raw, int(s.get("bInterfaceNumber", "0")), verbosity, p.strings))
                        break

    @staticmethod
    def _fmt_intf_only(raw, num, verbosity, strings):
        out = []
        on = False
        for t, d in walk_config(raw):
            if t == 0x04 and len(d) >= 9:
                on = (d[2] == num)
            if on:
                if t == 0x04:
                    out.append("Interface alt %d: class %02x.%02x.%02x, %d endpoints"
                               % (d[3], d[5], d[6], d[7], d[4]))
                elif t == 0x05:
                    out.append("  " + fmt_endpoint(d).replace("\n", "\n  "))
                elif len(d) >= 2:
                    out.append("  " + fmt_extra(t, d, verbosity).replace("\n", "\n  "))
        return "\n".join(out)

    def _detail_device(self, L, verbosity):
        self._summary(L)
        if verbosity < 1:
            return
        d = self.desc
        if d:
            L.append("")
            L.append("Device Descriptor:")
            L.append(field("  bcdUSB", bcd(d["bcdUSB"])))
            L.append(field("  class/subclass/protocol", "%02x.%02x.%02x (%s)"
                           % (d["class"], d["subclass"], d["protocol"],
                              CLASS_NAMES.get(d["class"], "?"))))
            L.append(field("  bMaxPacketSize0", d["mps0"]))
            L.append(field("  idVendor:idProduct", "%04x:%04x" % (d["vid"], d["pid"])))
            L.append(field("  bcdDevice", bcd(d["bcdDevice"])))
            L.append(field("  iManufacturer", "%d (%s)" % (d["iManufacturer"], self.strings.get(d["iManufacturer"], "-"))))
            L.append(field("  iProduct", "%d (%s)" % (d["iProduct"], self.strings.get(d["iProduct"], "-"))))
            L.append(field("  iSerialNumber", "%d (%s)" % (d["iSerial"], self.strings.get(d["iSerial"], "-"))))
            L.append(field("  bNumConfigurations", d["bNumConfigurations"]))
            if verbosity >= 2 and self.devdesc_raw:
                L.append(hexdump(self.devdesc_raw))
        if self.raw_cfgs:
            for val in sorted(self.raw_cfgs):
                raw = self.raw_cfgs[val]
                L.append("")
                L.append("---- Configuration %d: raw descriptor stream, %d bytes%s ----"
                         % (val, len(raw),
                            " (reconstructed from kernel cache; device rejected GET_DESCRIPTOR)"
                            if self.cfg_cached else ""))
                L.append(fmt_config(raw, verbosity, self.strings))
        elif self.ifs:
            L.append("")
            L.append("Kernel-visible interfaces (raw config descriptor unavailable):")
            for i in self.ifs:
                L.append("  Interface %s: class %s.%s.%s driver %s"
                         % (i.get("number"), i.get("class"), i.get("subclass"),
                            i.get("protocol"), i.get("driver") or "none"))
        L.append("")
        L.append("String Descriptors:")
        got = False
        for idx in sorted(k for k in self.strings if k):
            if self.strings[idx]:
                got = True
                L.append("  [%d]: %s" % (idx, self.strings[idx]))
        for f in ("manufacturer", "product", "serial"):
            if self.sys.get(f):
                got = True
                L.append("  sysfs %s: %s" % (f, self.sys[f]))
        if not got:
            L.append("  none available")
        # hub-specific
        h = self._hub_descriptor()
        if h:
            ports = h[2]
            L.append("")
            L.append("Hub: %d ports (descriptor from configuration stream)" % ports)
            for p in range(1, ports + 1):
                st = self.port_status.get(p)
                L.append("  Port %d: %s" % (p, decode_port_status(st, self._is_usb3())))
        # children
        kids = child_devices(self.sysdir) if self.sysdir else {}
        for kind, lst in kids.items():
            if lst:
                L.append(field("Child " + kind + " devices", ", ".join(sorted(set(lst)))))
        m = mounts_for(kids.get("block", []))
        if m:
            L.append(field("Mounts", "; ".join(m)))

    def _summary(self, L):
        s = self.sys

        def fld(name, value):
            if value is None or value == "":
                return
            L.append(field(name, value))
        vp = self.vidpid()
        if self.kind == "device" or self.kind == "roothub":
            L.append(field("Bus / Device", "%03d / %03d" % (s.get("busnum", 0), s.get("devnum", 0))))
            L.append(field("Path", "usb%d / %s" % (s.get("busnum", 0), s.get("devpath", "0"))))
            L.append(field("Sysfs", self.sysdir))
            L.append(field("Speed", self.speed_str()))
            if vp:
                L.append(field("USB ID", vp))
                if s.get("bcdDevice") is not None:
                    L.append(field("Device revision", s.get("bcdDevice")))
                if s.get("bDeviceClass") is not None:
                    try:
                        cn = CLASS_NAMES.get(int(s["bDeviceClass"], 16), "?")
                    except (ValueError, TypeError):
                        cn = "?"
                    L.append(field("Device class", "%s.%s.%s (%s)"
                                   % (s.get("bDeviceClass"), s.get("bDeviceSubClass"),
                                      s.get("bDeviceProtocol"), cn)))
            L.append(field("Configured", ("yes (config %s)" % s.get("bConfigurationValue"))
                           if self.configured() else "no"))
            fld("Authorized", {"1": "yes", "0": "no"}.get(s.get("authorized"), s.get("authorized")))
            fld("Kernel state", s.get("state"))
            if s.get("connect_type") is not None:
                L.append(field("Connection type", s.get("connect_type")))
            if s.get("persistent") is not None:
                L.append(field("Persist config", s.get("persistent")))
            drv = s.get("driver")
            L.append(field("Kernel driver", drv or "hub (kernel)" if
                           self.sys.get("bDeviceClass") == "09" else drv or "none (driver per interface)"))
            if s.get("modalias"):
                L.append(field("Modalias", s["modalias"]))
            if s.get("maxpower_mA") is not None:
                L.append(field("Max power (descriptor)", "%d mA" % s["maxpower_mA"]))
            fld("Power level", s.get("level"))
        if self.access_note:
            L.append(field("Access", self.access_note))

    def _hub_descriptor(self):
        """Find embedded HUB descriptor (type 0x29) in raw config streams."""
        for raw in self.raw_cfgs.values():
            for t, d in walk_config(raw):
                if t == 0x29 and len(d) >= 10:
                    return d
        return None

    def _is_usb3(self):
        sp = self.sys.get("speed") or ""
        try:
            return float(sp.rstrip("M")) >= 5000
        except ValueError:
            return False


# ---------------------------------------------------------------------------
# scanner
# ---------------------------------------------------------------------------
class Scanner:
    def __init__(self):
        self.usb = LibUsb()
        self.rooted = (os.geteuid() == 0)
        self.libusb_probe = None    # result of open() probe

    # main ------------------------------------------------------------------
    def scan(self, prev_keys=None):
        t0 = time.time()
        stats = {}
        # --- sysfs usb devices
        by_name = {}
        try:
            names = sorted(os.listdir(SYSFS_USB))
        except OSError as e:
            return [], {"error": str(e)}
        for name in names:
            path = os.path.join(SYSFS_USB, name)
            if not os.path.isdir(path):
                continue
            if ":" in name:
                continue
            node = UsbNode("roothub" if name.startswith("usb") else "device", name)
            node.sysdir = path
            node.sys = self._read_usb_sysfs(path)
            node.ifs = self._read_interfaces(path)
            by_name[name] = node
        # parent links (the sysfs entries are symlinks; parent = dirname of realpath)
        for name, node in by_name.items():
            real = os.path.realpath(node.sysdir)
            parent = os.path.basename(os.path.dirname(real))
            if parent in by_name and parent != name:
                node.parent = by_name[parent]
                by_name[parent].children.append(node)
        for n in by_name.values():
            def dkey(c):
                dp = c.sys.get("devpath") or ""
                parts = re.split("[.-]", dp)
                return tuple(int(p) if p.isdigit() else 0 for p in parts[1:]) or (99,)
            n.children.sort(key=dkey)
        # --- PCI host controllers
        hosts = {}
        for p in glob.glob("/sys/bus/pci/devices/*"):
            cls = read_file(os.path.join(p, "class"), "")
            if not cls.startswith("0x0c03"):
                continue
            addr = os.path.basename(p)
            h = UsbNode("host", "pci:" + addr)
            h.sysdir = p
            v = read_hex(os.path.join(p, "vendor"))
            d = read_hex(os.path.join(p, "device"))
            sv = read_hex(os.path.join(p, "subsystem_vendor"))
            sd = read_hex(os.path.join(p, "subsystem_device"))
            n = PCIIds.inst().name(v or 0, d or 0)
            h.sys.update({
                "class": cls, "vendor_hex": "%04x" % (v or 0),
                "device_hex": "%04x" % (d or 0), "vendor_hex_i": v, "device_hex_i": d,
                "subvendor_hex": "%04x" % (sv or 0), "subdevice_hex": "%04x" % (sd or 0),
                "product": n or ("USB controller %04x:%04x" % (v or 0, d or 0)),
                "idVendor": v, "idProduct": d,
                "driver": driver_name(p),
                "power_state": read_file(os.path.join(p, "power_state")),
                "runtime_status": read_file(os.path.join(p, "power", "runtime_status")),
                "numa": read_file(os.path.join(p, "numa_node")),
                "cpulist": read_file(os.path.join(p, "local_cpulist")),
                "link_speed": read_file(os.path.join(p, "current_link_speed")),
                "link_width": read_file(os.path.join(p, "current_link_width")),
            })
            h.sys["irqs"] = len(glob.glob(os.path.join(p, "msi_irqs", "*"))) or None
            ig = os.path.join(p, "iommu_group")
            if os.path.islink(ig):
                h.sys["iommu"] = os.path.basename(os.readlink(ig))
            hosts[addr] = h
        roots = []
        orphans = None
        for name, node in by_name.items():
            if node.kind == "roothub":
                real = os.path.realpath(node.sysdir)
                parent = os.path.basename(os.path.dirname(real))
                if parent in hosts:
                    hosts[parent].children.append(node)
                    node.parent = hosts[parent]
                else:
                    if orphans is None:
                        orphans = UsbNode("host", "pci:orphan")
                        orphans.sys = {"product": "root hubs without PCI parent",
                                       "driver": "?"}
                        roots.append(orphans)
                    orphans.children.append(node)
            elif node.parent is None:
                pass  # dangling; will appear nowhere unless top
        roots.extend(hosts.values())
        roots.sort(key=lambda r: r.key)
        # --- libusb merge
        if self.usb.ok:
            arr, n = self.usb.device_list()
            if arr and n:
                lbmap = {}
                for i in range(n):
                    dev = arr[i]
                    if not dev:
                        continue
                    bus, addr, spd = self.usb.bus_addr(dev)
                    lbmap[(bus, addr)] = dev
                for name, node in by_name.items():
                    b, a = node.sys.get("busnum"), node.sys.get("devnum")
                    if b is None or a is None:
                        continue
                    dev = lbmap.get((b, a))
                    if dev is None:
                        continue
                    node.lb = dev
                    node.speed = spd
                    d = self.usb.device_descriptor(dev)
                    if d and not node.desc:
                        node.desc = d
                # open + deep reads
                can = self._probe_open(lbmap)
                for name, node in by_name.items():
                    if node.lb is None:
                        continue
                    if can == 0:
                        node.access_note = ("raw USB access not permitted for this user "
                                            "(run as root or add udev rule) - showing kernel/sysfs data only")
                        continue
                    self._deep_read(node)
                self.usb.free_device_list(arr, 1)
        # --- summary stats + diff flags
        cur_keys = set()
        def collect(nodes):
            for x in nodes:
                if x.kind in ("device", "roothub"):
                    cur_keys.add(x.key)
                collect(x.children)
        collect(roots)
        if prev_keys is not None:
            for x in [x for x in by_name.values() if x.kind == "device"]:
                x.new = x.key not in prev_keys
            # ghosts: previously seen, now gone
            for key in prev_keys - cur_keys:
                pass  # ghost handling done by GUI layer using prev snapshot
        stats = {
            "buses": len([x for x in roots if x.kind == "roothub"] or
                         [c for x in roots if x.kind == "host" for c in x.children if c.kind == "roothub"]),
            "controllers": len(hosts),
            "devices": len([x for x in by_name.values() if x.kind == "device"]),
            "interfaces": sum(len(x.ifs) for x in by_name.values()),
            "access": "full (root)" if self.rooted else ("full (udev ACL)" if self.libusb_probe == 1 else "limited (sysfs only)"),
            "libusb": self.usb.err or "libusb-1.0 active",
            "ms": int((time.time() - t0) * 1000),
        }
        return roots, stats

    def _probe_open(self, lbmap):
        """Return 1 if we can open usbfs devices, 0 if EACCES, -1 no devices."""
        if self.rooted:
            self.libusb_probe = 1
            return 1
        if not lbmap:
            self.libusb_probe = -1
            return -1
        dev = next(iter(lbmap.values()))
        h, r = self.usb.open(dev)
        if h:
            self.usb.close(h)
            self.libusb_probe = 1
            return 1
        self.libusb_probe = 0
        return 0

    def _deep_read(self, node):
        usb = self.usb
        h, r = usb.open(ctypes.c_void_p(node.lb))
        if not h:
            node.access_note = "libusb_open failed: %s" % usb.strerror(r)
            return
        try:
            node.devdesc_raw = usb.get_devdesc_raw(h)
            ncfg = (node.desc or {}).get("bNumConfigurations", 0)
            if not ncfg:
                ncfg = int(node.sys.get("bNumConfigurations") or 0)
            for val in range(1, max(ncfg, 1) + 1):
                raw = usb.get_config_raw(h, val)
                if raw:
                    node.raw_cfgs[val] = raw
            if not node.raw_cfgs:
                # device rejected GET_DESCRIPTOR(Config): use kernel-cached copy
                for ci in range(max(ncfg, 1)):
                    raw = usb.get_config_cached(node.lb, ci)
                    if raw and len(raw) >= 6:
                        node.raw_cfgs[raw[5] or (ci + 1)] = raw
                        node.cfg_cached = True
            langids = usb.get_langids(h)
            d = node.desc or {}
            for idx in (d.get("iManufacturer", 0), d.get("iProduct", 0),
                        d.get("iSerial", 0)):
                if idx:
                    s = usb.get_string(h, idx, langids)
                    if s:
                        node.strings[idx] = s
            # hub port status
            hub = node._hub_descriptor()
            if hub:
                ports = hub[2]
                for p in range(1, min(ports, 16) + 1):
                    node.port_status[p] = usb.port_status(h, p, node._is_usb3())
        finally:
            usb.close(h)

    def _read_usb_sysfs(self, path):
        s = {}
        s["devpath"] = read_file(os.path.join(path, "devpath"))
        s["busnum"] = read_int(os.path.join(path, "busnum"))
        s["devnum"] = read_int(os.path.join(path, "devnum"))
        s["speed"] = (read_file(os.path.join(path, "speed")) or "").rstrip("M") or None
        s["idVendor"] = read_hex(os.path.join(path, "idVendor"))
        s["idProduct"] = read_hex(os.path.join(path, "idProduct"))
        s["bcdDevice"] = read_file(os.path.join(path, "bcdDevice"))
        s["bDeviceClass"] = read_file(os.path.join(path, "bDeviceClass"))
        s["bDeviceSubClass"] = read_file(os.path.join(path, "bDeviceSubClass"))
        s["bDeviceProtocol"] = read_file(os.path.join(path, "bDeviceProtocol"))
        s["bNumConfigurations"] = read_file(os.path.join(path, "bNumConfigurations"))
        mp = read_file(os.path.join(path, "bMaxPower"))
        s["maxpower_mA"] = int(mp.rstrip("mA")) if mp and mp.rstrip("mA").isdigit() else None
        s["manufacturer"] = read_file(os.path.join(path, "manufacturer"))
        s["product"] = read_file(os.path.join(path, "product"))
        s["serial"] = read_file(os.path.join(path, "serial"))
        s["bConfigurationValue"] = read_file(os.path.join(path, "bConfigurationValue"))
        s["authorized"] = read_file(os.path.join(path, "authorized"))
        s["persistent"] = read_file(os.path.join(path, "persist"))
        s["connect_type"] = read_file(os.path.join(path, "connect_type"))
        s["state"] = read_file(os.path.join(path, "power", "state"))
        s["level"] = read_file(os.path.join(path, "power", "level"))
        s["runtime_status"] = read_file(os.path.join(path, "power", "runtime_status"))
        s["driver"] = driver_name(path)
        s["modalias"] = read_file(os.path.join(path, "modalias"))
        if s["bDeviceClass"] == "09":
            s["driver"] = s["driver"] or "hub (kernel)"
        return s

    def _read_interfaces(self, path):
        ifs = []
        base = os.path.basename(path)
        for d in sorted(glob.glob(os.path.join(path, base + ":*"))):
            if not os.path.isdir(d):
                continue
            ifs.append({
                "name": os.path.basename(d),
                "number": read_file(os.path.join(d, "bInterfaceNumber")),
                "class": read_file(os.path.join(d, "bInterfaceClass")),
                "subclass": read_file(os.path.join(d, "bInterfaceSubClass")),
                "protocol": read_file(os.path.join(d, "bInterfaceProtocol")),
                "driver": driver_name(d),
                "modalias": read_file(os.path.join(d, "modalias")),
            })
        return ifs

    # device operations -----------------------------------------------------
    def open_by_addr(self, bus, addr):
        arr, n = self.usb.device_list()
        try:
            for i in range(n):
                dev = arr[i]
                if not dev:
                    continue
                b, a, s = self.usb.bus_addr(dev)
                if (b, a) == (bus, addr):
                    h, r = self.usb.open(dev)
                    if h:
                        return h
                    raise PermissionError("libusb_open: %s" % self.usb.strerror(r))
            raise FileNotFoundError("no such device bus %d dev %d" % (bus, addr))
        finally:
            if arr:
                self.usb.free_device_list(arr, 1)

    def reset_device(self, bus, addr):
        h = self.open_by_addr(bus, addr)
        try:
            r = self.usb.reset_device(h)
        finally:
            self.usb.close(h)
        if r != 0:
            raise IOError("reset failed: %s" % self.usb.strerror(r))
        return "device reset OK"


# ---------------------------------------------------------------------------
# report builders (console mode + file save)
# ---------------------------------------------------------------------------
def ascii_tree(roots, show_empty_hubs=True):
    L = []

    def walk(n, prefix, last):
        if n.kind == "roothub":
            kids = [c for c in n.children if c.kind in ("device", "intf")]
            if not show_empty_hubs and not _has_real_device(n):
                kids = []
        if not hasattr(n, "_line"):
            pass
        conn = "└─ " if last else "├─ "
        mark = {"host": "▤", "roothub": "◎", "device": "●", "intf": "▫"}[n.kind]
        suffix = "  (REMOVED)" if n.ghost else ("  (NEW)" if n.new else "")
        susp = "  (suspended)" if (n.kind == "device" and n.suspended()) else ""
        L.append(prefix + conn + mark + " " + n.label() + susp + suffix)
        kids = n.children
        if n.kind == "device" and n.ifs:
            kids = list(kids) + [i for i in n.ifs]
            kids = [k for k in n.children]  # interfaces shown only in detail for console tree
        for i, c in enumerate(kids):
            walk(c, prefix + ("   " if last else "│  "), i == len(kids) - 1)

    for i, r in enumerate(roots):
        walk(r, "", i == len(roots) - 1)
    return "\n".join(L)


def _has_real_device(n):
    for c in n.children:
        if c.kind == "device":
            if c.ifs or True:
                return True
    return False


def build_report(roots, stats, verbosity=1, filter_str=None, xml=False):
    import datetime
    import platform
    import socket
    if xml:
        return xml_report(roots, stats)
    L = []
    L.append("=" * 72)
    L.append(" USB Device Tree Report - usbtreeview-linux v%s" % VERSION)
    L.append("=" * 72)
    L.append(field("Host", socket.gethostname()))
    L.append(field("Kernel", platform.release()))
    L.append(field("Date", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    L.append(field("Access", stats.get("access", "?") + "  (" + stats.get("libusb", "") + ")"))
    L.append(field("Controllers / Buses / Devices", "%d / %d / %d" % (
        stats.get("controllers", 0), stats.get("buses", 0), stats.get("devices", 0))))
    L.append("")
    L.append("-" * 72)
    L.append("USB device tree")
    L.append("-" * 72)
    L.append(ascii_tree(roots))
    if verbosity >= 1:
        def emit(nodes):
            for n in nodes:
                if n.kind == "intf":
                    continue
                L.append("")
                L.append(n.detail(verbosity))
                emit(n.children)
        emit(roots)
    return "\n".join(L)


def xml_report(roots, stats):
    import xml.etree.ElementTree as ET
    import datetime, socket, platform
    r = ET.Element("usbtreeview", {
        "tool": "usbtreeview-linux", "version": VERSION,
        "host": socket.gethostname(), "kernel": platform.release(),
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
        "access": stats.get("access", ""),
    })

    def hexb(b):
        return b.hex() if b else ""

    def add(parent_el, n):
        if n.kind == "intf":
            return
        d = n.desc or {}
        att = {"kind": n.kind, "label": n.label(), "sysfs": n.sysdir or ""}
        vp = n.vidpid()
        if vp:
            att["usb_id"] = vp
        for k in ("busnum", "devnum", "speed", "product", "manufacturer",
                  "serial", "driver", "state", "bConfigurationValue",
                  "devpath", "authorized", "modalias"):
            if n.sys.get(k) is not None:
                att[k] = str(n.sys[k])
        if d:
            att["bcdUSB"] = bcd(d["bcdUSB"])
            att["class"] = "%02x.%02x.%02x" % (d["class"], d["subclass"], d["protocol"])
        kids = child_devices(n.sysdir) if n.sysdir else {}
        m = mounts_for(kids.get("block", []))
        if m:
            att["mounts"] = ";".join(m)
        if n.ghost:
            att["ghost"] = "true"
        if n.new:
            att["new"] = "true"
        el = ET.SubElement(parent_el, "node", att)

        # device descriptor
        if n.desc:
            dd = n.desc
            ET.SubElement(el, "device_descriptor", {
                "bcdUSB": bcd(dd["bcdUSB"]),
                "class": "%02x" % dd["class"], "subclass": "%02x" % dd["subclass"],
                "protocol": "%02x" % dd["protocol"], "maxPacket0": str(dd["mps0"]),
                "idVendor": "%04x" % dd["vid"], "idProduct": "%04x" % dd["pid"],
                "bcdDevice": bcd(dd["bcdDevice"]),
                "iManufacturer": str(dd["iManufacturer"]),
                "iProduct": str(dd["iProduct"]),
                "iSerialNumber": str(dd["iSerial"]),
                "bNumConfigurations": str(dd["bNumConfigurations"]),
                "raw": hexb(n.devdesc_raw),
            })
        # configurations (interfaces, altsettings, endpoints, class-specific)
        for val in sorted(n.raw_cfgs):
            raw = n.raw_cfgs[val]
            cfg_el = None
            for t, dd in walk_config(raw):
                if t == 0x02 and len(dd) >= 9:
                    cfg_el = ET.SubElement(el, "configuration", {
                        "source": "kernel-cache" if n.cfg_cached else "device",
                        "value": str(dd[5]), "length": str(int.from_bytes(dd[2:4], "little")),
                        "bNumInterfaces": str(dd[4]),
                        "maxPower_mA": str((dd[8] & 0x7f) * 2),
                        "selfPowered": str(bool(dd[7] & 0x40)).lower(),
                        "remoteWakeup": str(bool(dd[7] & 0x20)).lower(),
                        "iConfiguration": str(dd[6]),
                        "configuration": n.strings.get(dd[6], ""),
                        "raw": hexb(dd),
                    })
                elif t == 0x04 and len(dd) >= 9 and cfg_el is not None:
                    ET.SubElement(cfg_el, "interface", {
                        "number": str(dd[2]), "alternate": str(dd[3]),
                        "numEndpoints": str(dd[4]), "class": "%02x" % dd[5],
                        "subclass": "%02x" % dd[6], "protocol": "%02x" % dd[7],
                        "iInterface": str(dd[8]),
                        "interface": n.strings.get(dd[8], ""),
                        "raw": hexb(dd),
                    })
                elif t == 0x05 and len(dd) >= 7 and cfg_el is not None:
                    ep = ET.SubElement(cfg_el, "endpoint", {
                        "address": "%02x" % dd[2],
                        "number": str(dd[2] & 0x0f),
                        "direction": "in" if dd[2] & 0x80 else "out",
                        "transfer": {0: "control", 1: "isochronous",
                                     2: "bulk", 3: "interrupt"}.get(dd[3] & 3, "?"),
                        "maxPacket": str(int.from_bytes(dd[4:6], "little")),
                        "interval": str(dd[6]),
                        "raw": hexb(dd),
                    })
                    if len(dd) > 7:
                        ep.set("extra", hexb(dd[7:]))
                elif t == 0x0b and len(dd) >= 8 and cfg_el is not None:
                    ET.SubElement(cfg_el, "interface_association", {
                        "firstInterface": str(dd[2]), "interfaceCount": str(dd[3]),
                        "class": "%02x" % dd[4], "subclass": "%02x" % dd[5],
                        "protocol": "%02x" % dd[6], "iFunction": str(dd[7]),
                        "raw": hexb(dd),
                    })
                elif cfg_el is not None:
                    ET.SubElement(cfg_el, "descriptor", {
                        "type": "%02x" % t, "raw": hexb(dd)})
        # sysfs interface fallback when raw config stream is not readable
        if not n.raw_cfgs and n.ifs:
            for i in n.ifs:
                ET.SubElement(el, "interface", {
                    "source": "sysfs",
                    "number": str(i.get("number", "")),
                    "class": str(i.get("class", "")),
                    "subclass": str(i.get("subclass", "")),
                    "protocol": str(i.get("protocol", "")),
                    "driver": str(i.get("driver", "") or ""),
                    "modalias": str(i.get("modalias", "") or ""),
                })
        # string descriptors
        if n.strings:
            s_el = ET.SubElement(el, "strings")
            for idx in sorted(n.strings):
                ET.SubElement(s_el, "string", {"index": str(idx),
                                               "value": n.strings[idx]})
        # hub: descriptor + port status
        h = n._hub_descriptor()
        if h:
            ports = h[2]
            ET.SubElement(el, "hub_descriptor", {
                "bNbrPorts": str(ports), "raw": hexb(h)})
            usb3 = n._is_usb3()
            spd_map = {0: "super", 1: "high", 2: "full", 3: "low"} if usb3 else \
                {0: "full", 1: "low", 2: "high", 3: "high"}
            for p in range(1, ports + 1):
                st = n.port_status.get(p)
                ET.SubElement(el, "port_status", {
                    "port": str(p),
                    "raw": ("%08x" % st) if st is not None else "",
                    "decoded": decode_port_status(st, usb3),
                    "speed": spd_map.get((st >> 9) & 3, "") if st is not None else "",
                })
        for c in n.children:
            add(el, c)

    for n in roots:
        add(r, n)
    ET.indent(r)
    return ET.tostring(r, encoding="unicode")
