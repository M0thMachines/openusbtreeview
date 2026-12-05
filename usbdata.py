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
import itertools
import ctypes

VERSION = "1.2.6"

# set by the console path when stdout's encoding cannot carry the box-
# drawing tree (e.g. cp1252 pipe): tree switches to pure ASCII connectors
TREE_ASCII = False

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

    def get_bos_raw(self, handle):
        """BOS descriptor (GET_DESCRIPTOR type 0x0B at device level)."""
        head = self.control_in(handle, 0x80, 6, (0x0B << 8) | 0, 0, 5, timeout=250)
        if not head or len(head) < 5:
            return None
        total = int.from_bytes(head[2:4], "little")
        if total <= 5:
            return head
        return self.control_in(handle, 0x80, 6, (0x0B << 8) | 0, 0,
                               min(total, 1024), timeout=400)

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


def fmt_extra(type_, data, verbosity, intfcls=None):
    name = DESC_TYPE_NAMES.get(type_, "class/vendor-specific")
    hdr = "Descriptor 0x%02x (%s), %d bytes" % (type_, name, len(data))
    if type_ in (0x21, 0x24, 0x25) and intfcls is not None:
        dec = None
        if intfcls == 1:
            dec = fmt_audio_extra(type_, data, verbosity)
        elif intfcls == 0x0E:
            dec = fmt_video_extra(type_, data, verbosity)
        elif intfcls == 0x0B:
            dec = fmt_ccid_extra(type_, data, verbosity)
        elif intfcls in (3, 0x0A) and type_ == 0x21:
            dec = fmt_hid_extra(data, verbosity)
        if dec:
            return dec
    if type_ == 0x29 and len(data) >= 7:  # HUB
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
    # class-specific decoders (USBTreeView decodes Audio/UVC/CCID etc.)
    dec = None
    try:
        if intfcls == 0x01:
            dec = fmt_audio_extra(type_, data, verbosity)
        elif intfcls == 0x0E:
            dec = fmt_video_extra(type_, data, verbosity)
        elif intfcls == 0x0B:
            dec = fmt_ccid_extra(type_, data, verbosity)
        elif intfcls == 0x03 and type_ == 0x21:
            dec = fmt_hid_extra(data, verbosity)
    except Exception:
        dec = None
    if dec:
        return hdr + "\n" + dec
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
            cur_intf = cls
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
            out.append("  " + fmt_extra(t, d, verbosity, cur_intf).replace("\n", "\n  "))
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
def _reg_lines(reg):
    """Flatten interesting Enum registry values for the 'registry equivalent'
    dump (Windows counterpart of the sysfs attribute dump)."""
    out = []
    vals = reg.get("values") or {}
    for k in ("DeviceDesc", "FriendlyName", "Class", "Service", "ClassGUID",
              "Capabilities", "HardwareID", "CompatibleIDs", "Driver"):
        v = vals.get(k)
        if isinstance(v, (list, tuple)):
            v = ", ".join(str(x) for x in v)
        if v:
            out.append("%s = %s" % (k, v))
    if reg.get("container"):
        out.append("ContainerID = %s" % reg["container"])
    return out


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
        self.win = {}               # Windows integration extras (winusb.py)
        self.instance = ""          # Windows PnP device instance id
        self.children = []
        self.parent = None
        self.raw_cfgs = {}          # cfgval -> raw bytes
        self.cfg_cached = False     # raw_cfgs reconstructed from kernel cache
        self.devdesc_raw = None
        self.bos_raw = None             # BOS descriptor bytes (USB 3.x)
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
        if s:
            nice = {"1.5": "1.5 Mbit/s (Low-Speed)", "12": "12 Mbit/s (Full-Speed)",
                    "480": "480 Mbit/s (High-Speed)",
                    "5000": "5 Gbit/s (SuperSpeed)",
                    "10000": "10 Gbit/s (SuperSpeed+)",
                    "20000": "20 Gbit/s (SuperSpeed+ 2x2)",
                    "40000": "40 Gbit/s (USB4/TB3)"}.get(s, s + " Mbit/s")
            return nice
        return SPEEDS.get(self.speed, "unknown") if self.speed is not None else "unknown"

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
        if self.sysdir:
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
        if verbosity >= 1 and os.name != "nt":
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
        cur_cls = None
        for t, d in walk_config(raw):
            if t == 0x04 and len(d) >= 9:
                on = (d[2] == num)
                cur_cls = d[5]
            if on:
                if t == 0x04:
                    out.append("Interface alt %d: class %02x.%02x.%02x, %d endpoints"
                               % (d[3], d[5], d[6], d[7], d[4]))
                elif t == 0x05:
                    out.append("  " + fmt_endpoint(d).replace("\n", "\n  "))
                elif len(d) >= 2:
                    out.append("  " + fmt_extra(t, d, verbosity, cur_cls).replace("\n", "\n  "))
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
        if self.bos_raw:
            bos = decode_bos(self.bos_raw, self.strings)
            if bos:
                L.append("")
                L.append("Binary Object Store Descriptor:")
                L.extend(bos)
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
        # children (Linux equivalent of USBTreeView's child-device integration:
        # drive letters / COM ports / network / bluetooth)
        kids = child_devices(self.sysdir) if self.sysdir else {}
        for kind, lst in kids.items():
            if kind == "block" and lst:
                descs = []
                for b in sorted(set(lst)):
                    sz = block_size_str(b)
                    descs.append("%s%s" % (b, " (%s)" % sz if sz else ""))
                L.append(field("Child block devices (drives)", ", ".join(descs)))
            elif kind == "net" and lst:
                L.append(field("Child network interfaces", ", ".join(sorted(set(lst)))))
                for ifn in sorted(set(lst)):
                    for line in net_stats(ifn):
                        L.append("  " + line)
            elif kind == "tty" and lst:
                L.append(field("Child serial ports (COM equivalent)",
                               ", ".join("/dev/tty%s" % t for t in sorted(set(lst)))))
            elif lst and kind == "other":
                L.append(field("Child " + kind + " devices", ", ".join(sorted(set(lst)))))
        bt = bluetooth_info(self.sysdir) if self.sysdir else []
        for line in bt:
            L.append("  " + line)
        m = mounts_for(kids.get("block", []))
        if m:
            L.append(field("Mounts", "; ".join(m)))
        w = getattr(self, "win", None)
        if w:
            L.append("")
            L.append("Windows device integration:")
            L.append(field("Device instance", self.instance or "-"))
            if w.get("service"):
                L.append(field("Driver service", w["service"]))
            if w.get("container"):
                L.append(field("Container ID", w["container"]))
            if w.get("drives"):
                L.append(field("Drive letters", ", ".join(sorted(w["drives"]))))
            if w.get("kids"):
                L.append(field("PnP child devices", "; ".join(w["kids"])))
            if verbosity >= 2 and w.get("reg"):
                L.append("")
                L.append("Registry values (HKLM\\SYSTEM\\CurrentControlSet\\Enum):")
                for r in w["reg"]:
                    L.append("  " + r)
        if verbosity >= 2 and self.sysdir:
            attrs = all_sysfs_attrs(self.sysdir)
            if attrs:
                L.append("")
                L.append("All readable sysfs attributes (registry equivalent):")
                for a in attrs:
                    L.append("  " + a)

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
            if self.sysdir:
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
            if self.bos_raw:
                cid = container_id_of(self.bos_raw)
                if cid:
                    L.append(field("Container ID", cid))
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
        self.rooted = (getattr(os, "geteuid", lambda: 1)() == 0)
        self.libusb_probe = None    # result of open() probe

    # main ------------------------------------------------------------------
    def scan(self, prev_keys=None):
        if os.name == "nt":
            return self._scan_windows(prev_keys)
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
        stats.update(kind_counts(roots))
        stats["child_devices"] = stats["interfaces"]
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
            if node.kind == "device":
                node.bos_raw = usb.get_bos_raw(h)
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

    # ---- Windows native backend (winusb.py, x64 + ARM64) ------------------
    def _scan_windows(self, prev_keys=None):
        import winusb
        t0 = time.time()
        roots = []
        devn = itertools.count(2)
        try:
            drives = winusb.drive_map()
        except Exception:
            drives = {}
        try:
            kids_map = winusb.children_map()
        except Exception:
            kids_map = {}
        desc_ok = False
        ctrl_nodes = []
        for bi, (hpath, hinst) in enumerate(winusb.host_controller_interfaces(), 1):
            hreg = winusb.enum_info(hinst) if hinst else {}
            host = UsbNode("host", "hcd:" + (hinst or str(bi)))
            host.instance = hinst
            host.sys = {"busnum": bi,
                        "driver": hreg.get("service") or "usbhost",
                        "product": hreg.get("desc") or "USB Host Controller",
                        "state": "connected"}
            host.win = {"driverkey": hinst, "service": hreg.get("service"),
                        "reg": _reg_lines(hreg)}
            roots.append(host)
            ctrl_nodes.append(((hinst or "").upper(), host, bi))
        # Windows 8+/11: the HCD interface is owned by pcihub.sys and rejects
        # hub IOCTLs; root hubs live on their own hub-class interfaces and are
        # linked to their controller through the PnP parent (CM_Get_Parent).
        try:
            devs = winusb.usb_devnodes()
        except Exception:
            devs = {}
        try:
            drvmap = winusb.driverkey_map()
        except Exception:
            drvmap = {}
        # hub interfaces (root + external hubs), indexed by PnP instance so
        # _win_walk can recurse into external hubs it discovers on a port.
        hub_list = winusb.hub_interfaces()
        hub_by_inst = {}
        for hp, hi in hub_list:
            if hi:
                hub_by_inst[hi.upper()] = hp
        visited = set()

        def link_root(hpath, hinst):
            par = winusb.parent_instance(devs, hinst)
            for cu, host, busnum in ctrl_nodes:
                if cu and par == cu:
                    rreg = winusb.enum_info(hinst)
                    rh = UsbNode("roothub", hpath)
                    rh.instance = hinst
                    rh.sys = {"busnum": busnum, "devnum": 1, "speed": "480",
                              "driver": rreg.get("service") or "usbhub",
                              "state": "connected"}
                    rh.win = {"driverkey": hinst,
                              "service": rreg.get("service"),
                              "reg": _reg_lines(rreg)}
                    host.children.append(rh)
                    visited.add(hpath)
                    return self._win_walk(rh, hpath, busnum, "", devn,
                                          drives, kids_map, drvmap,
                                          hub_by_inst, visited)
            return None

        desc_ok = False
        # pass 1: root hubs (parent = a controller interface). Walking them
        # recursively visits every external hub below them.
        for hpath, hinst in hub_list:
            if hinst and hpath not in visited:
                r = link_root(hpath, hinst)
                if r is not None:
                    desc_ok |= r
        # pass 2: hub interfaces nothing reached (unusual filter drivers,
        # virtual HC stacks): keep them visible as their own branch.
        for hpath, hinst in hub_list:
            if not hinst or hpath in visited:
                continue
            rreg = winusb.enum_info(hinst)
            rh = UsbNode("roothub", hpath)
            rh.instance = hinst
            busnum = len(roots) + 1
            rh.sys = {"busnum": busnum, "devnum": 1, "speed": "480",
                      "driver": rreg.get("service") or "usbhub",
                      "state": "connected"}
            rh.win = {"driverkey": hinst,
                      "service": rreg.get("service"),
                      "reg": _reg_lines(rreg)}
            roots.append(rh)
            visited.add(hpath)
            desc_ok |= self._win_walk(rh, hpath, busnum, "", devn,
                                      drives, kids_map, drvmap,
                                      hub_by_inst, visited)
        all_nodes = []

        def collect(ns):
            for n in ns:
                all_nodes.append(n)
                collect(n.children)
        collect(roots)
        if prev_keys is not None:
            for x in all_nodes:
                if x.kind == "device":
                    x.new = x.key not in prev_keys
        stats = {
            "buses": sum(1 for x in roots for c in x.children
                         if c.kind == "roothub"),
            "controllers": len([x for x in roots if x.kind == "host"]),
            "devices": len([x for x in all_nodes if x.kind == "device"]),
            "interfaces": sum(len(x.ifs) for x in all_nodes),
            "access": ("full (Windows IOCTLs)" if desc_ok
                       else "limited (node info only - use menu "
                            "\"Restart 'As Administrator'\" or --elevate)"),
            "libusb": "winusb native backend (SetupAPI + hub IOCTLs)",
            "ms": int((time.time() - t0) * 1000),
        }
        stats.update(kind_counts(roots))
        # host controllers: PCI devnodes that belong to the USB setup class
        # (class-store GUIDs, see winusb.usb_class_guids) union the
        # controllers the hub-IOCTL walk found - matches USBTreeView's
        # "Host Controllers" even when a host router exposes no hub
        # interface (e.g. Intel USB4 host routers).
        members = winusb.usb_devnodes()
        tree_hc = {n.instance.upper() for n in all_nodes
                   if n.kind == "host" and n.instance}
        # installed-but-not-present PCI controllers count too: USBTreeView
        # shows stale devnodes (greyed) and includes them in its tally
        pci_hc = {k for k in winusb.usb_devnodes(present_only=False)
                  if k.startswith("PCI\\")}
        stats["controllers"] = len(pci_hc | tree_hc)
        # child devices: recursive PnP devnode walk under every USB PDO
        # (composite MI_xx functions, HID/USBSTOR sub-nodes, ...) - the
        # same devnode count USBTreeView's status bar shows. Seeded with
        # every present class member so subtrees the hub-IOCTL scan cannot
        # reach (USB4 root routers and the docks behind them) are counted.
        seen = set()
        stack = [n.instance.upper() for n in all_nodes
                 if n.kind == "device" and n.instance]
        extra_pdo = {k for k in members
                     if not k.startswith("PCI\\") and not k.startswith("USB\\")}
        stack.extend(extra_pdo)
        stack = list(dict.fromkeys(stack))
        while stack:
            iu = stack.pop()
            for kid in winusb.child_devnodes(iu):
                ku = kid.upper()
                if ku not in seen:
                    seen.add(ku)
                    stack.append(ku)
        stats["child_devices"] = len(seen | extra_pdo)
        if not desc_ok:
            for n in all_nodes:
                if n.kind == "device" and not n.devdesc_raw:
                    n.access_note = ("raw descriptor access denied - use menu "
                                     "\"Restart 'As Administrator'\" or "
                                     "openusbtreeview --elevate")
        return roots, stats

    def _win_walk(self, parent, hub_path, bus, chain, devn, drives, kids_map,
                  drvmap=None, hub_by_inst=None, visited=None):
        """Enumerate ports of hub_path via hub IOCTLs, attaching devices.
        Returns True when at least one descriptor read succeeded.
        hub_by_inst maps PnP instance -> hub interface path so external hubs
        found on a port are walked as children of that device node."""
        import winusb
        drvmap = drvmap or {}
        hub_by_inst = hub_by_inst or {}
        visited = visited if visited is not None else set()
        info = winusb.hub_port_count(hub_path)
        if not info:
            return False
        ports = info[0]
        ok_any = False
        for p in range(1, ports + 1):
            pi = winusb.port_info(hub_path, p)
            if not pi:
                continue
            if not pi.get("connected"):
                # empty port: no device node (matches the Linux view)
                continue
            devpath = "%d-%s" % (bus, chain + str(p))
            # driverkey is the class-install registry path; translate it to
            # the real PnP instance (USB\VID...&PID...\serial) for registry
            # lookups and unique node keys.
            drvkey = pi.get("driverkey") or ""
            inst = drvmap.get(drvkey.upper()) or devpath
            reg = winusb.enum_info(inst)
            node = UsbNode("device", inst)
            node.instance = inst
            if pi.get("is_hub"):
                node.hub = True
            node.sys = {
                "busnum": bus, "devnum": next(devn),
                "speed": pi.get("speed") or "",
                "devpath": devpath,
                "idVendor": pi.get("vid"), "idProduct": pi.get("pid"),
                "bConfigurationValue": str(pi.get("currentConfig") or ""),
                "state": "connected", "driver": reg.get("service"),
                "connect_type": "permanent",
            }
            node.win = {"driverkey": drvkey or inst, "service": reg.get("service"),
                        "container": reg.get("container"),
                        "drives": drives.get(inst.upper(), set()),
                        "reg": _reg_lines(reg)}
            kk = kids_map.get(inst.upper(), [])
            if kk:
                node.win["kids"] = sorted({(k[1].get("desc") or k[0]) for k in kk})
            parent.children.append(node)
            dd = winusb.get_descriptor(hub_path, p, 1, 0, 0, 18)
            if dd and len(dd) >= 18 and dd[0] == 18:
                ok_any = True
                node.devdesc_raw = dd
                node.desc = {
                    "bcdUSB": int.from_bytes(dd[2:4], "little"),
                    "class": dd[4], "subclass": dd[5], "protocol": dd[6],
                    "mps0": dd[7],
                    "vid": int.from_bytes(dd[8:10], "little"),
                    "pid": int.from_bytes(dd[10:12], "little"),
                    "bcdDevice": int.from_bytes(dd[12:14], "little"),
                    "iManufacturer": dd[14], "iProduct": dd[15],
                    "iSerial": dd[16], "bNumConfigurations": dd[17]}
                langs = winusb.get_langids(hub_path, p)
                lang = langs[0] if langs else 0x0409
                for idx in range(1, 9):
                    s = winusb.get_string(hub_path, p, idx, lang)
                    if s:
                        node.strings[idx] = s
                node.sys["manufacturer"] = node.strings.get(
                    node.desc["iManufacturer"])
                node.sys["product"] = node.strings.get(node.desc["iProduct"])
                node.sys["serial"] = node.strings.get(node.desc["iSerial"])
                for ci in range(min(node.desc["bNumConfigurations"] or 1, 4)):
                    raw = winusb.get_config_full(hub_path, p, ci)
                    if raw:
                        try:
                            cv = raw[5] or (ci + 1)   # bConfigurationValue
                        except Exception:
                            cv = ci + 1
                        node.raw_cfgs[cv] = raw
                bos = winusb.get_bos(hub_path, p)
                if bos:
                    node.bos_raw = bos
                seen = set()
                for raw in node.raw_cfgs.values():
                    for t, d in walk_config(raw):
                        # walk_config hands back the full raw descriptor:
                        # d[2]=bInterfaceNumber d[3]=bAlternateSetting d[5]=class
                        if t == 4 and len(d) >= 9 and d[3] == 0:
                            num = d[2]
                            if num in seen:
                                continue
                            seen.add(num)
                            sreg = winusb.enum_info(inst + "&MI_%02d" % num)
                            node.ifs.append({
                                "name": "%s:%02d.%02d" % (devpath, num, 0),
                                "number": "%02d" % num,
                                "class": "%02x" % d[5],
                                "subclass": "%02x" % d[6],
                                "protocol": "%02x" % d[7],
                                "driver": sreg.get("service"),
                                "modalias": None})
            elif node.instance:
                # no descriptor access but composite children may still show
                for mi in range(4):
                    sreg = winusb.enum_info(inst + "&MI_%02d" % mi)
                    if not sreg:
                        break
                    node.ifs.append({
                        "name": "%s:%02d.%02d" % (devpath, mi, 0),
                        "number": "%02d" % mi, "class": "??", "subclass": "??",
                        "protocol": "??", "driver": sreg.get("service"),
                        "modalias": None})
            if not node.sys.get("product"):
                # string descriptors are commonly refused once a driver has
                # claimed the device; fall back to the PnP registry name
                # (FriendlyName/DeviceDesc), like USBTreeView does
                node.sys["product"] = reg.get("desc") or reg.get("rawdesc")
            if pi.get("is_hub") or pi.get("child_hub"):
                # recurse into the child hub through its device interface.
                # pi["child_hub"] is a kernel-namespace "\??\..." symbolic
                # name that CreateFile cannot open from user mode, so prefer
                # the enumerated hub interface for this device's PnP
                # instance and fall back to converting the symbolic name.
                cpath = hub_by_inst.get(inst.upper())
                if not cpath:
                    cpath = winusb.child_hub_path(pi.get("child_hub"))
                if cpath and cpath not in visited:
                    visited.add(cpath)
                    ok_any |= self._win_walk(node, cpath, bus,
                                             chain + str(p) + ".", devn,
                                             drives, kids_map, drvmap,
                                             hub_by_inst, visited)
        return ok_any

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
        if os.name == "nt":
            raise IOError("USB reset is not exposed on Windows - use "
                          "Safely remove / Re-attach instead")
        h = self.open_by_addr(bus, addr)
        try:
            r = self.usb.reset_device(h)
        finally:
            self.usb.close(h)
        if r != 0:
            raise IOError("reset failed: %s" % self.usb.strerror(r))
        return "device reset OK"

    def _driver_links(self, node):
        """All bound driver links for a node: device-level AND per-interface."""
        out = []
        if not node.sysdir or not os.path.isdir(node.sysdir):
            return out
        def probe(devdir):
            drv = os.path.join(devdir, "driver")
            if os.path.islink(drv):
                name = os.path.basename(os.readlink(drv))
                if name == "usb":       # generic bus driver: not unbindable
                    return
                out.append((os.path.basename(devdir), name))
        probe(node.sysdir)
        try:
            for name in os.listdir(node.sysdir):
                p = os.path.join(node.sysdir, name)
                if os.path.isdir(p) and ":" in name:   # interface dir X:Y.Z
                    probe(p)
        except OSError:
            pass
        return out

    def unbind_node(self, node):
        """Safely-remove equivalent: unbind all kernel drivers (needs root).
        Returns (message, pairs) — pairs can be fed back to bind_node."""
        if os.name == "nt":
            import winusb
            if not node.instance:
                raise FileNotFoundError("no device instance for %s" % node.key)
            msg = winusb.property_change(node.instance, start=False)
            if "failed" in msg:
                raise IOError(msg)
            return msg, [("win", node.instance)]
        pairs = self._driver_links(node)
        if not pairs:
            raise FileNotFoundError("no bound driver under %s" % node.sysdir)
        msgs = []
        for dev_id, drv in pairs:
            drvdir = "/sys/bus/usb/drivers/%s" % drv
            if not os.path.isdir(drvdir):
                raise FileNotFoundError("driver dir missing: %s" % drvdir)
            with open(os.path.join(drvdir, "unbind"), "w") as f:
                f.write(dev_id + "\n")
            msgs.append("'%s' unbound from %s" % (drv, dev_id))
        return "; ".join(msgs), pairs

    def bind_node(self, node, pairs=None):
        """Re-attach drivers after unbind (needs root)."""
        if os.name == "nt":
            import winusb
            if not node.instance:
                raise FileNotFoundError("no device instance for %s" % node.key)
            msg = winusb.property_change(node.instance, start=True)
            if "failed" in msg:
                raise IOError(msg)
            return msg
        if not pairs:
            pairs = self._driver_links(node)
        if not pairs:
            raise FileNotFoundError(
                "no driver info left on %s — re-bind from the same session "
                "after unbind, or unplug/replug" % os.path.basename(node.sysdir))
        msgs = []
        for dev_id, drv in pairs:
            drvdir = "/sys/bus/usb/drivers/%s" % drv
            if not os.path.isdir(drvdir):
                msgs.append("driver dir missing: %s" % drv)
                continue
            try:
                with open(os.path.join(drvdir, "bind"), "w") as f:
                    f.write(dev_id + "\n")
                msgs.append("'%s' re-bound to %s" % (drv, dev_id))
            except OSError as e:
                msgs.append("bind %s failed: %s" % (dev_id, e))
        return "; ".join(msgs)

    def read_speed_test(self, node, mb=64):
        """USBTreeView 'Test Read Speed' equivalent: timed raw read of first
        child block device (needs root; disturbs nothing but page cache)."""
        kids = child_devices(node.sysdir) if node.sysdir else {}
        blocks = [b for b in kids.get("block", []) if os.path.exists("/sys/block/" + b)]
        if not blocks:
            raise FileNotFoundError("no whole-disk block device under this USB device")
        disk = sorted(blocks)[0]
        path = "/dev/" + disk
        n = mb * 1024 * 1024
        fd = os.open(path, os.O_RDONLY)
        try:
            try:
                os.posix_fadvise(fd, 0, n, os.POSIX_FADV_DONTNEED)
            except (OSError, AttributeError):
                pass
            t0 = time.time()
            got = 0
            off = 0
            while got < n:
                chunk = os.pread(fd, min(1024 * 1024, n - got), off)
                if not chunk:
                    break
                got += len(chunk)
                off += len(chunk)
            dt = max(time.time() - t0, 1e-6)
        finally:
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            except (OSError, AttributeError):
                pass
            os.close(fd)
        if not got:
            raise IOError("read returned no data from " + path)
        return "read %.1f MiB from %s: %.1f MiB/s" % (got / 1048576.0, path,
                                                      got / 1048576.0 / dt)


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
        if TREE_ASCII:
            conn = "`-- " if last else "+-- "
            mark = {"host": "#", "roothub": "@", "device": "*",
                    "intf": "o"}[n.kind]
        else:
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
            walk(c, prefix + ("   " if last
                              else ("|  " if TREE_ASCII else "│  ")),
                 i == len(kids) - 1)

    for i, r in enumerate(roots):
        walk(r, "", i == len(roots) - 1)
    return "\n".join(L)


def _has_real_device(n):
    for c in n.children:
        if c.kind == "device":
            if c.ifs or True:
                return True
    return False


# USBTreeView-style toolbar filter: (label, spec). spec None = show all;
# ("kind", X) matches node.kind; ("hub",)/("peri",) split kind=="device";
# a set of numbers matches device/interface class codes.
CLASS_FILTERS = [
    ("All devices", None),
    ("Host controllers", ("kind", "host")),
    ("Root hubs", ("kind", "roothub")),
    ("Standard hubs", ("hub",)),
    ("Peripheral devices", ("peri",)),
    ("Audio (class 01)", {0x01}),
    ("Communications / CDC (02/0a/0b)", {0x02, 0x0a, 0x0b}),
    ("HID devices (03)", {0x03}),
    ("Physical (05)", {0x05}),
    ("Printers (07)", {0x07}),
    ("Mass storage (08)", {0x08}),
    ("Video / UVC (0e)", {0x0e}),
    ("Vendor-specific (ff)", {0xff}),
    ("Wireless controller (e0)", {0xe0}),
]


def is_hubish(n):
    if getattr(n, "hub", False):
        return True
    cls = n.sys.get("bDeviceClass") or n.sys.get("class") or ""
    try:
        return int(str(cls), 16) == 0x09
    except (TypeError, ValueError):
        d = getattr(n, "desc", None) or {}
        return d.get("class") == 0x09


def node_class_codes(n):
    out = set()
    for c in (n.sys.get("bDeviceClass"), n.sys.get("class"),
              (n.desc or {}).get("class")):
        try:
            out.add(int(str(c), 16))
        except (TypeError, ValueError):
            pass
    for i in n.ifs:
        try:
            out.add(int(str(i.get("class")), 16))
        except (TypeError, ValueError):
            pass
    return out


def node_passes_filter(n, spec):
    if spec is None:
        return True
    if isinstance(spec, tuple):
        if spec[0] == "kind":
            return n.kind == spec[1]
        if n.kind != "device":
            return False
        return is_hubish(n) if spec[0] == "hub" else not is_hubish(n)
    return n.kind == "device" and bool(node_class_codes(n) & spec)


def subtree_passes_filter(n, spec, skip_intfs=True):
    if node_passes_filter(n, spec):
        return True
    for c in n.children:
        if skip_intfs and c.kind == "intf":
            continue
        if subtree_passes_filter(c, spec, skip_intfs):
            return True
    return False


def kind_counts(roots):
    """USBTreeView-style status-bar tallies from the model tree."""
    hosts = rh = hubs = peri = 0

    def hubish(n):
        return is_hubish(n)

    def walk(ns):
        nonlocal hosts, rh, hubs, peri
        for n in ns:
            if n.kind == "host":
                hosts += 1
            elif n.kind == "roothub":
                rh += 1
            elif n.kind == "device":
                if hubish(n):
                    hubs += 1
                else:
                    peri += 1
            walk(n.children)
    walk(roots)
    return {"controllers2": hosts, "roothubs": rh, "hubs": hubs,
            "peripherals": peri}


def build_report(roots, stats, verbosity=1, filter_str=None, xml=False):
    import datetime
    import platform
    import socket
    if xml:
        return xml_report(roots, stats)
    L = []
    L.append("=" * 72)
    L.append(" USB Device Tree Report - openusbtreeview v%s" % VERSION)
    L.append("=" * 72)
    L.append(field("Host", socket.gethostname()))
    L.append(field("Kernel", platform.release()))
    L.append(field("Date", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    L.append(field("Access", stats.get("access", "?") + "  (" + stats.get("libusb", "") + ")"))
    L.append(field("Counts", "Host Controllers: %d   Root Hubs: %d   "
                   "Standard Hubs: %d   Peripheral Devices: %d   "
                   "Child Devices: %d" % (
        stats.get("controllers", 0), stats.get("roothubs", 0),
        stats.get("hubs", 0), stats.get("peripherals", 0),
        stats.get("child_devices", 0))))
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
    r = ET.Element("openusbtreeview", {
        "tool": "openusbtreeview", "version": VERSION,
        "host": socket.gethostname(), "kernel": platform.release(),
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
        "access": stats.get("access", ""),
        "counts": "Host Controllers: %d   Root Hubs: %d   Standard Hubs: %d"
                  "   Peripheral Devices: %d   Child Devices: %d" % (
                      stats.get("controllers", 0), stats.get("roothubs", 0),
                      stats.get("hubs", 0), stats.get("peripherals", 0),
                      stats.get("child_devices", 0)),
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


# ---------------------------------------------------------------------------
# class-specific descriptor decoders (Audio / Video / CCID / HID)
# ---------------------------------------------------------------------------
def le(b, i, n):
    return int.from_bytes(b[i:i + n], "little")


def guid_str(g):
    return "%08X-%04X-%04X-%s-%s" % (
        le(g, 0, 4), le(g, 4, 2), le(g, 6, 2),
        g[8:10].hex().upper(), g[10:16].hex().upper())


GUID_NAMES = {
    "32595559-0000-0010-8000-00AA00389B71": "YUY2 (4:2:2)",
    "56555959-0000-0010-8000-00AA00389B71": "YUYV (4:2:2)",
    "55595659-0000-0010-8000-00AA00389B71": "YVYU (4:2:2)",
    "59565559-0000-0010-8000-00AA00389B71": "UYVY (4:2:2)",
    "20202059-0000-0010-8000-00AA00389B71": "Y8 (mono)",
    "3231564E-0000-0010-8000-00AA00389B71": "NV12 (4:2:0)",
    "3231564D-0000-0010-8000-00AA00389B71": "NV21 (4:2:0)",
    "00000014-0000-0010-8000-00AA00389B71": "RGB24",
    "00000016-0000-0010-8000-00AA00389B71": "RGB565",
    "47504A4D-0000-0010-8000-00AA00389B71": "Motion JPEG",
    "74946A40-0000-0010-8000-00AA00389B71": "H.264 Base profile",
    "74946A41-0000-0010-8000-00AA00389B71": "H.264 Main profile",
    "74946A42-0000-0010-8000-00AA00389B71": "H.264 Extended profile",
    "74946A43-0000-0010-8000-00AA00389B71": "H.264 High profile",
    "74946A44-0000-0010-8000-00AA00389B71": "H.264 Scalable High profile",
}

TERMINAL_NAMES = {
    0x0101: "USB Streaming", 0x0102: "USB Recording",
    0x0201: "Microphone (generic)", 0x0202: "Embedded Microphone",
    0x0203: "PC Speaker (out)", 0x0301: "Speaker (out)", 0x0401: "Headphones (out)",
    0x020101: "Camera", 0x020102: "Panel", 0x020103: "Camera: Webcam",
    0x020104: "Camera: Sensor",
}


def fmt_audio_extra(type_, data, verbosity):
    """UAC1/UAC2 class-specific (0x24 CS_INTERFACE, 0x25 CS_ENDPOINT)."""
    if type_ not in (0x24, 0x25) or len(data) < 4:
        return None
    sub = data[2]
    l = []
    if sub == 0x01 and len(data) >= 9:  # AC Header
        adcv = le(data, 3, 2)
        l.append(field("  AC Header", "Audio Class %s, total %d bytes"
                       % ("%d.%02d" % (adcv >> 8, adcv & 0xFF), le(data, 5, 2))))
    elif sub in (0x02, 0x03) and len(data) >= 7:  # input/output terminal
        tt = le(data, 3, 2)
        nm = TERMINAL_NAMES.get(tt, "terminal type 0x%04x" % tt)
        l.append(field("  %s terminal" % ("Input" if sub == 0x02 else "Output"),
                       "%s, id %d" % (nm, data[2 + 3] if False else data[2 + 3])))
    elif sub == 0x06 and len(data) >= 5:  # feature unit
        l.append(field("  Feature Unit", "id %d, %d channels"
                       % (data[3], (len(data) - 6) if len(data) > 6 else 1)))
    elif sub == 0x07 and len(data) >= 6:  # processing unit
        l.append(field("  Processing Unit", "id %d, mask 0x%04x"
                       % (data[3], le(data, 4, 2))))
    elif sub == 0x0A and len(data) >= 8:  # clock source (UAC2)
        l.append(field("  Clock Source", "id %d, connected to %d"
                       % (data[3], data[4])))
    elif type_ == 0x25 and len(data) >= 4:  # CS endpoint
        l.append(field("  Audio streaming endpoint", "subtype 0x%02x" % sub))
    if not l:
        return None
    return "\n".join(l)


def fmt_video_extra(type_, data, verbosity):
    """UVC 1.0/1.1/1.5 class-specific (0x24) incl. MJPEG/frame-based/H.264."""
    if type_ not in (0x24, 0x25) or len(data) < 4:
        return None
    sub = data[2]
    l = []
    if sub == 0x01 and len(data) >= 5:  # VC_HEADER
        l.append(field("  VC Header", "UVC version %d.%02d"
                       % (le(data, 3, 2) >> 8, le(data, 3, 2) & 0xFF)))
    elif sub in (0x02, 0x03, 0x04) and len(data) >= 6:  # VC terminals/PU
        tt = le(data, 4, 2)
        nm = TERMINAL_NAMES.get(tt, "type 0x%04x" % tt)
        l.append(field("  VC %s" % ("Input Terminal" if sub == 2 else
                                    "Output Terminal" if sub == 3 else "Processing Unit"),
                       "%s, id %d" % (nm, data[3])))
    elif sub == 0x04 and len(data) >= 19:  # VS_FORMAT_UNCOMPRESSED
        g = guid_str(data[3:19])
        l.append(field("  VS Format (uncompressed)",
                       "%s%s" % (GUID_NAMES.get(g, "format"),
                                 " [" + g + "]" if g not in GUID_NAMES else "")))
    elif sub == 0x05 and len(data) >= 25:  # VS_FRAME_UNCOMPRESSED
        w, h = le(data, 5, 2), le(data, 7, 2)
        fi = le(data, 18, 4) or 1
        l.append(field("  VS Frame", "%dx%d @ %.1f fps" % (w, h, 1e7 / fi)))
    elif sub == 0x06 and len(data) >= 19:  # VS_FORMAT_MJPEG
        g = guid_str(data[3:19])
        l.append(field("  VS Format (MJPEG)", "%s%s"
                       % (GUID_NAMES.get(g, "codec"),
                          " [" + g + "]" if g not in GUID_NAMES else "")))
    elif sub == 0x07 and len(data) >= 21:  # VS_FRAME_MJPEG
        w, h = le(data, 10, 2), le(data, 12, 2)
        fi = le(data, 17, 4) or 1
        l.append(field("  VS Frame (MJPEG)", "%dx%d @ %.1f fps" % (w, h, 1e7 / fi)))
    elif sub in (0x0D, 0x10) and len(data) >= 19:  # VS_FORMAT_FRAME_BASED (H.264 etc.)
        g = guid_str(data[3:19])
        l.append(field("  VS Format (frame-based)", "%s%s"
                       % (GUID_NAMES.get(g, "codec"),
                          " [" + g + "]" if g not in GUID_NAMES else "")))
    elif sub in (0x0E, 0x11) and len(data) >= 15:  # VS_FRAME_FRAME_BASED
        w, h = le(data, 4, 2), le(data, 6, 2)
        fi = le(data, 11, 4) or 1
        l.append(field("  VS Frame (frame-based)", "%dx%d @ %.1f fps" % (w, h, 1e7 / fi)))
    if not l:
        return None
    return "\n".join(l)


def fmt_ccid_extra(type_, data, verbosity):
    """Smart-card CCID descriptor (interface class 0x0B)."""
    if type_ != 0x21 or len(data) < 10:
        return None
    l = [field("  bcdCCID", "%d.%02d" % (le(data, 2, 2) >> 8, le(data, 2, 2) & 0xFF)),
         field("  bMaxSlotCount", data[4]),
         field("  dwFeatures", "0x%08x" % le(data, 5, 4)),
         field("  dwClockFrequency", "%d kHz" % le(data, 10, 4))]
    if len(data) >= 54:
        l.append(field("  bMaxDataSize", "%d bytes" % le(data, 50, 4)))
    return "\n".join(l)


def fmt_hid_extra(data, verbosity):
    """HID descriptor (type 0x21)."""
    if len(data) < 6:
        return None
    l = [field("  bcdHID", "%d.%02d" % (le(data, 2, 2) >> 8, le(data, 2, 2) & 0xFF)),
         field("  bCountryCode", data[4])]
    for i in range(data[5]):
        off = 6 + i * 3
        if off + 2 >= len(data):
            break
        t = data[off]
        ln = le(data, off + 1, 2)
        kind = {0x21: "HID", 0x22: "Report", 0x23: "Physical"}.get(t, "0x%02x" % t)
        l.append(field("  %s descriptor length" % kind, ln))
    return "\n".join(l)


# ---------------------------------------------------------------------------
# BOS (Binary Object Store) decoding: Container ID, platform caps, billboard
# ---------------------------------------------------------------------------
def container_id_of(raw):
    if not raw:
        return None
    i, n = 5, raw[4]
    for _ in range(n):
        if i + 3 > len(raw) or raw[i] < 3:
            break
        if raw[i + 1] == 0x10 and raw[i + 2] == 0x03 and raw[i] >= 19:
            return guid_str(raw[i + 3:i + 19])
        i += raw[i]
    return None


def decode_bos(raw, strings=None):
    if not raw or len(raw) < 5 or raw[1] != 0x0B:
        return None
    out = [field("  bcdUSB/BOS", "wTotalLength %d, %d device capabilities"
                 % (le(raw, 2, 2), raw[4]))]
    i, n = 5, raw[4]
    capnames = {0: "Wireless", 1: "Extension", 2: "USB 2.0 Extension",
                3: "Container ID", 4: "Platform", 5: "Root Hub (3.x)",
                6: "User Service request (3.2)", 7: "USB 3.2 Host Hardware",
                10: "Alternate settings (SS RAM)", 11: "Endpoint capabilities (SS)",
                12: "Vendor-type (SS RAM)", 13: "Billboard", 15: "OTA"}
    for _ in range(n):
        if i + 3 > len(raw) or raw[i] < 3:
            break
        ln, dt, ct = raw[i], raw[i + 1], raw[i + 2]
        if dt != 0x10:
            break
        nm = capnames.get(ct, "type %d" % ct)
        seg = raw[i:i + ln]
        out.append("  Device Capability: " + nm)
        try:
            if ct == 2 and ln >= 7:
                attrs = le(seg, 3, 4)
                out.append(field("    attributes", "0x%08x%s" % (
                    attrs, " (U1/U2 exit: LPM capable)" if attrs & 1 else "")))
            elif ct == 3 and ln >= 19:
                out.append(field("    Container ID", guid_str(seg[3:19])))
            elif ct == 4 and ln >= 20:
                out.append(field("    UUID", guid_str(seg[4:20])))
                if ln >= 25:
                    out.append(field("    profile", "minor 0x%04x, major 0x%04x"
                                     % (le(seg, 21, 2), le(seg, 23, 2))))
            elif ct == 5 and ln >= 12:
                u1 = bool(le(seg, 4, 1) & 1) if ln >= 5 else False
                out.append(field("    protocol", "%d.%02d" % (le(seg, 8, 2) >> 8,
                                                              le(seg, 8, 2) & 0xFF)))
            elif ct == 13 and ln >= 48:  # billboard
                iurl = seg[3]
                url = (strings or {}).get(iurl)
                vconn = le(seg, 6, 2)
                out.append(field("    additional info URL", url or str(iurl)))
                out.append(field("    VCONN power", "%d mW%s" % (
                    vconn & 0x7FFF, " (not required)" if vconn & 0x8000 else "")))
                nam = seg[4]
                out.append(field("    alternate modes", "%d (preferred %d)"
                                 % (nam, seg[5])))
                for k in range(nam):
                    off = 44 + k * 4
                    if off + 3 >= len(seg):
                        break
                    out.append(field("      alt mode %d" % k,
                                     "SVID 0x%04x, mode %d" % (le(seg, off, 2), seg[off + 2])))
        except Exception:
            out.append("    (decode error)")
        i += ln
    return out


# ---------------------------------------------------------------------------
# child-device helpers (drives / network / bluetooth)
# ---------------------------------------------------------------------------
def human_size(nbytes):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if nbytes < 1024 or unit == "TiB":
            return "%.1f %s" % (nbytes, unit) if unit != "B" else "%d B" % nbytes
        nbytes /= 1024.0


def block_size_str(name):
    # strip partition digits to find the parent disk
    disk = name.rstrip("0123456789") or name
    for cand in (name, disk):
        v = read_int("/sys/block/%s/size" % cand)
        if v:
            return human_size(v * 512)
    return None


def net_stats(ifname):
    base = "/sys/class/net/" + ifname
    if not os.path.isdir(base):
        return []
    out = []
    st = read_file(os.path.join(base, "operstate"))
    if st:
        out.append("interface %s: state %s" % (ifname, st))
    sp = read_int(os.path.join(base, "speed"))
    if sp and sp > 0:
        out.append("interface %s: link speed %d Mbps" % (ifname, sp))
    rx = read_int(os.path.join(base, "statistics", "rx_bytes"))
    tx = read_int(os.path.join(base, "statistics", "tx_bytes"))
    if rx is not None and tx is not None:
        out.append("interface %s: RX %s / TX %s"
                   % (ifname, human_size(rx), human_size(tx)))
    return out


def bluetooth_info(sysdir):
    out = []
    for p in (glob.glob(os.path.join(sysdir, "*/bluetooth/*")) +
              glob.glob(os.path.join(sysdir, "bluetooth/*"))):
        name = os.path.basename(p)
        if not name.startswith("hci"):
            continue
        addr = read_file("/sys/class/bluetooth/%s/address" % name)
        out.append("Bluetooth controller: %s%s" %
                   (name, " (address %s)" % addr if addr else ""))
    return out


def all_sysfs_attrs(sysdir):
    """'Registry' equivalent: every readable sysfs attribute of a device."""
    out = []
    try:
        entries = sorted(os.listdir(sysdir))
    except OSError:
        return out
    for name in entries:
        p = os.path.join(sysdir, name)
        if os.path.islink(p):
            try:
                out.append("%s -> %s" % (name, os.path.basename(os.readlink(p))))
            except OSError:
                pass
        elif os.path.isdir(p):
            out.append("%s/ (sub-device)" % name)
        else:
            try:
                with open(p, "rb") as f:
                    raw = f.read(200)
                txt = raw.decode("utf-8", "replace").strip()
                if txt and all(ord(c) >= 32 or c in "\t\n\r" for c in txt):
                    out.append("%s = %s" % (name, txt.replace("\n", " ")[:120]))
            except OSError:
                out.append("%s = <not readable>" % name)
        if len(out) >= 300:
            out.append("... (truncated)")
            break
    return out


# ---------------------------------------------------------------------------
# HTML and PDF report builders
# ---------------------------------------------------------------------------
_HTML_CSS = """
body{background:#151a21;color:#d7dee8;font:13px/1.5 'Segoe UI',sans-serif;margin:24px}
h1{color:#4d9fff;font-size:22px;margin:0 0 4px}
h2{color:#94a2b3;font-size:15px;border-bottom:1px solid #2a3542;margin-top:28px}
table{border-collapse:collapse;margin:10px 0 20px}
td{border:1px solid #2a3542;padding:4px 12px}
td:first-child{color:#94a2b3}
pre{background:#1b222c;border:1px solid #2a3542;border-radius:6px;padding:12px;
overflow-x:auto;font:12px/1.45 Consolas,'DejaVu Sans Mono',monospace;color:#d7dee8}
.tree{color:#9fd0ff}
a{color:#4d9fff}
"""


def build_html(roots, stats, verbosity=1):
    import html as H
    import datetime
    import socket
    import platform

    def tree_lines(nodes, prefix, depth=0):
        lines = []
        for n in nodes:
            if n.kind == "intf":
                continue
            lines.append(("  " * depth) + "&#9679; " + H.escape(n.label()) +
                         (" <i>(removed)</i>" if n.ghost else ""))
            lines += tree_lines(n.children, prefix, depth + 1)
        return lines

    parts = []
    parts.append("<!DOCTYPE html><html><head><meta charset='utf-8'>")
    parts.append("<title>openusbtreeview report %s</title><style>%s</style></head><body>"
                 % (H.escape(VERSION), _HTML_CSS))
    parts.append("<h1>USB Device Tree Report</h1>")
    parts.append("<div>openusbtreeview v%s &mdash; %s</div>"
                 % (VERSION, datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    parts.append("<table>")
    for k, v in (("Host", socket.gethostname()),
                 ("Kernel", platform.release()),
                 ("Access", stats.get("access", "")),
                 ("Host Controllers", stats.get("controllers", "")),
                 ("Root Hubs", stats.get("roothubs", "")),
                 ("Standard Hubs", stats.get("hubs", "")),
                 ("Peripheral Devices", stats.get("peripherals", "")),
                 ("Child Devices", stats.get("child_devices", "")),
                 ("Interfaces", stats.get("interfaces", ""))):
        if v != "" and v is not None:
            parts.append("<tr><td>%s</td><td>%s</td></tr>" % (k, H.escape(str(v))))
    parts.append("</table>")
    parts.append("<h2>Device tree</h2><pre class='tree'>"
                 + "\n".join(tree_lines(roots, "")) + "</pre>")

    def emit(nodes):
        for n in nodes:
            if n.kind == "intf":
                continue
            parts.append("<h2>%s</h2>" % H.escape(n.label()))
            parts.append("<pre>%s</pre>" % H.escape(n.detail(verbosity)))
            emit(n.children)

    emit(roots)
    parts.append("</body></html>")
    return "\n".join(parts)


def build_pdf(text):
    """Minimal dependency-free PDF of the text report (Courier, A4)."""
    lines = []
    for ln in text.replace("\t", "  ").splitlines():
        ln = ln[:95]
        lines.append(ln)
    lines_per_page = 58
    chunks = [lines[i:i + lines_per_page] for i in range(0, len(lines), lines_per_page)] or [[]]

    def esc(s):
        return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")

    # object layout: 1=catalog, 2=pages, 3=font, then per page: page obj + content obj
    objs = []
    cat_id = 1
    pages_id = 2
    font_id = 3
    objs.append(None)   # placeholder 1
    objs.append(None)   # placeholder 2
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    page_objs = []
    content_objs = []
    for ch in chunks:
        page_id = len(objs) + 1
        page_objs.append(page_id)
        objs.append(None)
        cont_id = len(objs) + 1
        ops = ["BT /F1 7.6 Tf 40 800 Td 10.2 TL"] + \
              ["(%s) Tj T*" % esc(ln) for ln in ch] + ["ET"]
        content_objs.append(cont_id)
        objs.append(b" ".join(ops) if False else " ".join(ops).encode("latin-1", "replace"))
    for i, (pid, cid) in enumerate(zip(page_objs, content_objs)):
        objs[pid - 1] = (b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] "
                         b"/Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>"
                         % (pages_id, font_id, cid))
    kids = " ".join("%d 0 R" % p for p in page_objs)
    objs[pages_id - 1] = ("<< /Type /Pages /Kids [%s] /Count %d >>"
                          % (kids, len(page_objs))).encode()
    objs[cat_id - 1] = ("<< /Type /Catalog /Pages %d 0 R >>" % pages_id).encode()

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, o in enumerate(objs, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i
        if o is not None:
            out += o
        out += b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n" % (len(objs) + 1)
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objs) + 1, cat_id, xref)
    return bytes(out)


# ---------------------------------------------------------------------------
# XML report reader (--from-xml / GUI Open)
# ---------------------------------------------------------------------------
def parse_report_xml(path):
    import xml.etree.ElementTree as ET
    root = ET.parse(path).getroot()
    out = ["=" * 68,
           "XML report: %s" % os.path.basename(path),
           "=" * 68]
    for k in ("tool", "version", "host", "kernel", "date", "access",
              "counts"):
        if root.get(k):
            out.append(field(k, root.get(k)))
    stats = {"devices": 0, "controllers": 0, "configurations": 0,
             "endpoints": 0, "ports": 0}
    def walk(el, depth):
        for n in el.findall("node"):
            if n.get("kind") == "device":
                stats["devices"] += 1
            if n.get("kind") == "host":
                stats["controllers"] += 1
            out.append("  " * depth + "• " + (n.get("label") or n.get("sysfs") or "?") +
                       (" [REMOVED]" if n.get("ghost") else "") +
                       (" [%s]" % n.get("usb_id") if n.get("usb_id") else ""))
            d = n.find("device_descriptor")
            if d is not None:
                out.append("  " * (depth + 1) + "bcdUSB %s, class %s, VID:PID %s:%s, rev %s"
                           % (d.get("bcdUSB"), d.get("class"), d.get("idVendor"),
                              d.get("idProduct"), d.get("bcdDevice")))
            for cfg in n.findall("configuration"):
                stats["configurations"] += 1
                eps = cfg.findall("endpoint")
                stats["endpoints"] += len(eps)
                out.append("  " * (depth + 1) + "Configuration %s: %s interfaces, %d endpoints, "
                           "max power %s mA%s" % (cfg.get("value"), cfg.get("bNumInterfaces"),
                                                  len(eps), cfg.get("maxPower_mA"),
                                                  " (kernel-cache)" if cfg.get("source") == "kernel-cache" else ""))
                for e in eps:
                    out.append("  " * (depth + 2) + "EP %s %s %s, maxPacket %s, interval %s"
                               % (e.get("number"), e.get("direction"), e.get("transfer"),
                                  e.get("maxPacket"), e.get("interval")))
            for ps in n.findall("port_status"):
                stats["ports"] += 1
                out.append("  " * (depth + 1) + "Port %s: %s" % (ps.get("port"), ps.get("decoded")))
            for s in n.findall("strings/string"):
                out.append("  " * (depth + 1) + "string[%s]: %s" % (s.get("index"), s.get("value")))
            walk(n, depth + 1)
    walk(root, 0)
    out.append("")
    out.append(field("Totals", "%d devices, %d controllers, %d configurations, "
                     "%d endpoints, %d hub ports"
                     % (stats["devices"], stats["controllers"], stats["configurations"],
                        stats["endpoints"], stats["ports"])))
    return "\n".join(out)
