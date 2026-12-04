#!/usr/bin/env python3
"""parity_debug.py — dump every input that feeds the USBTreeView-style
status-bar counts, so a machine whose tally disagrees with USBTreeView can
be diffed exactly. Run:  python tools/parity_debug.py   (writes
parity_debug.txt next to it too). Paste/return that file."""
import ctypes
import ctypes.wintypes as wt
import struct
import sys

import winusb

BS = chr(92)
setupapi = ctypes.windll.setupapi
cfgmgr32 = ctypes.windll.cfgmgr32
out_lines = []


def P(s):
    print(s)
    out_lines.append(s)


def class_members(guid, flags):
    setupapi.SetupDiGetClassDevsW.restype = wt.HANDLE
    setupapi.SetupDiEnumDeviceInfo.restype = wt.BOOL
    setupapi.SetupDiEnumDeviceInfo.argtypes = [
        wt.HANDLE, wt.DWORD, ctypes.POINTER(winusb.SP_DEVINFO_DATA_USB)]
    cfgmgr32.CM_Get_Device_IDW.restype = wt.DWORD
    cfgmgr32.CM_Get_Device_IDW.argtypes = [wt.DWORD, wt.LPWSTR, wt.DWORD,
                                           wt.DWORD]
    res = []
    h = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, flags)
    if not h or h == ctypes.c_void_p(-1).value:
        return res
    try:
        i = 0
        while True:
            d = winusb.SP_DEVINFO_DATA_USB()
            d.cbSize = 32 if struct.calcsize("P") == 8 else ctypes.sizeof(d)
            if not setupapi.SetupDiEnumDeviceInfo(h, i, ctypes.byref(d)):
                break
            i += 1
            buf = ctypes.create_unicode_buffer(512)
            if cfgmgr32.CM_Get_Device_IDW(d.DevInst, buf, 512, 0) == 0:
                res.append((buf.value.upper(), d.DevInst))
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(h)
    return res


def hwids(devinst):
    cfgmgr32.CM_Get_DevNode_PropertyW.restype = wt.DWORD
    KEY_DEVICE_HARDWARE_IDS = (
        0xa45c254e, 0xdf1c, 0x4ffc,
        (0xa0, 0x8e, 0x46, 0x0d, 0x7e, 0x4e, 0xa9, 0x23), 0x2)

    class PK(bytes):
        pass
    # DEVPKEY_Device_HardwareIds guid/formatted id as a GUID+DWORD pair
    class DEVPROPKEY(ctypes.Structure):
        _fields_ = [("fmtid", winusb.GUID), ("pid", wt.DWORD)]
    k = DEVPROPKEY()
    g = k.fmtid
    g.Data1, g.Data2, g.Data3 = KEY_DEVICE_HARDWARE_IDS[:3]
    g.Data4 = type(g.Data4)(*KEY_DEVICE_HARDWARE_IDS[3])
    k.pid = KEY_DEVICE_HARDWARE_IDS[4]
    buf = ctypes.create_unicode_buffer(4096)
    sz = wt.DWORD(4096)
    typ = wt.DWORD(0)
    cfgmgr32.CM_Get_DevNode_PropertyW.argtypes = [
        wt.DWORD, ctypes.POINTER(DEVPROPKEY), ctypes.POINTER(wt.DWORD),
        wt.LPWSTR, ctypes.POINTER(wt.DWORD), wt.DWORD]
    if cfgmgr32.CM_Get_DevNode_PropertyW(devinst, ctypes.byref(k),
                                         ctypes.byref(typ), buf,
                                         ctypes.byref(sz), 0) != 0:
        return []
    return [z for z in buf.value.split("\0") if z]


def devnode_tree():
    """full present devnode tree: dict inst_upper -> depth, plus children map"""
    dn_root = wt.DWORD(0)
    cfgmgr32.CM_Locate_DevNodeW.restype = wt.DWORD
    cfgmgr32.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wt.DWORD),
                                            wt.LPCWSTR, wt.DWORD]
    if cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(dn_root), None, 0) != 0:
        P("!! cannot locate root devnode")
        return {}, {}
    depth = {}
    kidsmap = {}

    def walk(di, d):
        buf = ctypes.create_unicode_buffer(512)
        if cfgmgr32.CM_Get_Device_IDW(di, buf, 512, 0) != 0:
            return
        inst = buf.value.upper()
        depth[inst] = d
        kidsmap.setdefault(inst, [])
        child = wt.DWORD(0)
        cfgmgr32.CM_Get_Child.restype = wt.DWORD
        cfgmgr32.CM_Get_Child.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD,
                                          wt.DWORD]
        cfgmgr32.CM_Get_Sibling.restype = wt.DWORD
        cfgmgr32.CM_Get_Sibling.argtypes = [ctypes.POINTER(wt.DWORD),
                                            wt.DWORD, wt.DWORD]
        if cfgmgr32.CM_Get_Child(ctypes.byref(child), di, 0) != 0:
            return
        while True:
            kidsmap[inst].append(child.value)
            walk(child.value, d + 1)
            nxt = wt.DWORD(0)
            if cfgmgr32.CM_Get_Sibling(ctypes.byref(nxt), child, 0) != 0:
                break
            child = nxt

    walk(dn_root.value, 0)
    return depth, kidsmap


def main():
    P("== class GUIDs carrying USB ==")
    for g in winusb.usb_class_guids():
        P("  %.8X-%.4X-%.4X-%s" % (
            g.Data1, g.Data2, g.Data3,
            "-".join("%02X" % b for b in bytes(g.Data4))))

    present, stale = {}, {}
    for g in winusb.usb_class_guids():
        for inst, di in class_members(g, winusb.DIGCF_PRESENT):
            present[inst] = di
        # flags=0 with a GUID = every installed member of that class,
        # present + stale (DIGCF_ALLCLASSES would ignore the GUID)
        for inst, di in class_members(g, 0):
            stale[inst] = di
    stale_only = sorted(set(stale) - set(present))

    P("")
    P("== USB-class members PRESENT (%d) ==" % len(present))
    for k in sorted(present):
        P("  " + k)
    P("== USB-class members NOT PRESENT/stale (%d) ==" % len(stale_only))
    for k in stale_only:
        P("  " + k)

    # PCI-class members with USB programming interface not in USB class
    P("")
    P("== PCI devnodes w/ CC_0Cxx HWIDs NOT in USB class ==")
    PCI_GUID = winusb.GUID(0x4D36E97D, 0xE325, 0x11CE,
                           (0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18))
    extra = []
    for inst, di in class_members(PCI_GUID, winusb.DIGCF_PRESENT):
        if inst in present:
            continue
        ids = hwids(di)
        if any("CC_0C" in i.upper() for i in ids):
            extra.append(inst)
            P("  " + inst + "   hwids: " + " | ".join(ids[:3]))
    if not extra:
        P("  (none found via CC_ tokens in hardware IDs)")

    depth, kidsmap = devnode_tree()
    inst_by_di = {}
    # rebuild instance->di using present map + locate for di of kidsmap ids
    P("")
    P("== present devnode tree: total nodes %d ==" % len(depth))

    def di_of(iu):
        dn = wt.DWORD(0)
        if cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(dn), iu, 0) != 0:
            return None
        return dn.value

    P("")
    P("== devnodes in subtree (excl. self) under each class member ==")
    total_sub = set()
    for k in sorted(present):
        di = di_of(k)
        if di is None:
            P("  LOCATE-FAIL " + k)
            continue
        seen = set()
        stack = [di]
        cd = wt.DWORD(0)
        while stack:
            cur = stack.pop()
            if cfgmgr32.CM_Get_Child(ctypes.byref(cd), cur, 0) == 0:
                ch = cd.value
                while True:
                    buf = ctypes.create_unicode_buffer(512)
                    if cfgmgr32.CM_Get_Device_IDW(ch, buf, 512, 0) == 0:
                        iu = buf.value.upper()
                        if iu not in seen:
                            seen.add(iu)
                            stack.append(ch)
                    nxt = wt.DWORD(0)
                    if cfgmgr32.CM_Get_Sibling(ctypes.byref(nxt), ch, 0) != 0:
                        break
                    ch = nxt.value
        total_sub |= seen
        P("  %-70s subtree=%d" % (k, len(seen)))
    P("UNION of subtrees under PRESENT class members: %d" % len(total_sub))
    pci_pres = [k for k in present if k.startswith("PCI" + BS)]
    P("PCI members present: %d" % len(pci_pres))
    with open("parity_debug.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(out_lines) + "\n")
    print("wrote parity_debug.txt")


if __name__ == "__main__":
    main()
