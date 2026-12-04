"""Windows USB backend for openusbtreeview.

Enumerates the USB tree the same way Microsoft's USBView does:
  SetupAPI host-controller interfaces -> IOCTL_USB_GET_ROOT_HUB_NAME ->
  per-port IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX ->
  IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION for raw descriptors ->
  recurse into child hubs.

Pure ctypes (kernel32 + setupapi + winreg), so the identical file runs on
Windows x64 and Windows ARM64. Raw descriptor access needs elevation
(admin) - without it we still build the tree from node info, just no
descriptors (mirrors the Linux "limited (sysfs only)" mode).
"""

import ctypes
import ctypes.wintypes as wt
import os
import struct
import sys
import winreg

IS_WIN = sys.platform.startswith("win")

kernel32 = ctypes.windll.kernel32
setupapi = ctypes.windll.setupapi
shlwapi = ctypes.windll.shlwapi
shell32 = ctypes.windll.shell32


def is_admin():
    """True when this process is elevated (Administrator)."""
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated(argv=None):
    """Restart this process with the ShellExecute 'runas' verb (UAC prompt),
    like USBTreeView's \"Restart 'As Administrator'\". Returns True on
    success - the caller should exit; False if the user declined the
    consent prompt or the shell refused."""
    import subprocess
    argv = list(sys.argv if argv is None else argv)
    if argv:
        argv[0] = os.path.abspath(argv[0])
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    h = shell32.ShellExecuteW(None, "runas", sys.executable,
                              subprocess.list2cmdline(argv), None, 1)
    return (h or 0) > 32

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_EXISTING = 3
INVALID_HANDLE = ctypes.c_void_p(-1).value


def _ctl(dev, func, method, access):
    return (dev << 16) | (method << 14) | (func << 2) | access


USB_FUNCTION = 0x00000022
# function codes from usbiodef.h (usbioctl.h) -- HCD_* go to the host
# controller interface, USB_GET_NODE_* go to the hub device.
# All of these are FILE_ANY_ACCESS (access=0); a wrong access nibble makes
# DeviceIoControl fail with ERROR_INVALID_FUNCTION (2).
IOCTL_GET_HCD_DRIVERKEY_NAME = _ctl(USB_FUNCTION, 265, 0, 0)
IOCTL_GET_NODE_INFORMATION = _ctl(USB_FUNCTION, 258, 0, 0)
IOCTL_GET_NODE_CONNECTION_INFORMATION = _ctl(USB_FUNCTION, 259, 0, 0)
IOCTL_GET_DESCRIPTOR_FROM_NODE_CONNECTION = _ctl(USB_FUNCTION, 260, 0, 0)
IOCTL_GET_NODE_CONNECTION_NAME = _ctl(USB_FUNCTION, 261, 0, 0)
IOCTL_GET_NODE_CONNECTION_DRIVERKEY_NAME = _ctl(USB_FUNCTION, 264, 0, 0)
IOCTL_GET_ROOT_HUB_NAME = _ctl(USB_FUNCTION, 258, 0, 0)
IOCTL_GET_NODE_CONNECTION_ATTRIBUTES = _ctl(USB_FUNCTION, 272, 0, 0)
IOCTL_GET_NODE_CONNECTION_INFORMATION_EX = _ctl(USB_FUNCTION, 274, 0, 0)

# storage IOCTLs (drive-letter equivalent)
IOCTL_STORAGE_GET_DEVICE_NUMBER = _ctl(0x0000002D, 0x0420, 0, 0)
IOCTL_STORAGE_QUERY_PROPERTY = _ctl(0x0000002D, 0x0500, 0, 0)

# ---------------------------------------------------------------- GUIDs
class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD),
                ("Data3", wt.WORD), ("Data4", ctypes.c_ubyte * 8)]


GUID_DEVINTERFACE_USB_HOST_CONTROLLER = GUID(
    0x3ABF6F2D, 0x71C4, 0x462A,
    (0x8A, 0x92, 0x1E, 0x68, 0x61, 0xE6, 0xAF, 0x27))

# x64/ARM64 Windows requires cbSize 32 for SP_DEVINFO_DATA even though
# a naive ctypes layout computes 28; wrong size -> ERROR_INVALID_USER_BUFFER
# and every enumeration silently returns nothing.
_DEVINFO_CBSIZE = 32 if struct.calcsize("P") == 8 else 28

DIGCF_PRESENT = 0x2
DIGCF_ALLCLASSES = 0x4
DIGCF_DEVICEINTERFACE = 0x10

DIF_PROPERTYCHANGE = 0x12
DICS_START = 0
DICS_STOP = 2
PICS_ALL = 1


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("InterfaceClassGuid", GUID),
                ("Flags", wt.DWORD), ("Reserved", ctypes.POINTER(ctypes.c_ulong))]


class SP_DEVICE_INTERFACE_DETAIL_DATA_W(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("DevicePath", ctypes.c_wchar * 1)]


class SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("ClassGuid", GUID),
                ("DevInst", wt.DWORD), ("Reserved", wt.DWORD)]


class SP_PROPCHANGE_PARAMS(ctypes.Structure):
    _fields_ = [("ClassInstallHeader", ctypes.c_int * 2),  # InstallFunction+cbSize
                ("StateChange", wt.DWORD),
                ("Scope", wt.DWORD),
                ("HwProfile", wt.DWORD)]


# x64/ARM64: declare handle-taking/returning prototypes or ctypes truncates
# handles to 32-bit ints and every handle test/IOCTL silently fails.
kernel32.CreateFileW.restype = wt.HANDLE
kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                                 wt.DWORD, wt.DWORD, wt.HANDLE]
kernel32.CloseHandle.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.DeviceIoControl.restype = wt.BOOL
kernel32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                     ctypes.c_void_p, wt.DWORD,
                                     ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
setupapi.SetupDiGetClassDevsW.restype = wt.HANDLE
setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wt.LPCWSTR,
                                          ctypes.c_void_p, wt.DWORD]
setupapi.SetupDiEnumDeviceInterfaces.restype = wt.BOOL
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
    wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(GUID), wt.DWORD,
    ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]
setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wt.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
    wt.HANDLE, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p,
    wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
setupapi.SetupDiDestroyDeviceInfoList.restype = wt.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [wt.HANDLE]
setupapi.SetupDiEnumDeviceInfo.restype = wt.BOOL
setupapi.SetupDiEnumDeviceInfo.argtypes = [wt.HANDLE, wt.DWORD,
                                           ctypes.POINTER(SP_DEVINFO_DATA)]
setupapi.SetupDiSetClassInstallParamsW.restype = wt.BOOL
setupapi.SetupDiSetClassInstallParamsW.argtypes = [wt.HANDLE,
    ctypes.POINTER(SP_DEVINFO_DATA), ctypes.c_void_p, wt.DWORD]
setupapi.SetupDiCallClassInstaller.restype = wt.BOOL
setupapi.SetupDiCallClassInstaller.argtypes = [wt.DWORD, wt.HANDLE,
                                               ctypes.POINTER(SP_DEVINFO_DATA)]


# ---------------------------------------------------------------- helpers
def open_dev(path):
    h = kernel32.CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, None,
                             OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE or h == (INVALID_HANDLE & 0xFFFFFFFF):
        # CreateFileW returns 0xFFFFFFFF for failure on 32-bit-truncated handles
        return None
    return ctypes.c_void_p(h)


def close_dev(h):
    try:
        kernel32.CloseHandle(h)
    except Exception:
        pass


def _dio(h, ioctl, in_bytes, out_size):
    """DeviceIoControl with raw buffers. Returns output bytes or None."""
    out = ctypes.create_string_buffer(max(out_size, 4))
    got = wt.DWORD(0)
    inb = ctypes.create_string_buffer(in_bytes, len(in_bytes)) if in_bytes else None
    ok = kernel32.DeviceIoControl(
        h, wt.DWORD(ioctl), inb, len(in_bytes) if in_bytes else 0,
        out, len(out), ctypes.byref(got), None)
    if not ok:
        return None
    return out.raw[:got.value]


def _utf16(buf, off, nbytes):
    if nbytes < 2:
        return ""
    try:
        s = buf[off:off + nbytes].decode("utf-16-le", "replace")
        return s.split("\x00")[0]
    except Exception:
        return ""


# ---------------------------------------------------------------- setupapi
def host_controller_interfaces():
    """Return [(interface_path, instance_id)] for every present USB HCD."""
    return _interface_paths(GUID_DEVINTERFACE_USB_HOST_CONTROLLER)


def hub_interfaces():
    """Return [(interface_path, instance_id)] for every present USB hub
    (root hubs and external hubs). This is the interface class the hub
    drivers (usbhub/usbccgp) actually service hub IOCTLs on."""
    g = GUID(0xF18A0E88, 0xC30C, 0x11D0,
             (0x88, 0x15, 0x00, 0xA0, 0xC9, 0x06, 0xBE, 0xD8))
    return _interface_paths(g)


def _interface_paths(g):
    out = []
    hset = setupapi.SetupDiGetClassDevsW(ctypes.byref(g), None, None,
                                         DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if hset == ctypes.c_void_p(-1).value or hset is None or hset == 0:
        return out
    try:
        idx = 0
        while True:
            ifd = SP_DEVICE_INTERFACE_DATA()
            ifd.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
            if not setupapi.SetupDiEnumDeviceInterfaces(hset, None, ctypes.byref(g),
                                                        idx, ctypes.byref(ifd)):
                break
            idx += 1
            need = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(hset, ctypes.byref(ifd),
                                                      None, 0, ctypes.byref(need), None)
            if need.value <= 0:
                continue
            buf = ctypes.create_string_buffer(need.value)
            ddd = ctypes.cast(buf, ctypes.POINTER(SP_DEVICE_INTERFACE_DETAIL_DATA_W))
            # x64: cbSize MUST be 8 (pointer-aligned size of the WCHAR[1] header)
            ddd[0].cbSize = 8 if struct.calcsize("P") == 8 else 4
            if not setupapi.SetupDiGetDeviceInterfaceDetailW(
                    hset, ctypes.byref(ifd), buf, need.value, None, None):
                continue
            # ctypes truncates c_wchar*1 field access; decode from raw buffer
            off = getattr(SP_DEVICE_INTERFACE_DETAIL_DATA_W, "DevicePath").offset
            path = buf.raw[off:].decode("utf-16-le", "ignore").split("\x00")[0]
            inst = path_from_instance(path)
            out.append((path, inst))
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hset)
    return out


def path_from_instance(iface_path):
    r"""\\?\PCI#VEN_..&DEV_..#3&..&0&18#{guid}  ->  PCI\\VEN_..&DEV_..\\3&..&0&18"""
    try:
        s = iface_path
        if s.startswith("\\\\?\\"):
            s = s[4:]
        if s.endswith("}"):
            s = s.rsplit("#", 1)[0]
        return s.replace("#", "\\")
    except Exception:
        return ""


# ---------------------------------------------------------------- devnodes
# USB device *class* GUID (not the hub interface GUID): {36FC9E60-C465-11CF-B06A-0500488EFC81}
GUID_USB_CLASS = GUID(0x36FC9E60, 0xC465, 0x11CF,
                      (0xB0, 0x6A, 0x05, 0x00, 0x48, 0x8E, 0xFC, 0x81))


def _guid_eq(a, b):
    return (a.Data1, a.Data2, a.Data3, bytes(a.Data4)) == \
           (b.Data1, b.Data2, b.Data3, bytes(b.Data4))


def usb_class_guids():
    """GUIDs that actually carry the USB device setup *class* on this box.

    The Control\\Class store is authoritative: some machines carry a
    non-standard GUID for the USB class (seen in the field: class store key
    {36fc9e60-c465-11cf-8056-444553540000} with Class=USB), and a hardcoded
    GUID_DEVCLASS_USB SetupDi query then silently returns zero members.
    Returns the standard GUID plus every store GUID whose Class value is
    'USB'."""
    import re as _re
    guids = [GUID_USB_CLASS]
    pat = _re.compile(r"^\{([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}"
                      r"-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}$")
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\Class") as base:
            i = 0
            while True:
                try:
                    kn = winreg.EnumKey(base, i)
                except OSError:
                    break
                i += 1
                m = pat.match(kn)
                if not m:
                    continue
                try:
                    with winreg.OpenKey(base, kn) as k:
                        cls, _ = winreg.QueryValueEx(k, "Class")
                except OSError:
                    continue
                if (cls or "").upper() != "USB":
                    continue
                h = m.group(1).replace("-", "")
                g = GUID(int(h[0:8], 16), int(h[8:12], 16), int(h[12:16], 16),
                         tuple(int(h[16 + j * 2:18 + j * 2], 16)
                               for j in range(8)))
                if not any(_guid_eq(g, x) for x in guids):
                    guids.append(g)
    except OSError:
        pass
    return guids

cfgmgr32 = ctypes.windll.cfgmgr32


class SP_DEVINFO_DATA_USB(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("ClassGuid", GUID),
                ("DevInst", wt.DWORD), ("Reserved", wt.DWORD)]


def usb_devnodes(present_only=True):
    """dict UPPER(instance_id) -> DevInst for USB-class devnodes.

    Queries every GUID the class store says is the USB class (see
    usb_class_guids) so machines with a non-standard class GUID still
    enumerate. present_only=False includes installed-but-not-present
    (stale) members, which USBTreeView also shows and counts."""
    out = {}
    flags = DIGCF_PRESENT if present_only else 0
    setupapi.SetupDiGetClassDevsW.restype = wt.HANDLE
    setupapi.SetupDiEnumDeviceInfo.restype = wt.BOOL
    setupapi.SetupDiEnumDeviceInfo.argtypes = [
        wt.HANDLE, wt.DWORD, ctypes.POINTER(SP_DEVINFO_DATA_USB)]
    cfgmgr32.CM_Get_Device_IDW.restype = wt.DWORD
    cfgmgr32.CM_Get_Device_IDW.argtypes = [wt.DWORD, wt.LPWSTR, wt.DWORD,
                                           wt.DWORD]
    for guid in usb_class_guids():
        hset = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None,
                                             None, flags)
        if not hset or hset == ctypes.c_void_p(-1).value:
            continue
        try:
            i = 0
            while True:
                d = SP_DEVINFO_DATA_USB()
                # x64 must use the *pointer-aligned* struct size (32), not
                # ctypes.sizeof -- SetupAPI validates against 32 there too.
                d.cbSize = 32 if struct.calcsize("P") == 8 else ctypes.sizeof(d)
                if not setupapi.SetupDiEnumDeviceInfo(hset, i,
                                                      ctypes.byref(d)):
                    break
                i += 1
                buf = ctypes.create_unicode_buffer(512)
                if cfgmgr32.CM_Get_Device_IDW(d.DevInst, buf, 512, 0) == 0:
                    out[buf.value.upper()] = d.DevInst
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(hset)
    return out


SPDRP_DRIVER = 3


def driverkey_map():
    """class-install driver key (UPPER) -> PnP instance id (UPPER).

    GET_NODE_CONNECTION_DRIVERKEY_NAME returns a class-install key path
    (``{class-guid}\\NNNN``, relative), not the device instance. Map it back
    by walking the registry directly: every subkey pair under
    ``Enum\\USB\\<class>\\<instance>`` is a USB instance, and its ``Driver``
    value names the class key. Indexed by full path and by the tail after
    ``Control\\Class\\`` so the relative driver key matches too.
    (SetupAPI SPDRP_DRIVER returns ERROR_INVALID_DATA and CM_Get_Device_
    IDListW is not exported on all builds - avoid both.)
    """
    out = {}
    root = _reg_open(_ENUM + "\\USB")
    if not root:
        return out
    try:
        ci = 0
        while True:
            try:
                cls = winreg.EnumKey(root, ci)
            except OSError:
                break
            ci += 1
            ck = _reg_open(_ENUM + "\\USB\\" + cls)
            if not ck:
                continue
            try:
                ii = 0
                while True:
                    try:
                        sub = winreg.EnumKey(ck, ii)
                    except OSError:
                        break
                    ii += 1
                    inst = cls + "\\" + sub
                    full = ("USB\\" + inst).upper()
                    k = _reg_open(_ENUM + "\\USB\\" + inst)
                    if not k:
                        continue
                    try:
                        drv = winreg.QueryValueEx(k, "Driver")[0]
                    except OSError:
                        drv = ""
                    winreg.CloseKey(k)
                    drv = drv.upper()
                    if not drv:
                        continue
                    out[drv] = full
                    j = drv.find("CONTROL\\CLASS\\")
                    if j >= 0:
                        out[drv[j + 14:]] = full
            finally:
                winreg.CloseKey(ck)
    finally:
        winreg.CloseKey(root)
    return out


def parent_instance(devinst_map, instance_id):
    """Walk one level up the PnP device tree via CM_Get_Parent.
    Returns the parent's UPPER instance id, or ''."""
    cfgmgr32.CM_Locate_DevNodeW.restype = wt.DWORD
    cfgmgr32.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wt.DWORD),
                                            wt.LPWSTR, wt.DWORD]
    dev = wt.DWORD(0)
    buf = ctypes.create_unicode_buffer(instance_id)
    if cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(dev), buf, 0) != 0:
        # fall back to the class-set map if the direct locate fails
        d = devinst_map.get(instance_id.upper())
        if d is None:
            return ""
        dev.value = d
    cfgmgr32.CM_Get_Parent.restype = wt.DWORD
    cfgmgr32.CM_Get_Parent.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD,
                                       wt.DWORD]
    par = wt.DWORD(0)
    if cfgmgr32.CM_Get_Parent(ctypes.byref(par), dev, 0) != 0:
        return ""
    buf = ctypes.create_unicode_buffer(512)
    if cfgmgr32.CM_Get_Device_IDW(par.value, buf, 512, 0) != 0:
        return ""
    return buf.value.upper()


def child_devnodes(instance_id):
    """Immediate PnP child devnodes of an instance id (CfgMgr32
    CM_Get_Child/CM_Get_Sibling - the same devnode walk USBTreeView's
    status bar counts use). The registry DEVPKEY parent property is
    stored as a binary blob and cannot back this reliably."""
    cfgmgr32.CM_Locate_DevNodeW.restype = wt.DWORD
    cfgmgr32.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wt.DWORD),
                                            wt.LPWSTR, wt.DWORD]
    dev = wt.DWORD(0)
    buf = ctypes.create_unicode_buffer(instance_id)
    if cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(dev), buf, 0) != 0:
        return []
    cfgmgr32.CM_Get_Child.restype = wt.DWORD
    cfgmgr32.CM_Get_Child.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD,
                                      wt.DWORD]
    cfgmgr32.CM_Get_Sibling.restype = wt.DWORD
    cfgmgr32.CM_Get_Sibling.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD,
                                        wt.DWORD]
    cfgmgr32.CM_Get_Device_IDW.restype = wt.DWORD
    cfgmgr32.CM_Get_Device_IDW.argtypes = [wt.DWORD, wt.LPWSTR, wt.DWORD,
                                           wt.DWORD]
    out = []
    kid = wt.DWORD(0)
    if cfgmgr32.CM_Get_Child(ctypes.byref(kid), dev, 0) != 0:
        return out
    while True:
        ib = ctypes.create_unicode_buffer(512)
        if cfgmgr32.CM_Get_Device_IDW(kid.value, ib, 512, 0) == 0:
            out.append(ib.value)
        nxt = wt.DWORD(0)
        if cfgmgr32.CM_Get_Sibling(ctypes.byref(nxt), kid, 0) != 0:
            break
        kid = nxt
    return out


# ---------------------------------------------------------------- registry extras
_ENUM = r"SYSTEM\CurrentControlSet\Enum"
DEVPKEY_PARENT = "{ddf9ac66-101f-4266-9594-7d758402422a}"
DEVPKEY_CONTAINER = "{83daa8c6-7a12-4a96-805b-44f8f1f58073}"


def _reg_open(path):
    try:
        return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
    except OSError:
        return None


def reg_str(key, name):
    try:
        v, _ = winreg.QueryValueEx(key, name)
        if isinstance(v, str):
            return v
    except OSError:
        pass
    return None


def resolve_indirect(s):
    """Resolve '@file.dll,-123' MUI strings to real text."""
    if not s or not s.startswith("@"):
        return s
    try:
        buf = ctypes.create_unicode_buffer(512)
        if shlwapi.PSHLoadIndirectString(s, buf, 512, None) == 0:
            return buf.value
    except Exception:
        pass
    # INF indirect strings ("@usbport.inf,%pci\ven_...devicedesc%;Intel(R)
    # ICH9 ..."): PSHLoadIndirectString can't expand the %token%, but the
    # human-readable fallback always follows the first ';'.
    if ";" in s:
        tail = s.split(";", 1)[1].strip()
        if tail:
            return tail
    return s


def enum_info(driverkey):
    """Registry info for a device instance (driverkey == Enum subkey path)."""
    info = {}
    k = _reg_open(_ENUM + "\\" + driverkey)
    if k is None:
        return info
    try:
        desc = reg_str(k, "DeviceDesc")
        fn = reg_str(k, "FriendlyName")
        info["desc"] = resolve_indirect(fn) or resolve_indirect(desc)
        info["rawdesc"] = resolve_indirect(desc)
        info["service"] = reg_str(k, "Service")
        info["classguid"] = reg_str(k, "ClassGUID")
        # Properties subkey -> Container ID + parent
        try:
            pk = winreg.OpenKey(k, "Properties")
            try:
                i = 0
                while True:
                    try:
                        nm, data, _ = winreg.EnumValue(pk, i)
                    except OSError:
                        break
                    i += 1
                    ln = nm.lower()
                    if ln == DEVPKEY_CONTAINER.lower() and isinstance(data, (bytes, bytearray)) \
                            and len(data) >= 20:
                        raw = bytes(data[4:20])
                        info["container"] = (
                            "%08X-%04X-%04X-%s-%s" % (
                                int.from_bytes(raw[0:4], "little"),
                                int.from_bytes(raw[4:6], "little"),
                                int.from_bytes(raw[6:8], "little"),
                                raw[8:10].hex().upper(), raw[10:16].hex().upper()))
                    elif ln == DEVPKEY_PARENT.lower() and isinstance(data, str):
                        info["parent"] = data
            finally:
                winreg.CloseKey(pk)
        except OSError:
            pass
    finally:
        winreg.CloseKey(k)
    return info


def enum_children(parent_instance):
    """Scan Enum for devices whose DEVPKEY_Device_Parent == parent_instance."""
    kids = []
    top = _reg_open(_ENUM)
    if top is None:
        return kids
    try:
        ci = 0
        while True:
            try:
                cls = winreg.EnumKey(top, ci)
            except OSError:
                break
            ci += 1
            if cls in ("_NewlyCreated", "USB"):
                # scanning the USB class itself is pointless noise, but its
                # children (USBSTOR etc.) live in sibling classes - keep USB skip
                if cls == "USB":
                    continue
            try:
                ck = winreg.OpenKey(top, cls)
            except OSError:
                continue
            try:
                hi = 0
                while True:
                    try:
                        hwd = winreg.EnumKey(ck, hi)
                    except OSError:
                        break
                    hi += 1
                    try:
                        hk = winreg.OpenKey(ck, hwd)
                    except OSError:
                        continue
                    try:
                        ii = 0
                        while True:
                            try:
                                inst = winreg.EnumKey(hk, ii)
                            except OSError:
                                break
                            ii += 1
                            try:
                                info = enum_info(cls + "\\" + hwd + "\\" + inst)
                            except Exception:
                                continue
                            if info.get("parent", "").upper() == parent_instance.upper():
                                kids.append((cls + "\\" + hwd + "\\" + inst, info))
                    finally:
                        winreg.CloseKey(hk)
            finally:
                winreg.CloseKey(ck)
    finally:
        winreg.CloseKey(top)
    return kids


def serial_comm_map():
    """COM port map (drive-letter/COM-port Windows equivalent)."""
    out = {}
    k = _reg_open(r"HARDWARE\DEVICEMAP\SERIALCOMM")
    if k is None:
        return out
    try:
        i = 0
        while True:
            try:
                nm, v, _ = winreg.EnumValue(k, i)
            except OSError:
                break
            i += 1
            if isinstance(v, str):
                out[v] = nm
    finally:
        winreg.CloseKey(k)
    return out


# ---------------------------------------------------------------- drive letters
def drive_map():
    r"""Physical drives on a USB bus -> {drive letters}. Matched to devices by
    the Enum\USBSTOR parent instance when available."""
    result = {}   # parent_instance (upper) -> set("E:", ...)
    letters = []
    buf = ctypes.create_unicode_buffer(256)
    n = kernel32.GetLogicalDriveStringsW(256, buf)
    if n:
        letters = [d for d in buf.value.split("\x00") if d]
    for d in letters:
        letter = d.rstrip("\\")
        try:
            h = open_dev(letter + "\\")
            if not h:
                continue
            try:
                r = _dio(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, b"", 12)
                if not r or len(r) < 12:
                    continue
                disk_no = int.from_bytes(r[4:8], "little")
            finally:
                close_dev(h)
            # is that disk on a USB bus?
            hh = open_dev("\\\\.\\PhysicalDrive%d" % disk_no)
            if not hh:
                continue
            try:
                q = struct.pack("<III", 0, 0, 0)  # DeviceProperty, Queries, rd/wr
                r = _dio(hh, IOCTL_STORAGE_QUERY_PROPERTY, q, 256)
                if not r or len(r) < 144:
                    continue
                bus = int.from_bytes(r[140:144], "little")
                if bus != 7:   # BusTypeUsb
                    continue
                vendor = r[12:20].decode("ascii", "replace").strip()
                product = r[20:36].decode("ascii", "replace").strip()
            finally:
                close_dev(hh)
            # USBSTOR instance whose product matches, then its parent
            top = _reg_open(_ENUM + "\\USBSTOR")
            if top is None:
                continue
            try:
                i = 0
                while True:
                    try:
                        inst = winreg.EnumKey(top, i)
                    except OSError:
                        break
                    i += 1
                    tok = "PROD_" + product.replace(" ", "_").replace("&", "_")
                    if tok.upper() not in inst.upper():
                        continue
                    info = enum_info("USBSTOR\\" + inst)
                    p = info.get("parent")
                    if p:
                        result.setdefault(p.upper(), set()).add(letter + ":")
            finally:
                winreg.CloseKey(top)
        except Exception:
            continue
    return result


def sym_to_instance(sym):
    r"""\\.\USB#ROOT_HUB30#5&...&0#{guid} -> USB\ROOT_HUB30\5&...&0"""
    s = sym or ""
    if s.startswith("\\\\.\\"):
        s = s[4:]
    if s.endswith("}"):
        s = s.rsplit("#", 1)[0]
    return s.replace("#", "\\")


def children_map():
    """One pass over HKLM Enum: dict upper(parent_instance) ->
    [(instance, {"desc":..., "service":...})]. Backs the PnP child-device and
    COM-port integration (Windows equivalent of sysfs child devices)."""
    out = {}
    top = _reg_open(_ENUM)
    if top is None:
        return out
    try:
        ci = 0
        while True:
            try:
                cls = winreg.EnumKey(top, ci)
            except OSError:
                break
            ci += 1
            if cls == "_NewlyCreated":
                continue
            try:
                ck = winreg.OpenKey(top, cls)
            except OSError:
                continue
            try:
                hi = 0
                while True:
                    try:
                        hwd = winreg.EnumKey(ck, hi)
                    except OSError:
                        break
                    hi += 1
                    try:
                        hk = winreg.OpenKey(ck, hwd)
                    except OSError:
                        continue
                    try:
                        ii = 0
                        while True:
                            try:
                                inst = winreg.EnumKey(hk, ii)
                            except OSError:
                                break
                            ii += 1
                            full = cls + "\\" + hwd + "\\" + inst
                            k = _reg_open(_ENUM + "\\" + full)
                            if k is None:
                                continue
                            try:
                                parent = None
                                try:
                                    pk = winreg.OpenKey(k, "Properties")
                                    try:
                                        j, pj = 0, None
                                        while True:
                                            try:
                                                nm, data, _ = winreg.EnumValue(pk, j)
                                            except OSError:
                                                break
                                            j += 1
                                            if nm.lower() == DEVPKEY_PARENT.lower() \
                                                    and isinstance(data, str):
                                                parent = data
                                                break
                                    finally:
                                        winreg.CloseKey(pk)
                                except OSError:
                                    pass
                                if not parent:
                                    continue
                                desc = (reg_str(k, "FriendlyName")
                                        or reg_str(k, "DeviceDesc"))
                                info = {"desc": resolve_indirect(desc),
                                        "class": cls}
                                out.setdefault(parent.upper(), []).append(
                                    (full, info))
                            finally:
                                winreg.CloseKey(k)
                    finally:
                        winreg.CloseKey(hk)
            finally:
                winreg.CloseKey(ck)
    finally:
        winreg.CloseKey(top)
    return out


# ---------------------------------------------------------------- hub walk
def root_hub_name(hcd_path):
    h = open_dev(hcd_path)
    if not h:
        return None, kernel32.GetLastError()
    try:
        r = _dio(h, IOCTL_GET_ROOT_HUB_NAME, b"", 4 + 512 * 2)
        if not r or len(r) < 8:
            return None, kernel32.GetLastError()
        ln = int.from_bytes(r[0:4], "little")
        return _utf16(r, 4, ln), 0
    finally:
        close_dev(h)


def hub_port_count(hub_path):
    h = open_dev(hub_path)
    if not h:
        return None
    try:
        r = _dio(h, IOCTL_GET_NODE_INFORMATION, b"", 2048)
        if not r or len(r) < 16:
            return None
        # USB_NODE_INFORMATION as actually returned: ULONG NodeType@0, then
        # USB_HUB_DESCRIPTOR directly: bDescriptorLength@4, bDescriptorType@5
        # (0x29), bNumberOfPorts@6.
        ports = r[6]
        nodetype = int.from_bytes(r[0:4], "little")
        return ports, nodetype
    finally:
        close_dev(h)


def child_hub_path(name):
    r"""Convert the "\??\usb#vid_..&pid_..#serial" symbolic hub name from
    IOCTL_GET_NODE_CONNECTION_NAME into an openable \\?\...#{hub-guid}
    device interface path (the raw \??\ form is kernel-namespace only)."""
    if not name:
        return None
    n = name.strip()
    for pfx in ("\\??\\", "\\?\\", "\\\\?\\"):
        if n.lower().startswith(pfx.lower()):
            n = n[len(pfx):]
            break
    if "}" in n:
        # the connection name carries the {a5dcbf10..} winusb interface GUID;
        # hub IOCTLs are serviced on the {f18a0e88..} hub interface instead
        n = n[:n.rfind("#{")] + "#{f18a0e88-c30c-11d0-88-15-00a0c906bed8}"
    else:
        n = "%s#{f18a0e88-c30c-11d0-88-15-00a0c906bed8}" % n
    return "\\\\?\\" + n


def port_info(hub_path, port):
    """GET_NODE_CONNECTION_INFORMATION_EX for one port."""
    h = open_dev(hub_path)
    if not h:
        return None
    try:
        r = _dio(h, IOCTL_GET_NODE_CONNECTION_INFORMATION_EX,
                 struct.pack("<I", port), 4096)
        if not r or len(r) < 31:
            return None
        d = {}
        # embedded device descriptor at offset 4 (18 bytes)
        dd = r[4:22]
        d["bcdUSB"] = int.from_bytes(dd[2:4], "little")
        d["class"] = dd[4]
        d["subclass"] = dd[5]
        d["protocol"] = dd[6]
        d["maxpacket0"] = dd[7]
        d["vid"] = int.from_bytes(dd[8:10], "little")
        d["pid"] = int.from_bytes(dd[10:12], "little")
        d["bcdDevice"] = int.from_bytes(dd[12:14], "little")
        d["iManufacturer"] = dd[14]
        d["iProduct"] = dd[15]
        d["iSerial"] = dd[16]
        d["bNumConfigurations"] = dd[17]
        d["currentConfig"] = r[22]
        # Speed/DeviceIsHub field offsets vary by hub driver: on xHCI the
        # packed response puts Speed @26 / DeviceIsHub @27, but EHCI root
        # hubs return a longer response with one extra field inserted
        # (Speed @25). Never trust a fixed is_hub offset: hub-ness comes
        # from the embedded descriptor class (0x09) and, failing that,
        # the child-hub-name IOCTL which only succeeds for hubs.
        off = 25 if len(r) > 40 else 26
        speed = r[off]
        d["speed"] = {0: "1.5", 1: "12", 2: "480", 3: "5000", 4: "10000"}.get(speed, "")
        d["is_hub"] = d["class"] == 0x09
        d["connected"] = dd[0] == 0x12 and (d["vid"] or d["pid"])
        # driver key name. USB_NODE_CONNECTION_DRIVERKEY_NAME is
        # {ULONG ConnectionIndex; ULONG Length; WCHAR Name[]}: Length lives at
        # offset 4 and the name at offset 8 (reading Length from 0 yields the
        # echoed port number and corrupts the name).
        r2 = _dio(h, IOCTL_GET_NODE_CONNECTION_DRIVERKEY_NAME,
                  struct.pack("<I", port), 8 + 512 * 2)
        if r2 and len(r2) >= 8:
            ln = int.from_bytes(r2[4:8], "little")
            d["driverkey"] = _utf16(r2, 8, ln)
        # child hub symbolic name (if hub) - same header layout. This IOCTL
        # only succeeds for hub connections, so it is the most reliable
        # hub-ness signal; OR it into the _EX DeviceIsHub byte.
        r3 = _dio(h, IOCTL_GET_NODE_CONNECTION_NAME,
                  struct.pack("<I", port), 8 + 512 * 2)
        if r3 and len(r3) >= 8:
            ln = int.from_bytes(r3[4:8], "little")
            d["child_hub"] = _utf16(r3, 8, ln)
            if d["child_hub"]:
                d["is_hub"] = True
        # attributes: informational only. bit0 is NOT a hub flag (drivers
        # set it for hard-wired/always-on ports - QEMU EHCI does, which
        # previously miscounted plain devices as hubs); bit 0x10 is kept
        # as a removal hint.
        r4 = _dio(h, IOCTL_GET_NODE_CONNECTION_ATTRIBUTES,
                  struct.pack("<I", port), 8)
        if r4 and len(r4) >= 8:
            attrs = int.from_bytes(r4[4:8], "little")
            d["removal_ok"] = bool(attrs & 0x10)
        return d
    finally:
        close_dev(h)


def get_descriptor(hub_path, port, dtype, index, langid, length):
    """IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION."""
    h = open_dev(hub_path)
    if not h:
        return None
    try:
        hdr = struct.pack("<IBBHHH", port, 0x80, 0x06,
                          (dtype << 8) | index, langid, length)
        r = _dio(h, IOCTL_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
                 hdr + b"\x00" * length, 12 + length)
        if not r or len(r) <= 12:
            return None
        return r[12:]
    finally:
        close_dev(h)


def get_config_full(hub_path, port, cfg_idx):
    head = get_descriptor(hub_path, port, 2, cfg_idx, 0, 9)
    if not head or len(head) < 9:
        return None
    total = int.from_bytes(head[2:4], "little")
    if not (2 <= total <= 4096):
        total = 9
    full = get_descriptor(hub_path, port, 2, cfg_idx, 0, min(total, 4096))
    return full if full and len(full) >= 6 else None


def get_langids(hub_path, port):
    r = get_descriptor(hub_path, port, 3, 0, 0, 255)
    if not r or len(r) < 4 or r[1] != 3:
        return [0x0409]
    out = []
    for i in range(2, min(len(r), r[0]), 2):
        out.append(int.from_bytes(r[i:i + 2], "little"))
    return out or [0x0409]


def get_string(hub_path, port, idx, lang):
    if not idx:
        return None
    r = get_descriptor(hub_path, port, 3, idx, lang or 0x0409, 255)
    if not r or len(r) < 4 or r[1] != 3:
        return None
    try:
        n = r[0]
        return r[2:n].decode("utf-16-le", "replace")
    except Exception:
        return None


def get_bos(hub_path, port):
    if not IS_WIN:
        return None
    head = get_descriptor(hub_path, port, 0x0B, 0, 0, 5)
    if not head or len(head) < 5 or head[1] != 0x0B:
        return None
    total = int.from_bytes(head[2:4], "little")
    full = get_descriptor(hub_path, port, 0x0B, 0, 0, min(total, 1024))
    return full if full and len(full) >= 5 else None


# ---------------------------------------------------------------- safe removal
def property_change(instance_id, start):
    """Enable (start=True) / disable a device instance. This is the Windows
    equivalent of Linux driver bind/unbind. Needs admin."""
    g = None
    hset = setupapi.SetupDiGetClassDevsW(g, instance_id, None,
                                         DIGCF_PRESENT | DIGCF_ALLCLASSES)
    if not hset or hset == ctypes.c_void_p(-1).value or hset == 0:
        return "SetupDiGetClassDevs failed (0x%x)" % kernel32.GetLastError()
    try:
        di = SP_DEVINFO_DATA()
        di.cbSize = _DEVINFO_CBSIZE
        if not setupapi.SetupDiEnumDeviceInfo(hset, 0, ctypes.byref(di)):
            return "SetupDiEnumDeviceInfo failed (0x%x)" % kernel32.GetLastError()
        pc = SP_PROPCHANGE_PARAMS()
        pc.ClassInstallHeader[0] = DIF_PROPERTYCHANGE
        pc.ClassInstallHeader[1] = 8  # sizeof(SP_CLASSINSTALL_HEADER)
        pc.StateChange = DICS_START if start else DICS_STOP
        pc.Scope = PICS_ALL
        pc.HwProfile = 0
        if not setupapi.SetupDiSetClassInstallParamsW(
                hset, ctypes.byref(di), ctypes.byref(pc), ctypes.sizeof(pc)):
            return "SetupDiSetClassInstallParams failed (0x%x)" % kernel32.GetLastError()
        if not setupapi.SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, hset,
                                                  ctypes.byref(di)):
            return "SetupDiCallClassInstaller failed (0x%x)" % kernel32.GetLastError()
        return ("device '%s' %s" % (instance_id, "enabled" if start else "disabled"))
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hset)
