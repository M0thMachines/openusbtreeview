# Changelog

All notable changes to openusbtreeview (Linux + Windows), newest release
first. GitHub Release notes mirror the matching entry below.

## [v1.2.4] — 2026-12-04 — status-count parity with USBTreeView

### Fixed
- **Host Controllers undercount on machines with a non-standard USB
  setup-class GUID.** The status bar previously counted only controllers
  that expose a hub interface, so USB4 host routers (e.g. Intel
  `VEN_8086&DEV_7EC2`, which carries the USB class but exposes no root
  hub) were missed. Host Controllers is now a union of the tree's
  controllers and every present `PCI\…` devnode in the USB setup class.
- **Class-store GUID discovery.** Some systems (seen in the field) store
  the USB device class under a non-standard ClassGUID such as
  `{36fc9e60-c465-11cf-8056-444553540000}` (Class value "USB"), which
  makes the hardcoded `GUID_DEVCLASS_USB` SetupDi query silently return
  nothing. `winusb.usb_class_guids()` now harvests every
  `Control\Class` GUID whose `Class` value is `USB` and queries them all.
- **Child Devices now include subtrees the hub-IOCTL scan cannot reach**
  (USB4 root routers and the docks behind them): the devnode walk is
  seeded from every present non-PCI USB-class member and counts the
  router PDOs themselves.
- Verified: status bar now matches USBTreeView 4.5.3 exactly on an
  ASUS/Intel USB4 desktop (3 / 2 / 1 / 3 / 21), with no regression on a
  QEMU/KVM Windows VM (8 / 8 / 0 / 1 / 1).

## [v1.2.3] — 2026-12-04 — USBTreeView-style status bar

### Added
- **Status bar tally parity** (both GUIs, and the text/HTML/XML report
  headers): `Host Controllers: N   Root Hubs: N   Standard Hubs: N   `
  `Peripheral Devices: N   Child Devices: N`, same layout as USBTreeView.
  - Standard Hubs = external/class-09 hub devices; Root Hubs counted
    separately.
  - Child Devices counts the full recursive PnP devnode subtree under
    every USB device (composite `MI_xx` functions, HID/usbstor/... sub
    nodes) — this is what USBTreeView's "Child Devices" number means;
    on Linux it maps to the interface count.

### Fixed
- EHCI root hubs no longer misclassify plain devices as hubs: the
  attributes-IOCTL bit0 override and the fixed `_EX` DeviceIsHub offset
  are gone (EHCI returns a longer response with shifted fields).
  Hub-ness now comes from the embedded device descriptor class (0x09)
  and the child-hub-name IOCTL, which is layout-independent.
  Device speed offset is chosen by response length (xHCI vs EHCI).

## [v1.2.2] — 2026-12-04 — elevation UX

### Added
- **`Restart 'As Administrator'`** menu item (File menu, Windows) — same
  workflow as USBTreeView: re-launches the app through the UAC consent
  prompt and quits the un-elevated instance, so raw descriptors and root
  hub port status come up with `Access : full (Windows IOCTLs)`.
- **`--elevate`** CLI flag — restarts the current run elevated
  (UAC `runas` on Windows, `sudo -E` on Linux). No-ops with a note when
  already elevated.
- Limited-access messages now name the fix: the header shows
  `Access : limited (node info only - use menu "Restart 'As
  Administrator'" or --elevate)` and devices say which menu to use.

### Fixed
- Console output no longer crashes on codepages that cannot carry the
  tree glyphs (`UnicodeEncodeError: 'charmap' codec` on a cp1252 pipe /
  redirected output): the tree falls back to ASCII connectors
  (`+--`, `` `--``, `|`) and unknown characters print as `?` instead of
  aborting. Report files (TXT/XML/HTML) are now written as UTF-8.

## [v1.2.1] — 2026-12-04 — Windows topology fix

### Fixed
- **External hubs now nest under the device they plug into.** The child-hub
  name from `IOCTL_USB_GET_NODE_CONNECTION_NAME` is a kernel-namespace
  `\??\…` symbolic name that cannot be opened from user mode, so hub
  recursion silently stopped at every external hub; those hubs were then
  re-listed as stray top-level buses. Devices behind hubs (docks, front
  panels, internal headers) now appear in the right branch, and root-hub
  counts match the hardware again. Child hubs are now walked through their
  hub-class device interface (matched by PnP instance, with the
  `\??\…#{a5dcbf10…}` → `\\?\…#{f18a0e88…}` conversion as fallback).
- **Unnamed devices get their Windows name.** When a device refuses string
  descriptors (usually because a driver has already claimed it), the
  display name falls back to the PnP registry `FriendlyName`/`DeviceDesc`
  instead of showing `device [vid:pid]` or `(not configured)`.
- Windows detail panes no longer print Linux-only fields: `Sysfs : None`
  lines and the "root hub port status is not exposed by the kernel over
  sysfs" note are gone on Windows.

## [v1.2.0] — 2026-12-04 — Windows x64

### Added
- **Native Windows backend** (`winusb.py`, pure stdlib ctypes — SetupAPI +
  real USB hub IOCTLs): the full tree with
  `Access : full (Windows IOCTLs)`.
  - Root hubs enumerated over their hub interfaces and linked to their
    host controllers via PnP (`CM_Locate_DevNodeW` + `CM_Get_Parent`);
    works on Windows 11 where `pcihub.sys` owns the HCD interfaces.
  - Raw device/configuration/string descriptors through the parent hub
    (`IOCTL_GET_DESCRIPTOR_FROM_NODE_CONNECTION`) — QEMU USB Tablet
    decoded end-to-end on Windows 11 x64.
  - Device names from the PnP registry, including `@usbport.inf` style
    indirect strings.
- **Tk GUI fallback** for Windows (any platform without GTK3): same tree,
  detail panes, reports and `--from-xml` read-back. View menu with
  **Expand All / Collapse All** (Ctrl++ / Ctrl+-).
- Windows install/run instructions in the README
  (*Install & run (Windows x64 / ARM64)*).

### Fixed
- **Tk GUI startup crash** on Windows (`wrap=tk.none` → `wrap="none"`).
- **Treeview "Item already exists" crash on xHCI/USB3 hosts**: the
  driver-key and child-hub name IOCTLs (`USB_NODE_CONNECTION_DRIVERKEY_NAME`
  / `USB_NODE_CONNECTION_NAME`) carry their length at offset 4 and the
  string at offset 8; the names were sliced from the header, yielding
  one-character garbage keys. Driver keys are class-install paths
  (`{class-guid}\NNNN`), now mapped to real PnP instances through the
  `Enum\USB\…\Driver` registry value, so node keys are genuine
  `USB\VID_…&PID_…\serial` ids and registry info (service, name) appears.
- Tk tree now also defends against duplicate node ids instead of crashing.
- Empty hub ports no longer render phantom "(not configured)" nodes.
- Configuration heading value on Windows (`bConfigurationValue`, not
  `wTotalLength`).

## [v1.1.0] — 2026-12-03 — x86-64 + ARM64

### Added
- **HTML report** — dark-styled, self-contained (`--html`, File menu
  "Save report as HTML"); renders the tree + full detail sections.
- **PDF report** — paginated pure-Python PDF writer, no external deps
  (`--pdf`, File menu "Save report as PDF").
- **XML report read-back** — `--from-xml file.xml` and Ctrl+O open in the
  GUI.
- **Windows-integration equivalents (Linux-native)**:
  - *Safely remove (unbind driver)* / *Re-bind driver* in the Device menu
    and context menu — unbinds/rebinds every interface driver of a device
    (verified end-to-end: input device disappears on unbind, returns on
    rebind).
  - Maximum detail dumps **all readable sysfs attributes** per device
    (registry-view equivalent).
  - Child-device integration expanded: `/dev/sdX` block devices with size
    and mount points (drive-letter equivalent), `/dev/ttyACM*` serial
    ports (COM-port equivalent), child network interfaces with stats,
    input and other child devices.
- **BOS descriptor support** — fetched via libusb, decoded (USB 2.0
  extension, Superspeed USB/Isoc, Container ID, Platform/CAP supp,
  Billboard, OTA); **Container ID** shown per device (USBTreeView parity).
- **Class-specific descriptor decoders**: Audio (AC/AS/GS), Video
  (VC/VS incl. format GUID naming), CCID, HID (bcdHID, report-descriptor
  entries); richer HUB descriptor decode (power switching, over-current,
  TT, power ratings).
- Superspeed link-lanes (`rx_lanes`/`tx_lanes`) and human-readable speed
  labels (`480 Mbit/s (High-Speed)` …).
- Dark GTK theme: custom CSS across window/tree/toolbar/statusbar
  (matches the HTML report palette); accent-colored controllers,
  suspended/unconfigured state colors tuned for the dark palette.

### Fixed
- `UnicodeDecodeError` when dumping binary sysfs attributes.
- HID descriptor entry layout (3-byte entries; correct 0x22 Report type).

### Verified
- x86-64 (Ubuntu 24.04, kernel 7.0.0-44): GUI + console + all four report
  formats + unbind/rebind live test on real USB device.
- ARM64 (Debian bookworm aarch64, emulated): same build, console +
  HTML + PDF all pass.

## [v1.0.0] — 2026-11-15 — x86-64 + ARM64

First public release. (Briefly published as "usbtreeview"; renamed to
openusbtreeview to avoid the name collision with Uwe Sieber's USBTreeView.)

### Added
- GTK3 device tree: PCI host controllers → root hubs → hubs → devices →
  interfaces, with live rescan, filters (class/VID/PID/serial/driver),
  rename with persistence, expand/collapse controls and Find Next.
- Fully decoded detail pane: device, configuration, interface, endpoint and
  HID class-specific descriptors with raw hex; string descriptors with
  LANGID selection and retry-on-stall; power, speed, VID/PID, class,
  subclass, protocol; connection context (parent port, driver, modalias).
- Hub descriptor + per-port status for real hubs (GET_STATUS decoded per
  USB 2.0 spec).
- Raw configuration-descriptor stream reconstructed from the kernel-cached
  libusb descriptor when a device rejects `GET_DESCRIPTOR(Config)`
  (e.g. QEMU USB tablet, rc=-9); reports mark such data
  `source="kernel-cache"`.
- Device reset, copy-to-clipboard / save-as for the detail pane.
- Text and XML report export (GUI toolbar and CLI `--out` / `--xml`);
  XML mirrors the tree and carries raw descriptor bytes per node.
- Console mode (`--console`) for headless / scripted use.
- Privilege model: full raw access as root or via a udev rw rule
  (`full (udev ACL)`); graceful sysfs-only fallback for unprivileged users.
- Debian/Ubuntu `install.sh`: apt deps, `/opt/openusbtreeview` install,
  `/usr/local/bin/openusbtreeview` launcher, `.desktop` entry, optional
  `--with-udev-rule`.
- Verified platforms: Ubuntu 24.04 x86-64 and Debian bookworm ARM64
  (aarch64, GTK 3.24) — GUI, console reports and XML validated on both.

### Known gaps (honest limits of Linux)
- Root-hub port status: not exposed by the Linux kernel (real hubs fully
  supported).
- Device "eject" and some Windows-specific device-instance fields have no
  Linux equivalent.

[unreleased]: https://github.com/M0thMachines/openusbtreeview/compare/v1.1.0...HEAD
[v1.1.0]: https://github.com/M0thMachines/openusbtreeview/releases/tag/v1.1.0
[v1.0.0]: https://github.com/M0thMachines/openusbtreeview/releases/tag/v1.0.0
