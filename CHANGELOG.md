# Changelog

All notable changes to USB Device Tree Viewer (Linux), newest release first.
GitHub Release notes mirror the matching entry below.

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

[unreleased]: https://github.com/M0thMachines/openusbtreeview/compare/v1.0.0...HEAD
[v1.0.0]: https://github.com/M0thMachines/openusbtreeview/releases/tag/v1.0.0
