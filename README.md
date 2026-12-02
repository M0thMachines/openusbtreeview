# USB Device Tree Viewer for Linux

![GUI](docs/screenshot-x86.png)

A Linux port of Uwe Sieber's **USBTreeView** for Windows: a tree of the whole
USB topology (host controllers → root hubs → hubs → devices → interfaces) plus
fully decoded descriptor details — GUI, console and machine-readable XML
report modes.

Pure Python 3 — **no compiled dependencies**, runs unmodified on **x86-64 and
ARM64**. USB access is libusb-1.0 via `ctypes`; enumeration is kernel sysfs;
GUI is GTK3 via PyGObject typelibs.

**Latest release: [v1.0.0](https://github.com/M0thMachines/usbtreeview/releases/latest)**
· [source](https://github.com/M0thMachines/usbtreeview) ·
[changelog](CHANGELOG.md)

## Install (Debian / Ubuntu, amd64 or arm64)

```bash
curl -fsSL -o usbtreeview.tar.gz \
  https://github.com/M0thMachines/usbtreeview/releases/latest/download/usbtreeview-latest.tar.gz
tar xzf usbtreeview.tar.gz && cd usbtreeview && sudo ./install.sh
```

Add `--with-udev-rule` to `install.sh` if you want every local user to get
full raw-descriptor access (see [Privileges](#privileges)).

Or from git:

```bash
git clone https://github.com/M0thMachines/usbtreeview && cd usbtreeview
sudo ./install.sh
```

No installer? The requirements are just:

```bash
sudo apt install python3 python3-gi gir1.2-gtk-3.0 libusb-1.0-0
python3 usbtreeview.py
```

## Usage

```bash
usbtreeview                                 # GUI
usbtreeview --console                       # text report to stdout
usbtreeview --console --out report.txt --xml report.xml
```

(installed path; otherwise `python3 usbtreeview.py …`)

### Privileges

USBTreeView on Windows needs admin rights; same idea here:

* **root**, or a udev rule granting `/dev/bus/usb` rw → full access: raw
  device/config/hub-class descriptors, string descriptors with
  retry-on-stall, hub port status for real hubs, device reset.
  The status bar shows `full (root)` or `full (udev ACL)`.
* **normal user without the rule** → automatic sysfs-only fallback (tree,
  summaries, interfaces, drivers, power); the detail pane says so explicitly.

The rule `install.sh --with-udev-rule` installs (test machines — it makes
USB device nodes world-rw):

```
SUBSYSTEM=="usb", MODE="0666"
```

## ARM64

Nothing to recompile — the tool is pure Python, byte-identical on every
architecture. Validated on Debian bookworm **aarch64** with stock ARM64
packages (`python3-gi`, `gir1.2-gtk-3.0`, `libusb-1.0-0`): GTK 3.24 loads,
console + XML reports pass, GUI runs (see `docs/screenshot-arm64.png`).

## Features (USBTreeView parity map)

| USBTreeView feature | This tool |
|---|---|
| Device tree (hosts, root hubs, hubs, devices, interfaces, endpoints) | GTK tree with per-bus/controller view modes |
| Tree / Device tree + Container ID / USB / CI views | "Tree view" selector: USB device tree, per-controller, alphabetical |
| Device detail pane with decoded descriptors | Device/config/interface/endpoint/HID/class-specific descriptors, hex-accurate decode |
| String descriptors incl. LANGID handling | libusb read with retry-on-stall; LANGID 0x0409 first, sysfs fallback |
| Raw descriptor bytes | shown per descriptor + `raw=` in XML |
| Hub port status (real hubs) | GET_STATUS per port, decoded bits (connect, enable, speed, power…) |
| Root hub port status | not obtainable from Linux kernels — noted in report |
| Devices rejecting GET_DESCRIPTOR | fallback: raw stream reconstructed from kernel-cached descriptors (e.g. QEMU tablet, rc=-9); reports mark `source="kernel-cache"` |
| Device reset | Device menu → Reset (libusb_reset_device) |
| Rename item + persistence | F2 / Device menu, stored in `~/.config/usbtreeview/renames.json` |
| Report: save, XML export | toolbar + `--out`/`--xml`; XML schema mirrors the tree |
| Refresh + new/removed device diff | toolbar Refresh, ghost markers |
| Find / filter | Ctrl+F find + toolbar filter entry |
| View options (detail level, expand, highlight) | Detail level Minimum/Standard/Maximum, options menu, persisted to config.json |
| Status bar summary | access mode, device count, last refresh time |
| Clipboard copy of details | Device menu → Copy detail / Save detail as… |

Known intentional gaps: UAC/SELuS power trees, USBSTOR/enum-driver internals,
tray icon, per-language .ini localization — Windows-specific or kernel-hidden.

## Headless display (remote box)

```bash
broadwayd :5 &
BROADWAY_DISPLAY=:5 GDK_BACKEND=broadway usbtreeview
# browse http://<host>:8085
```

Run-as-root GUI against a user-owned broadwayd needs
`XDG_RUNTIME_DIR=/run/user/<uid-of-broadwayd-owner>`.

## Repository layout

| Path | Purpose |
|---|---|
| `usbtreeview.py` | GUI (GTK3) + console/report entry point |
| `usbdata.py` | data layer: sysfs scan, libusb-1.0 ctypes binding, descriptor decoding, hub port status, XML/text reports |
| `install.sh` | Debian/Ubuntu installer (deps, launcher, desktop entry, optional udev rule) |
| `docs/` | screenshots and sample reports |
| `tools/` | diagnostic probes used during development (QEMU tablet config fetch, root-hub port status) + ARM64 chroot verifier |

## License

MIT — see [LICENSE](LICENSE). Not affiliated with Uwe Sieber; this is an
independent reimplementation of the concept for Linux.
