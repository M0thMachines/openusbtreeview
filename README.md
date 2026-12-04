# openusbtreeview — USB Device Tree Viewer for Linux and Windows

![GUI](docs/screenshot-x86.png)

An open-source, USBTreeView-style USB inspector for Linux and Windows: a tree
of the whole USB topology (host controllers → root hubs → hubs → devices →
interfaces) plus fully decoded descriptor details — GUI, console and
machine-readable XML report modes.

Modeled on the concept of Uwe Sieber's USBTreeView for Windows; this is an
independent reimplementation and is **not affiliated with or endorsed by**
Uwe Sieber. "USBTreeView" is a name of his separate Windows tool.

Pure Python 3 — **no compiled dependencies**, runs unmodified on **x86-64 and
ARM64**. On Linux, USB access is libusb-1.0 via `ctypes`, enumeration is
kernel sysfs, GUI is GTK3 via PyGObject typelibs. On Windows, the backend is
pure-stdlib `ctypes` over SetupAPI + USB hub IOCTLs and the GUI is Tk.

**Latest release: [v1.2.0](https://github.com/M0thMachines/openusbtreeview/releases/latest)**
· [source](https://github.com/M0thMachines/openusbtreeview) ·
[changelog](CHANGELOG.md)

## Install (Debian / Ubuntu, amd64 or arm64)

```bash
curl -fsSL -o openusbtreeview.tar.gz \
  https://github.com/M0thMachines/openusbtreeview/releases/latest/download/openusbtreeview-latest.tar.gz
tar xzf openusbtreeview.tar.gz && cd openusbtreeview && sudo ./install.sh
```

Add `--with-udev-rule` to `install.sh` if you want every local user to get
full raw-descriptor access (see [Privileges](#privileges)).

Or from git:

```bash
git clone https://github.com/M0thMachines/openusbtreeview && cd openusbtreeview
sudo ./install.sh
```

No installer? The requirements are just:

```bash
sudo apt install python3 python3-gi gir1.2-gtk-3.0 libusb-1.0-0
python3 openusbtreeview.py
```

## Install & run (Windows x64 / ARM64)

No installer and no third-party packages — the Windows backend is pure
stdlib Python (`ctypes` → SetupAPI + USB hub IOCTLs). The only requirements
are Python 3.9+ and Git (both from `winget`; the `tkinter` module, needed
only for the GUI, ships with Python):

```powershell
winget install Python.Python.3.12
winget install Git.Git
git clone https://github.com/M0thMachines/openusbtreeview
cd openusbtreeview

python openusbtreeview.py --console                     # text report to stdout
python openusbtreeview.py                               # GUI (Tk)
python openusbtreeview.py --console --out report.txt --xml report.xml `
                --html report.html --pdf report.pdf     # all report formats
python openusbtreeview.py --from-xml report.xml         # read a saved report back
```

Or just download and unpack the latest release tarball/zip from the
[releases page](https://github.com/M0thMachines/openusbtreeview/releases/latest)
(no Git needed) and run `python openusbtreeview.py` inside it.

Notes:

* The Windows GUI is Tk-based (GTK3 is Linux-only); every report format,
  `--from-xml` read-back and the descriptor decoding are identical on both
  platforms.
* When the hub IOCTLs respond, the report header shows
  `Access : full (Windows IOCTLs)` — raw device/configuration/string
  descriptors are read through the parent hub, no driver needed.
* ARM64: install the ARM64 Python build; the tool itself is byte-identical
  pure Python.

## Usage

```bash
openusbtreeview                                 # GUI
openusbtreeview --console                       # text report to stdout
openusbtreeview --console --out report.txt --xml report.xml \
                --html report.html --pdf report.pdf
openusbtreeview --from-xml report.xml           # read a saved report back
```

(installed path; otherwise `python3 openusbtreeview.py …`, Windows:
`python openusbtreeview.py …`)

### Privileges

Inspecting raw USB descriptors on Linux needs privilege; same idea as admin
rights on Windows:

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

## Features (feature map vs USBTreeView)

| USBTreeView feature | openusbtreeview |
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
| Safe removal / eject | Linux equivalent: Device menu → *Safely remove (unbind driver)* / *Re-bind driver* (all interface drivers; root) |
| Registry key view | Linux equivalent: Maximum detail dumps **all readable sysfs attributes** per device |
| Drive letters / COM ports | Linux equivalents in detail pane: `/dev/sdX` + mount points + size, `/dev/ttyACM*`, child net/input devices |
| Device Container ID | read from the BOS descriptor and shown per device |
| Report: save, XML/HTML/PDF export | File menu + `--out`/`--xml`/`--html`/`--pdf`; dark-styled HTML, paginated PDF, XML mirrors the tree |
| XML report read-back | Ctrl+O in the GUI, `--from-xml` on the CLI |
| Class-specific descriptor decoders | Audio (AC/AS), Video (VC/VS incl. GUID formats), CCID, HID, HUB |
| Rename item + persistence | F2 / Device menu, stored in `~/.config/openusbtreeview/renames.json` |
| Refresh + new/removed device diff | toolbar Refresh, ghost markers |
| Find / filter | Ctrl+F find + toolbar filter entry |
| View options (detail level, expand, highlight) | Detail level Minimum/Standard/Maximum, options menu, persisted to config.json |
| Status bar summary | access mode, device count, last refresh time |
| Clipboard copy of details | Device menu → Copy detail / Save detail as… |

Known intentional gaps: UAC/SELuS power trees, USBSTOR/enum-driver internals,
tray icon, per-language .ini localization — Windows-specific or kernel-hidden.

### Sample reports

Real output from a test VM: [text](docs/sample-report.txt) ·
[XML](docs/sample-report.xml) · [HTML](docs/sample-report.html) ·
[PDF](docs/sample-report.pdf)

## Headless display (remote box)

```bash
broadwayd :5 &
BROADWAY_DISPLAY=:5 GDK_BACKEND=broadway openusbtreeview
# browse http://<host>:8085
```

Run-as-root GUI against a user-owned broadwayd needs
`XDG_RUNTIME_DIR=/run/user/<uid-of-broadwayd-owner>`.

## Repository layout

| Path | Purpose |
|---|---|
| `openusbtreeview.py` | GUI (GTK3 on Linux, Tk on Windows) + console/report entry point |
| `usbdata.py` | data layer: sysfs scan, libusb-1.0 ctypes binding, descriptor decoding, hub port status, XML/text reports |
| `winusb.py` | Windows backend: pure-stdlib ctypes SetupAPI + USB hub/descriptor IOCTLs, PnP registry integration |
| `install.sh` | Debian/Ubuntu installer (deps, launcher, desktop entry, optional udev rule) |
| `docs/` | screenshots and sample reports |
| `tools/` | diagnostic probes used during development (QEMU tablet config fetch, root-hub port status) + ARM64 chroot verifier |

## License

MIT — see [LICENSE](LICENSE). "USBTreeView" is a trademark/name of Uwe
Sieber's separate Windows tool; openusbtreeview is an independent project
merely modeled on the same concept.
