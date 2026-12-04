# Changelog — openusbtreeview (Windows)

## v1.2.5
- Host Controllers now include installed-but-not-present (stale) PCI USB
  class devnodes, matching USBTreeView, which shows greyed disconnected
  controllers/devices and counts them (GO20: 8 vs our 6).
- New `tools/parity_debug.py`: dumps every input to the status-bar counts
  (class GUIDs, present + stale class members, PCI-with-CC_0C entries
  outside the USB class, per-member devnode subtrees). Run it on any
  machine whose counts disagree with USBTreeView and return
  `parity_debug.txt`.

## v1.2.4
- Host Controllers count = USB-class PCI devnodes (SetupAPI, class GUID
  resolved from the class store — works on machines whose USB setup class
  GUID is non-standard, e.g. {36FC9E60-…-444553540000}) union the
  controllers found by the hub walk. Fixes undercounts where a controller
  exposes no hub interface (Intel USB4 host routers: MothMachine1 1 vs 3).
- Child Devices = recursive PnP devnode walk under every USB-class PDO
  (composite MI_xx functions, HID/USBSTOR sub-nodes), matching
  USBTreeView's status-bar count (MothMachine1 18 vs 21).
