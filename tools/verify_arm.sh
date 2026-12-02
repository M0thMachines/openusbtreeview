#!/bin/sh
# ARM64 chroot verification for openusbtreeview
cd /root/openusbtreeview || exit 1
echo "ARCH: $(uname -m)"
python3 - <<'PYEOF'
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
print("GTK", Gtk.get_major_version(), Gtk.get_minor_version(), "ok")
PYEOF
python3 openusbtreeview.py --console --out rep_arm.txt --xml rep_arm.xml
echo "RC=$?"
grep -m1 "^Access" rep_arm.txt
grep -m1 "String Descriptors" rep_arm.txt
python3 - <<'PYEOF'
import xml.etree.ElementTree as ET
r = ET.parse("rep_arm.xml").getroot()
print("XML:", dict(r.attrib))
print("nodes:", sum(1 for _ in r.iter("node")),
      "| endpoints:", len(list(r.iter("endpoint"))),
      "| raw attrs:", sum(1 for e in r.iter() if "raw" in e.attrib))
PYEOF
