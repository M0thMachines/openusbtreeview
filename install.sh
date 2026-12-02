#!/bin/sh
# USB Device Tree Viewer (Linux) — Debian/Ubuntu installer (amd64 or arm64).
#   sudo ./install.sh                  plain install
#   sudo ./install.sh --with-udev-rule also grant all local users rw access
#                                      to /dev/bus/usb (full raw-descriptor mode)
set -e

[ "$(id -u)" = 0 ] || { echo "run as root: sudo ./install.sh" >&2; exit 1; }

UDEV=0
for a in "$@"; do
    [ "$a" = "--with-udev-rule" ] && UDEV=1
done

SRC=$(cd "$(dirname "$0")" && pwd)

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    python3 python3-gi python3-gi-cairo gir1.2-gtk-3.0 libusb-1.0-0

install -d /opt/openusbtreeview
install -m 644 "$SRC/usbdata.py" /opt/openusbtreeview/
install -m 644 "$SRC/openusbtreeview.py" /opt/openusbtreeview/

cat > /usr/local/bin/openusbtreeview <<'EOF'
#!/bin/sh
exec python3 /opt/openusbtreeview/openusbtreeview.py "$@"
EOF
chmod 755 /usr/local/bin/openusbtreeview

cat > /usr/share/applications/openusbtreeview.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=Open USB Tree View
GenericName=USB inspector
Comment=USB device tree with fully decoded descriptor details
Exec=openusbtreeview
Icon=usb
Terminal=false
Categories=System;HardwareTools;
EOF

if [ "$UDEV" = 1 ]; then
    printf 'SUBSYSTEM=="usb", MODE="0666"\n' > /etc/udev/rules.d/99-openusbtreeview.rules
    udevadm control --reload-rules
    # NOTE: a plain `udevadm trigger` sends change events and does NOT re-apply
    # node modes — the --action=add form is required on live devices.
    udevadm trigger --action=add --subsystem-match=usb
fi

echo
echo "Installed. Run:"
echo "  openusbtreeview                 # GUI"
echo "  openusbtreeview --console       # text report"
echo "  openusbtreeview --console --out report.txt --xml report.xml"
