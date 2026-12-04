"""Probe Windows USB enumeration directly."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import winusb
print('winusb imported ok, IS_WIN=', winusb.IS_WIN)
ifs = winusb.host_controller_interfaces()
print('host controller interfaces:', len(ifs))
for p, i in ifs:
    print('  iface:', p[:70])
    print('  inst :', i)
    hub = winusb.root_hub_name(p)
    print('  root hub:', hub)
    if hub:
        h = winusb.open_dev(hub)
        print('  open hub:', bool(h))
        if h:
            n = winusb.hub_port_count(hub)
            print('  ports:', n)
            for port in range(1, (n or 4) + 1):
                pi = winusb.port_info(hub, port)
import subprocess
print('pnputil USB devices:')
r = subprocess.run(['pnputil', '/enum-devices', '/class', 'USB'],
                   capture_output=True, text=True)
print(r.stdout[:2500])
