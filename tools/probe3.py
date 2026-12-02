import ctypes, faulthandler, sys
faulthandler.enable()
from usbdata import LibUsb, CfgDesc
u = LibUsb()
arr, n = u.device_list()
for i in range(n):
    dev = arr[i]
    d = u.device_descriptor(dev)
    if not d:
        continue
    print("dev:", d["vid"], d["pid"], "ncfg:", d["bNumConfigurations"])
    if d["vid"] == 0x0627:
        print(">> get_config_descriptor on tablet")
        sys.stdout.flush()
        cfgp = ctypes.c_void_p()
        r = u.lib.libusb_get_config_descriptor(dev, 0, ctypes.byref(cfgp))
        print("rc:", r, "ptr:", cfgp.value)
        sys.stdout.flush()
        if r == 0 and cfgp.value:
            cfg = ctypes.cast(cfgp, ctypes.POINTER(CfgDesc)).contents
            print("bLength", cfg.bLength, "type", cfg.bDescriptorType,
                  "wtot", cfg.wTotalLength, "nif", cfg.bNumInterfaces,
                  "val", cfg.bConfigurationValue)
            ui = cfg.interface[0]
            print("num_altsetting:", ui.num_altsetting)
            it = ui.altsetting[0]
            print("intf:", it.bInterfaceNumber, it.bInterfaceClass, "neps:", it.bNumEndpoints)
            ep = it.endpoint[0]
            print("ep:", ep.bEndpointAddress, ep.wMaxPacketSize, ep.bInterval,
                  "extra_len:", ep.extra_descriptor_length)
            u.lib.libusb_free_config_descriptor(cfgp)
u.exit()
print("DONE-OK")
