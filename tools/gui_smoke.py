import sys
import tkinter as tk
import openusbtreeview as m

# don't enter the event loop
tk.Tk.mainloop = lambda self: None

app = m.TkApp()
print("status:", app.status.cget("text"))

# click through every node: selection handler must not raise
def walk(iid):
    yield iid
    for c in app.tree.get_children(iid):
        yield from walk(c)

def walk_iids(app):
    for r in app.tree.get_children(""):
        yield from walk(r)

n = 0
for iid in list(app.tree.get_children("")):
    for j in walk(iid):
        app.tree.selection_set(j)
        app._on_select(None)
        n += 1
txt = app.det.get("1.0", tk.END)
print("nodes clicked:", n)
print("detail len:", len(txt))
assert n > 0 and len(txt) > 50, "detail pane stayed empty"

# View menu: expand / collapse all must work and change tree state
app._expand_all()
open_after_exp = sum(1 for i in walk_iids(app) if app.tree.item(i, "open"))
app._collapse_all()
open_after_col = sum(1 for i in walk_iids(app) if app.tree.item(i, "open"))
parents = sum(1 for i in walk_iids(app) if app.tree.get_children(i))
print("expandable nodes:", parents, "open after expand:", open_after_exp,
      "open after collapse:", open_after_col)
assert open_after_exp == parents and open_after_col == 0

# elevation menu must be offered on Windows (Restart 'As Administrator')
# status bar must carry the full USBTreeView-style tally
st = str(app.status.cget("text"))
print("status:", st)
for want in ("Host Controllers:", "Root Hubs:", "Standard Hubs:",
             "Peripheral Devices:", "Child Devices:"):
    assert want in st, "status bar missing " + want

# filter + search bar (USBTreeView-style, above the tree)
assert app.tk_filter["values"], "filter combo empty"
app.tk_filter.current(1)                       # Host controllers
app._retag()
dim = sum(1 for i in walk_iids(app) if "dim" in app.tree.item(i, "tags"))
print("dimmed rows under 'Host controllers':", dim)
assert dim > 0, "filter did not dim non-matching rows"
app.tk_filter.current(0)                       # All devices
app._retag()
assert not any("dim" in app.tree.item(i, "tags") for i in walk_iids(app)), \
    "dim tags survived reset to All devices"
app.search_ent.delete(0, tk.END)
app.search_ent.insert(0, "usb")
app._retag()
hits = [i for i in walk_iids(app) if "hit" in app.tree.item(i, "tags")]
print("search 'usb' hits:", len(hits))
assert hits, "search highlighted nothing"
app._find_next(1)
assert app.tree.selection(), "search Next did not select a match"
app.search_ent.delete(0, tk.END)
app._retag()
assert not any("hit" in app.tree.item(i, "tags") for i in walk_iids(app))

if sys.platform.startswith("win"):
    import winusb
    fm = app._filemenu
    labels = []
    for j in range(fm.index("end") + 1):
        try:
            labels.append(str(fm.entrycget(j, "label")))
        except tk.TclError:
            pass  # separator
    print("elevated now:", winusb.is_admin())
    print("file menu:", labels)
    assert any("Administrator" in l for l in labels), \
        "elevation menu item missing"
app.root.destroy()
print("GUI SMOKE OK")
