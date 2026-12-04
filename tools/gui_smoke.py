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
app.root.destroy()
print("GUI SMOKE OK")
