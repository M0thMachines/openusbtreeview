#!/usr/bin/env python3
"""
openusbtreeview - USB Device Tree Viewer for Linux
Modeled on Uwe Sieber's USBTreeView for Windows (independent reimplementation).

GUI mode (GTK3): tree view + decoded-descriptor detail pane.
Console mode:  openusbtreeview.py --console [--out report.txt] [--xml report.xml]

Full descriptor access needs root (or a udev rule for /dev/bus/usb).
"""
import argparse
import json
import os
import sys
import time

from usbdata import (VERSION, Scanner, build_report, build_html, build_pdf,
                     parse_report_xml, UsbNode, CLASS_FILTERS,
                     node_passes_filter, subtree_passes_filter)

try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, Gdk, GLib, Pango
    HAVE_GTK = True
except Exception:
    Gtk = Gdk = GLib = Pango = None
    HAVE_GTK = False

CFG_DIR = os.path.join(os.path.expanduser("~"), ".config", "openusbtreeview")
CFG_FILE = os.path.join(CFG_DIR, "config.json")
REN_FILE = os.path.join(CFG_DIR, "renames.json")

KIND_GLYPH = {"host": "▤", "roothub": "◎", "device": "●", "intf": "▫"}

# palette (same family as the HTML report and openhwinfo's dark look)
BG = "#151a21"
PANEL = "#1b222c"
FG = "#d7dee8"
MUTED = "#94a2b3"
ACCENT = "#4d9fff"

_CSS = b"""
window, popover, dialog { background-color: #151a21; color: #d7dee8; }
menubar { background-color: #1b222c; color: #d7dee8; border: none; padding: 2px; }
menubar > menuitem { padding: 4px 10px; border-radius: 4px; }
menubar > menuitem:hover { background-color: #2a3542; }
menu { background-color: #1b222c; color: #d7dee8; border: 1px solid #2f3b49;
       border-radius: 6px; padding: 4px; }
menu menuitem:hover { background-color: #31628f; color: #ffffff; }
toolbar { background-image: linear-gradient(to bottom, #1e2631, #1b222c);
          padding: 6px 8px; }
button { background-image: none; background-color: #232c38; color: #d7dee8;
         border: 1px solid #2f3b49; border-radius: 5px; padding: 4px 10px; }
button:hover { background-color: #2a3542; border-color: #3d4a5a; }
button:active, togglebutton:checked { background-color: #31628f; }
combobox button { background-image: none; background-color: #232c38;
                  color: #d7dee8; border: 1px solid #2f3b49; border-radius: 5px; }
entry, searchentry { background-color: #161d26; color: #d7dee8;
                     border: 1px solid #2f3b49; border-radius: 6px; padding: 4px 8px; }
scrolledwindow, frame, paned > separator { background-color: #151a21; }
paned > separator { background-color: #2a3542; min-width: 1px; min-height: 1px; }
treeview.view { background-color: #161d26; color: #d7dee8; }
treeview.view:selected { background-color: #31628f; color: #ffffff; }
treeview.view:hover { background-color: #1d2733; }
textview text { background-color: #1b222c; color: #d7dee8; }
statusbar { background-color: #1b222c; color: #94a2b3; border-top: 1px solid #2a3542; }
statusbar label { color: #94a2b3; }
separator { background-color: #2a3542; }
"""


def apply_css():
    st = Gtk.Settings.get_default()
    if st is not None:
        st.set_property("gtk-application-prefer-dark-theme", True)
        try:
            st.set_property("gtk-theme-name", "Adwaita-dark")
        except Exception:
            pass
    prov = Gtk.CssProvider()
    prov.load_from_data(_CSS)
    Gtk.StyleContext.add_provider_for_screen(
        Gdk.Screen.get_default(), prov,
        Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


# ---------------------------------------------------------------------------
# config persistence
# ---------------------------------------------------------------------------
def load_cfg():
    try:
        with open(CFG_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_cfg(cfg):
    try:
        os.makedirs(CFG_DIR, exist_ok=True)
        with open(CFG_FILE, "w") as f:
            json.dump(cfg, f, indent=1)
    except OSError:
        pass


def load_renames():
    try:
        with open(REN_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_renames(rm):
    try:
        os.makedirs(CFG_DIR, exist_ok=True)
        with open(REN_FILE, "w") as f:
            json.dump(rm, f, indent=1)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class App(Gtk.Window if HAVE_GTK else object):
    def __init__(self):
        Gtk.Window.__init__(self, title="openusbtreeview - USB Device Tree Viewer v%s" % VERSION)
        apply_css()
        self.cfg = load_cfg()
        self.renames = load_renames()
        self.scanner = Scanner()
        self.roots = []
        self.nodes = []            # flat DFS list; store idx -> node
        self.verbosity = int(self.cfg.get("verbosity", 1))
        self.mode = self.cfg.get("mode", "tree")
        self.opt_expand = bool(self.cfg.get("expand_all", True))
        self.opt_empty_hubs = bool(self.cfg.get("empty_hubs", True))
        self.opt_highlight = bool(self.cfg.get("highlight", True))
        self.filt = max(0, min(int(self.cfg.get("filt", 0)), len(CLASS_FILTERS) - 1))
        self.prev_keys = None
        self.prev_nodes = {}
        self.auto_src = None
        self.find_matches = []
        self.find_pos = -1
        self.last_stats = {}
        self._unbound = {}          # node.key -> (sysdir, driver pairs)

        self.set_default_size(self.cfg.get("w", 1150), self.cfg.get("h", 730))
        if self.cfg.get("x") is not None and self.cfg.get("y") is not None:
            self.move(self.cfg.get("x"), self.cfg.get("y"))

        self.accel = Gtk.AccelGroup()
        self.add_accel_group(self.accel)

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(vbox)
        vbox.pack_start(self._menubar(), False, False, 0)
        vbox.pack_start(self._toolbar(), False, False, 0)
        self.find_reveal = self._findbar()
        vbox.pack_start(self.find_reveal, False, False, 0)

        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        paned.pack1(self._treewrap(), True, False)
        paned.pack2(self._detailwrap(), True, False)
        if self.cfg.get("paned"):
            paned.set_position(self.cfg["paned"])
        vbox.pack_start(paned, True, True, 0)

        self.statusbar = Gtk.Statusbar()
        vbox.pack_start(self.statusbar, False, False, 0)

        self.connect("key-press-event", self._on_key)
        self.connect("destroy", self._on_quit)
        self.connect("configure-event", self._on_configure)

        self._refresh(initial=True)
        if self.cfg.get("auto"):
            self._set_auto(float(self.cfg["auto"]))

    # -- widget builders ----------------------------------------------------
    def _menubar(self):
        mb = Gtk.MenuBar()

        def item(label, accel=None, cb=None, active=None):
            if active is not None:
                mi = Gtk.CheckMenuItem(label=label, active=active)
                mi.connect("toggled", cb)
            else:
                mi = Gtk.MenuItem(label=label)
                if cb:
                    mi.connect("activate", cb)
            if accel:
                key, mods = accel
                mi.add_accelerator("activate", self.accel, key, mods,
                                   Gtk.AccelFlags.VISIBLE)
            return mi

        fmenu = Gtk.Menu()
        fmenu.append(item("_Refresh", (Gdk.KEY_F5, 0), lambda w: self._refresh()))
        amenu = Gtk.Menu()
        for lbl, sec in [("Off", 0), ("1 s", 1), ("2 s", 2), ("5 s", 5), ("10 s", 10)]:
            mi = Gtk.MenuItem(label=lbl)
            mi.connect("activate", lambda w, s=sec: self._set_auto(s))
            amenu.append(mi)
        am = Gtk.MenuItem(label="_Auto refresh")
        am.set_submenu(amenu)
        fmenu.append(am)
        fmenu.append(Gtk.SeparatorMenuItem())
        fmenu.append(item("_Save report...", (Gdk.KEY_s, Gdk.ModifierType.CONTROL_MASK), self._save_report))
        fmenu.append(item("Save report as X_ML...", None, self._save_xml))
        fmenu.append(item("Save report as _HTML...", None, self._save_html))
        fmenu.append(item("Save report as _PDF...", None, self._save_pdf))
        fmenu.append(Gtk.SeparatorMenuItem())
        fmenu.append(item("_Open XML report...", (Gdk.KEY_o, Gdk.ModifierType.CONTROL_MASK), self._open_xml))
        fmenu.append(Gtk.SeparatorMenuItem())
        fmenu.append(item("_Quit", (Gdk.KEY_q, Gdk.ModifierType.CONTROL_MASK), lambda w: self.destroy()))
        f = Gtk.MenuItem(label="_File")
        f.set_submenu(fmenu)
        mb.append(f)

        vmenu = Gtk.Menu()
        tm = Gtk.MenuItem(label="Tree _mode")
        tmenu = Gtk.Menu()
        for lbl, m in [("_Device tree (topology)", "tree"), ("_Device list (flat)", "flat")]:
            mi = Gtk.MenuItem(label=lbl)
            mi.connect("activate", lambda w, mm=m: self._set_mode(mm))
            tmenu.append(mi)
        tm.set_submenu(tmenu)
        vmenu.append(tm)
        vm = Gtk.MenuItem(label="_Detail level")
        dmenu = Gtk.Menu()
        for lbl, v in [("_Summary", 0), ("_Standard", 1), ("_Extended (raw+hexdump)", 2)]:
            mi = Gtk.MenuItem(label=lbl)
            mi.connect("activate", lambda w, vv=v: self._set_verbosity(vv))
            dmenu.append(mi)
        vm.set_submenu(dmenu)
        vmenu.append(vm)
        vmenu.append(Gtk.SeparatorMenuItem())
        vmenu.append(item("_Expand all", (Gdk.KEY_plus, Gdk.ModifierType.CONTROL_MASK), lambda w: self.tree.expand_all()))
        vmenu.append(item("_Collapse all", (Gdk.KEY_minus, Gdk.ModifierType.CONTROL_MASK), lambda w: self.tree.collapse_all()))
        vmenu.append(Gtk.SeparatorMenuItem())
        mi = Gtk.CheckMenuItem(label="Expand empty hubs", active=self.opt_empty_hubs)
        mi.connect("toggled", lambda w: self._set_opt("empty_hubs", w.get_active()))
        vmenu.append(mi)
        mi = Gtk.CheckMenuItem(label="Expand all on refresh", active=self.opt_expand)
        mi.connect("toggled", lambda w: self._set_opt("expand_all", w.get_active()))
        vmenu.append(mi)
        mi = Gtk.CheckMenuItem(label="Highlight arrived/removed devices", active=self.opt_highlight)
        mi.connect("toggled", lambda w: self._set_opt("highlight", w.get_active()))
        vmenu.append(mi)
        v = Gtk.MenuItem(label="_View")
        v.set_submenu(vmenu)
        mb.append(v)

        dmenu2 = Gtk.Menu()
        dmenu2.append(item("_Copy detail", (Gdk.KEY_c, Gdk.ModifierType.CONTROL_MASK), self._copy_detail))
        dmenu2.append(item("Save _detail as...", None, self._save_detail))
        dmenu2.append(item("_Reset device (USB port reset)", None, self._reset_device))
        dmenu2.append(item("_Safely remove (unbind driver)", None, self._unbind))
        dmenu2.append(item("_Re-bind driver", None, self._bind))
        dmenu2.append(item("_Rename item (F2)", None, self._rename))
        d = Gtk.MenuItem(label="_Device")
        d.set_submenu(dmenu2)
        mb.append(d)

        hmenu = Gtk.Menu()
        hmenu.append(item("_About", None, self._about))
        h = Gtk.MenuItem(label="_Help")
        h.set_submenu(hmenu)
        mb.append(h)
        return mb

    def _toolbar(self):
        tb = Gtk.Toolbar()
        tb.set_style(Gtk.ToolbarStyle.BOTH_HORIZ)
        for icon, lbl, cb in [("view-refresh", "Refresh", lambda w: self._refresh()),
                              ("document-save", "Save report", self._save_report),
                              ("edit-find", "Find (Ctrl+F)", self._show_find)]:
            b = Gtk.ToolButton()
            b.set_icon_name(icon)
            b.set_label(lbl)
            b.set_is_important(True)
            b.connect("clicked", cb)
            tb.insert(b, -1)
        tb.insert(Gtk.SeparatorToolItem(), -1)
        self.cb_mode = Gtk.ComboBoxText()
        self.cb_mode.append_text("Device tree")
        self.cb_mode.append_text("Device list (flat)")
        self.cb_mode.set_active(0 if self.mode == "tree" else 1)
        self.cb_mode.connect("changed", lambda w: self._set_mode(
            "tree" if w.get_active() == 0 else "flat"))
        ti = Gtk.ToolItem()
        ti.add(self.cb_mode)
        tb.insert(ti, -1)
        self.cb_verb = Gtk.ComboBoxText()
        for t in ("Summary", "Standard", "Extended"):
            self.cb_verb.append_text(t)
        self.cb_verb.set_active(self.verbosity)
        self.cb_verb.connect("changed", lambda w: self._set_verbosity(w.get_active()))
        ti = Gtk.ToolItem()
        ti.add(self.cb_verb)
        tb.insert(ti, -1)
        tb.insert(Gtk.SeparatorToolItem(), -1)
        # USBTreeView-style class filter, lives right above the tree
        self.cb_filt = Gtk.ComboBoxText()
        for t, _spec in CLASS_FILTERS:
            self.cb_filt.append_text(t)
        self.cb_filt.set_active(self.filt)
        self.cb_filt.connect("changed", self._set_filter)
        ti = Gtk.ToolItem()
        ti.add(self.cb_filt)
        tb.insert(ti, -1)
        tb.insert(Gtk.SeparatorToolItem(), -1)
        fi = Gtk.ToolItem()
        ent = Gtk.SearchEntry()
        ent.set_width_chars(26)
        ent.set_placeholder_text("filter devices...")
        ent.connect("search-changed", self._on_filter)
        self.filter_ent = ent
        fi.add(ent)
        tb.insert(fi, -1)
        return tb

    def _findbar(self):
        rv = Gtk.Revealer()
        rv.set_transition_type(Gtk.RevealerTransitionType.SLIDE_DOWN)
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6,
                      margin_top=4, margin_bottom=4, margin_start=6, margin_end=6)
        box.pack_start(Gtk.Label(label="Find:"), False, False, 0)
        self.find_ent = Gtk.SearchEntry()
        self.find_ent.set_hexpand(True)
        self.find_ent.connect("activate", lambda w: self._find_next(1))
        box.pack_start(self.find_ent, True, True, 0)
        b = Gtk.Button(label="Next (Enter)")
        b.connect("clicked", lambda w: self._find_next(1))
        box.pack_start(b, False, False, 0)
        rv.add(box)
        return rv

    def _treewrap(self):
        sc = Gtk.ScrolledWindow()
        sc.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.store = Gtk.TreeStore(str, int, str)   # markup, node idx, key
        self.tree = Gtk.TreeView(model=self.store)
        self.tree.set_enable_tree_lines(True)
        self.tree.set_search_column(-1)
        col = Gtk.TreeViewColumn("USB devices")
        r1 = Gtk.CellRendererText()
        r1.set_property("family", "Monospace")
        col.pack_start(r1, True)
        col.add_attribute(r1, "markup", 0)
        self.tree.append_column(col)
        self.tree.get_selection().connect("changed", self._on_select)
        self.tree.connect("button-press-event", self._on_button)
        self.tree.connect("row-activated", lambda *a: None)
        sc.add(self.tree)
        return sc

    def _detailwrap(self):
        sc = Gtk.ScrolledWindow()
        sc.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.detail = Gtk.TextView()
        self.detail.set_editable(False)
        self.detail.set_cursor_visible(False)
        self.detail.set_monospace(True)
        self.detail.set_wrap_mode(Gtk.WrapMode.NONE)
        f = self.detail.get_buffer()
        f.create_tag("err", foreground="#c0392b")
        sc.add(self.detail)
        return sc

    # -- state ---------------------------------------------------------------
    def _set_opt(self, key, val):
        attr = {"empty_hubs": "opt_empty_hubs", "expand_all": "opt_expand",
                "highlight": "opt_highlight"}[key]
        setattr(self, attr, val)
        self.cfg[key] = val
        save_cfg(self.cfg)
        self._build_store()

    def _set_mode(self, m):
        self.mode = m
        self.cfg["mode"] = m
        save_cfg(self.cfg)
        self._build_store()

    def _set_verbosity(self, v):
        self.verbosity = int(v)
        self.cfg["verbosity"] = self.verbosity
        save_cfg(self.cfg)
        self._on_select(None)

    def _set_filter(self, w):
        self.filt = w.get_active()
        self.cfg["filt"] = self.filt
        save_cfg(self.cfg)
        self._build_store()

    def _set_auto(self, sec):
        if self.auto_src:
            GLib.source_remove(self.auto_src)
            self.auto_src = None
        self.cfg["auto"] = sec
        save_cfg(self.cfg)
        if sec:
            self.auto_src = GLib.timeout_add_seconds(int(sec), self._auto_tick)
        self._say("auto refresh: %s" % ("off" if not sec else "%ds" % sec))

    def _auto_tick(self):
        self._refresh()
        return True

    # -- refresh / store ------------------------------------------------------
    def _refresh(self, initial=False):
        roots, stats = self.scanner.scan(prev_keys=self.prev_keys)
        self.last_stats = stats
        # ghosts: keep removed devices one cycle
        if self.prev_keys is not None and self.opt_highlight:
            cur = {x.key for x in _walk_devices(roots)}
            for key in self.prev_keys - cur:
                old = self.prev_nodes.get(key)
                if old is None:
                    continue
                old.ghost = True
                old.new = False
                p = roots if old.kind == "roothub" else None
                # reattach at previous parent by sysfs name lookup
                parent = old.parent
                if parent is not None:
                    parent.children.append(old)
        expanded = self._expanded_keys() if not initial else None
        selkey = self._selected_key() if not initial else None
        self.roots = roots
        self.prev_keys = {x.key for x in _walk_devices(roots) if x.kind == "device"}
        self.prev_nodes = {x.key: x for x in _walk_devices(roots)}
        for n in self.prev_nodes.values():
            n.renamed = self.renames.get(n.key)
        self._build_store()
        self.find_matches = []
        self.find_pos = -1
        if not initial and expanded:
            self._restore_expanded(expanded)
        elif self.opt_expand:
            self.tree.expand_all()
        if not initial and selkey:
            self._select_key(selkey)
        elif self.opt_highlight:
            newdev = next((x for x in _walk_devices(roots) if x.new and x.kind == "device"), None)
            if newdev:
                idx = self.nodes.index(newdev)
                it = self.store.iter_nth_child(None, 0)
                p = self._path_of_idx(idx)
                if p:
                    self.tree.expand_to_path(p)
                    self.tree.get_selection().select_path(p)
        if initial:
            # give the detail pane something to show
            first = next((x for x in self.nodes
                          if x is not None and x.kind == "device"), None) or \
                next((x for x in self.nodes if x is not None and x.kind == "roothub"), None)
            if first is not None:
                self._select_key(first.key)
        n_dev = stats.get("devices", 0)
        self._say("Host Controllers: %d   Root Hubs: %d   Standard Hubs: %d   "
                  "Peripheral Devices: %d   Child Devices: %d   |   "
                  "refresh %d ms   access: %s"
                  % (stats.get("controllers", 0), stats.get("roothubs", 0),
                     stats.get("hubs", 0), stats.get("peripherals", 0),
                     stats.get("child_devices", 0),
                     stats.get("ms", 0), stats.get("access", "?")))

    def _build_store(self):
        self.store.clear()
        self.nodes = []
        roots = self.roots
        if self.mode == "flat":
            flat = []
            for r in roots:
                if r.kind == "host":
                    flat.append(r)
                for c in _walk_devices([r]):
                    if c.kind == "roothub" or (c.kind == "device"):
                        flat.append(c)
            roots = flat
        needle = (self.filter_text or "").lower() if hasattr(self, "filter_text") else ""
        for r in roots:
            self._append_node(None, r, needle)

    def _append_node(self, it, node, needle):
        if needle and node.kind in ("device",):
            if not _subtree_match(node, needle):
                return False
        if (self.mode == "tree" and node.kind == "roothub" and
                not self.opt_empty_hubs and not _has_attached(node)):
            return False
        idx = len(self.nodes)
        self.nodes.append(node)
        it2 = self.store.append(it, (self._markup(node), idx, node.key))
        ok = False
        kids = list(node.children)
        for c in kids:
            if self._append_node(it2, c, needle):
                ok = True
        if needle and node.kind not in ("device",) and not ok:
            # keep ancestors of matches anyway; prune non-matching empty branches
            if needle and not _node_match(node, needle):
                self.store.remove(it2)
                self.nodes[idx] = None
                return False
        return True

    def _markup(self, node):
        label = node.label()
        if node.renamed:
            label = node.renamed + " (" + label + ")"
        txt = "%s %s" % (KIND_GLYPH.get(node.kind, "●"), label)
        esc = GLib.markup_escape_text(txt)
        if node.ghost:
            esc = '<span foreground="#e06c5b" strikethrough="true">%s</span>' % esc
        elif node.new and self.opt_highlight:
            esc = '<span foreground="#4fbf7f" weight="bold">%s</span>' % esc
        elif node.kind == "device" and node.suspended():
            esc = '<span foreground="#7f8a96" style="italic">%s — suspended</span>' % esc
        elif node.kind == "host":
            esc = '<span foreground="#4d9fff" weight="bold">%s</span>' % esc
        elif node.kind == "roothub":
            esc = '<span foreground="#5aa2d8">%s</span>' % esc
        if node.kind == "device" and not node.configured() and not node.ghost:
            esc = '<span foreground="#d9b310">%s</span>' % esc
        spec = CLASS_FILTERS[self.filt][1] if 0 <= self.filt < len(CLASS_FILTERS) else None
        if spec is not None and not subtree_passes_filter(node, spec):
            # USBTreeView greys out rows its device filter excludes
            esc = '<span alpha="38%%">%s</span>' % esc
        return esc

    # -- selection / detail ---------------------------------------------------
    def _on_select(self, _sel):
        node = self._current_node()
        if node is None:
            return
        buf = self.detail.get_buffer()
        txt = node.detail(self.verbosity)
        buf.set_text(txt)
        # color error-ish lines
        it = buf.get_start_iter()
        for line in txt.splitlines():
            end = it.copy()
            end.forward_to_line_end()
            if ("failed" in line or "not permitted" in line or
                    "REMOVED" in line or "over-current" in line):
                buf.apply_tag(buf.get_tag_table().lookup("err"), it, end)
            it.forward_line()

    def _current_node(self):
        sel = self.tree.get_selection()
        model, it = sel.get_selected()
        if it is None:
            return None
        idx = model.get_value(it, 1)
        if idx < len(self.nodes):
            return self.nodes[idx]
        return None

    # -- helpers --------------------------------------------------------------
    def _say(self, msg):
        ctx = self.statusbar.get_context_id("main")
        self.statusbar.pop(ctx)
        self.statusbar.push(ctx, msg)

    def _expanded_keys(self):
        out = []
        for path in self.tree.get_expanded_rows():
            it = self.store.get_iter(path)
            out.append(self.store.get_value(it, 2))
        return out

    def _restore_expanded(self, keys):
        for idx, n in enumerate(self.nodes):
            if n is not None and n.key in keys:
                p = self._path_of_idx(idx)
                if p:
                    self.tree.expand_to_path(p)

    def _selected_key(self):
        node = self._current_node()
        return node.key if node else None

    def _select_key(self, key):
        for idx, n in enumerate(self.nodes):
            if n is not None and n.key == key:
                p = self._path_of_idx(idx)
                if p:
                    self.tree.expand_to_path(p)
                    self.tree.get_selection().select_path(p)
                    self.tree.scroll_to_cell(p, None, True, 0.3, 0)
                return

    def _path_of_idx(self, idx):
        path = []
        def rec(it, d):
            nonlocal path
            if path:
                return
            i = self.store.iter_n_children(None) if d == 0 else None
        # brute force DFS
        def dfs(it, acc):
            n = self.store.get_value(it, 1)
            if n == idx:
                return acc[:]
            child = self.store.iter_children(it)
            k = 0
            while child:
                r = dfs(child, acc + [k])
                if r:
                    return r
                child = self.store.iter_next(child)
                k += 1
            return None
        top = self.store.iter_children(None)
        k = 0
        while top:
            r = dfs(top, [k])
            if r:
                return Gtk.TreePath.new_from_indices(r)
            top = self.store.iter_next(top)
            k += 1
        return None

    # -- find -----------------------------------------------------------------
    def _show_find(self, *_):
        self.find_reveal.set_reveal_child(True)
        self.find_ent.grab_focus()
        self.find_pos = -1
        self.find_matches = []

    def _find_next(self, step):
        q = self.find_ent.get_text().lower()
        if not q:
            return
        if not self.find_matches:
            self.find_matches = [i for i, n in enumerate(self.nodes)
                                 if n is not None and q in n.search_text()]
        if not self.find_matches:
            self._say("no match: %s" % q)
            return
        self.find_pos = (self.find_pos + step) % len(self.find_matches)
        idx = self.find_matches[self.find_pos]
        p = self._path_of_idx(idx)
        if p:
            self.tree.expand_to_path(p)
            self.tree.get_selection().select_path(p)
            self.tree.scroll_to_cell(p, None, True, 0.3, 0)
        self._say("match %d/%d" % (self.find_pos + 1, len(self.find_matches)))

    # -- filter -----------------------------------------------------------------
    def _on_filter(self, ent):
        self.filter_text = ent.get_text()
        self._build_store()
        if self.opt_expand:
            self.tree.expand_all()

    # -- actions -----------------------------------------------------------------
    def _save_report(self, *_):
        dlg = Gtk.FileChooserDialog(title="Save report", parent=self,
                                    action=Gtk.FileChooserAction.SAVE)
        dlg.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_Save", Gtk.ResponseType.OK)
        dlg.set_current_name("usb-report.txt")
        if dlg.run() == Gtk.ResponseType.OK:
            path = dlg.get_filename()
            try:
                with open(path, "w") as f:
                    f.write(build_report(self.roots, self.last_stats, self.verbosity))
                self._say("report written: %s" % path)
            except OSError as e:
                self._say("save failed: %s" % e)
        dlg.destroy()

    def _save_xml(self, *_):
        dlg = Gtk.FileChooserDialog(title="Save XML report", parent=self,
                                    action=Gtk.FileChooserAction.SAVE)
        dlg.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_Save", Gtk.ResponseType.OK)
        dlg.set_current_name("usb-report.xml")
        if dlg.run() == Gtk.ResponseType.OK:
            path = dlg.get_filename()
            try:
                with open(path, "w") as f:
                    f.write(build_report(self.roots, self.last_stats,
                                         self.verbosity, xml=True))
                self._say("XML report written: %s" % path)
            except OSError as e:
                self._say("save failed: %s" % e)
        dlg.destroy()

    def _save_html(self, *_):
        dlg = Gtk.FileChooserDialog(title="Save HTML report", parent=self,
                                    action=Gtk.FileChooserAction.SAVE)
        dlg.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_Save", Gtk.ResponseType.OK)
        dlg.set_current_name("usb-report.html")
        if dlg.run() == Gtk.ResponseType.OK:
            path = dlg.get_filename()
            try:
                with open(path, "w") as f:
                    f.write(build_html(self.roots, self.last_stats, self.verbosity))
                self._say("HTML report written: %s" % path)
            except OSError as e:
                self._say("save failed: %s" % e)
        dlg.destroy()

    def _save_pdf(self, *_):
        dlg = Gtk.FileChooserDialog(title="Save PDF report", parent=self,
                                    action=Gtk.FileChooserAction.SAVE)
        dlg.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_Save", Gtk.ResponseType.OK)
        dlg.set_current_name("usb-report.pdf")
        if dlg.run() == Gtk.ResponseType.OK:
            path = dlg.get_filename()
            try:
                txt = build_report(self.roots, self.last_stats, self.verbosity)
                with open(path, "wb") as f:
                    f.write(build_pdf(txt))
                self._say("PDF report written: %s" % path)
            except OSError as e:
                self._say("save failed: %s" % e)
        dlg.destroy()

    def _open_xml(self, *_):
        dlg = Gtk.FileChooserDialog(title="Open XML report", parent=self,
                                    action=Gtk.FileChooserAction.OPEN)
        dlg.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_Open", Gtk.ResponseType.OK)
        if dlg.run() == Gtk.ResponseType.OK:
            try:
                txt = parse_report_xml(dlg.get_filename())
                self.detail.get_buffer().set_text(txt)
                self._say("loaded XML report: %s" % dlg.get_filename())
            except Exception as e:
                self._say("open failed: %s" % e)
        dlg.destroy()

    def _unbind(self, *_):
        node = self._current_node()
        if node is None or node.kind != "device":
            self._say("select a device to safely remove")
            return
        d = Gtk.MessageDialog(parent=self, modal=True,
                              message_type=Gtk.MessageType.WARNING,
                              buttons=Gtk.ButtonsType.YES_NO,
                              text="Safely remove %s?" % node.label())
        d.format_secondary_text(
            "The kernel driver will be unbound (Linux equivalent of 'Safely\n"
            "Remove Hardware'). Use Re-bind driver to bring it back, or\n"
            "physically unplug the device.")
        ok = d.run() == Gtk.ResponseType.YES
        d.destroy()
        if not ok:
            return
        try:
            msg, pairs = self.scanner.unbind_node(node)
            self._unbound[node.key] = (node.sysdir, pairs)
            self._say(msg)
        except Exception as e:
            self._say("unbind failed: %s" % e)
        self._refresh()

    def _bind(self, *_):
        node = self._current_node()
        if node is None or node.kind != "device":
            self._say("select a device (with an unbound driver) to re-bind")
            return
        pairs = self._unbound.pop(node.key, (None, None))[1]
        try:
            self._say(self.scanner.bind_node(node, pairs))
        except Exception as e:
            self._say("bind failed: %s" % e)
        self._refresh()

    def _save_detail(self, *_):
        node = self._current_node()
        if node is None:
            return
        dlg = Gtk.FileChooserDialog(title="Save device detail", parent=self,
                                    action=Gtk.FileChooserAction.SAVE)
        dlg.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_Save", Gtk.ResponseType.OK)
        dlg.set_current_name("usb-device.txt")
        if dlg.run() == Gtk.ResponseType.OK:
            try:
                with open(dlg.get_filename(), "w") as f:
                    f.write(node.detail(2))
                self._say("detail written: %s" % dlg.get_filename())
            except OSError as e:
                self._say("save failed: %s" % e)
        dlg.destroy()

    def _copy_detail(self, *_):
        node = self._current_node()
        if node is None:
            return
        cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        cb.set_text(node.detail(self.verbosity), -1)
        self._say("detail copied to clipboard")

    def _reset_device(self, *_):
        node = self._current_node()
        if node is None or node.kind not in ("device", "roothub"):
            self._say("select a device to reset")
            return
        bus, dev = node.sys.get("busnum"), node.sys.get("devnum")
        d = Gtk.MessageDialog(parent=self, modal=True,
                              message_type=Gtk.MessageType.WARNING,
                              buttons=Gtk.ButtonsType.YES_NO,
                              text="USB-port-reset %s?" % node.label())
        d.format_secondary_text(
            "The device will briefly disconnect and re-enumerate.")
        ok = d.run() == Gtk.ResponseType.YES
        d.destroy()
        if not ok:
            return
        try:
            msg = self.scanner.reset_device(bus, dev)
            self._say(msg)
        except Exception as e:
            d2 = Gtk.MessageDialog(parent=self, modal=True,
                                   message_type=Gtk.MessageType.ERROR,
                                   buttons=Gtk.ButtonsType.OK,
                                   text="Reset failed")
            d2.format_secondary_text(str(e))
            d2.run()
            d2.destroy()
        self._refresh()

    def _rename(self, *_):
        node = self._current_node()
        if node is None:
            return
        d = Gtk.Dialog(title="Rename tree item", parent=self, modal=True)
        d.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_OK", Gtk.ResponseType.OK)
        e = Gtk.Entry(text=node.renamed or node.label())
        d.get_content_area().pack_start(e, True, True, 8)
        d.show_all()
        if d.run() == Gtk.ResponseType.OK:
            t = e.get_text().strip()
            if t:
                self.renames[node.key] = t
                node.renamed = t
            else:
                self.renames.pop(node.key, None)
                node.renamed = None
            save_renames(self.renames)
            self._build_store()
        d.destroy()

    def _about(self, *_):
        about = Gtk.AboutDialog(transient_for=self, modal=True)
        about.set_program_name("openusbtreeview")
        about.set_version(VERSION)
        about.set_comments(
            "A Linux port of the concept of USBTreeView by Uwe Sieber.\n"
            "sysfs + libusb-1.0, GTK3. Full descriptor access requires root.")
        about.set_website("local utility")
        about.run()
        about.destroy()

    # -- events ---------------------------------------------------------------
    def _on_button(self, widget, event):
        if event.button == 3:
            x, y = int(event.x), int(event.y)
            path, *_ = widget.get_path_at_pos(x, y)
            if path:
                widget.get_selection().select_path(path)
            menu = Gtk.Menu()
            for lbl, cb in [("_Refresh", lambda w: self._refresh()),
                            ("Copy _detail", self._copy_detail),
                            ("Save _detail...", self._save_detail),
                            ("_Reset device", self._reset_device),
                            ("Safely _remove (unbind)", self._unbind),
                            ("_Re-bind driver", self._bind),
                            ("R_ename", self._rename)]:
                mi = Gtk.MenuItem(label=lbl, use_underline=True)
                mi.connect("activate", cb)
                menu.append(mi)
            menu.show_all()
            menu.popup_at_pointer(event)
            return True
        return False

    def _on_key(self, _w, ev):
        if ev.keyval == Gdk.KEY_Escape:
            self.find_reveal.set_reveal_child(False)
            return False
        if ev.keyval in (Gdk.KEY_Find, Gdk.KEY_f) and \
                ev.state & Gdk.ModifierType.CONTROL_MASK:
            self._show_find()
            return True
        if ev.keyval == Gdk.KEY_F3:
            self._find_next(1)
            return True
        if ev.keyval == Gdk.KEY_F2:
            self._rename()
            return True
        return False

    def _on_quit(self, *_):
        if self.auto_src:
            GLib.source_remove(self.auto_src)
        try:
            x, y = self.get_position()
            self.cfg["x"], self.cfg["y"] = x, y
        except Exception:
            pass
        alloc = self.get_allocation()
        self.cfg["w"], self.cfg["h"] = alloc.width, alloc.height
        save_cfg(self.cfg)
        Gtk.main_quit()

    def _on_configure(self, _w, ev):
        return False


def _walk_devices(nodes):
    out = []
    def rec(ns):
        for n in ns:
            if n.kind in ("device", "roothub"):
                out.append(n)
            rec(n.children)
    rec(nodes)
    return out


def _subtree_match(node, needle):
    if _node_match(node, needle):
        return True
    return any(_subtree_match(c, needle) for c in node.children if c.kind != "intf")


def _node_match(node, needle):
    if needle in node.search_text():
        return True
    if node.kind == "intf":
        return False
    return False


def _has_attached(node):
    return any(_has_real(c) for c in node.children)


def _has_real(n):
    if n.kind == "device" and n.ifs:
        return True
    return any(_has_real(c) for c in n.children)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
class TkApp:
    """Fallback/native GUI for platforms without GTK3 (Windows x64 + ARM64).
    Same model, same reports, same safe-remove actions."""

    BG = "#151a21"
    PANEL = "#1b222c"
    FG = "#d7dee8"
    MUTED = "#94a2b3"
    ACCENT = "#4d9fff"

    def __init__(self):
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox
        self.tk, self.ttk = tk, ttk
        self.filedialog, self.messagebox = filedialog, messagebox
        self.scanner = Scanner()
        self._unbound = {}
        self.nodes = {}
        self.root = tk.Tk()
        self.root.title("openusbtreeview - USB Device Tree Viewer v" + VERSION)
        self.root.geometry("1150x730")
        self.root.configure(bg=self.BG)
        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure(".", background=self.BG, foreground=self.FG,
                     fieldbackground=self.PANEL, bordercolor=self.PANEL)
        st.configure("TFrame", background=self.BG)
        st.configure("TPanedwindow", background=self.BG)
        st.configure("Treeview", background=self.PANEL, fieldbackground=self.PANEL,
                     foreground=self.FG, rowheight=20, borderwidth=0)
        st.map("Treeview", background=[("selected", self.ACCENT)],
               foreground=[("selected", "#ffffff")])
        st.configure("TLabel", background=self.BG, foreground=self.MUTED)
        st.configure("TCombobox", background=self.BG, fieldbackground=self.PANEL,
                     foreground=self.FG, arrowcolor=self.FG, borderwidth=0)
        st.map("TCombobox", fieldbackground=[("readonly", self.PANEL)],
               foreground=[("readonly", self.FG)],
               selectbackground=[("readonly", self.ACCENT)],
               selectforeground=[("readonly", "#ffffff")])
        st.configure("ttk::combobox::PopdownTreeview", background=self.PANEL,
                     foreground=self.FG, fieldbackground=self.PANEL)
        mb = tk.Menu(self.root, bg=self.PANEL, fg=self.FG, activebackground=self.ACCENT,
                     activeforeground="#ffffff", bd=0)
        fm = tk.Menu(mb, tearoff=0, bg=self.PANEL, fg=self.FG,
                     activebackground=self.ACCENT, activeforeground="#ffffff")
        fm.add_command(label="Refresh", accelerator="F5", command=self.refresh)
        fm.add_separator()
        fm.add_command(label="Save TXT report", command=lambda: self._save("txt"))
        fm.add_command(label="Save XML report", command=lambda: self._save("xml"))
        fm.add_command(label="Save HTML report", command=lambda: self._save("html"))
        fm.add_command(label="Save PDF report", command=lambda: self._save("pdf"))
        fm.add_separator()
        if os.name == "nt":
            fm.add_command(label="Restart 'As Administrator'",
                           command=self._relaunch_admin)
        fm.add_command(label="Exit", command=self.root.destroy)
        mb.add_cascade(label="File", menu=fm)
        self._filemenu = fm
        vm = tk.Menu(mb, tearoff=0, bg=self.PANEL, fg=self.FG,
                     activebackground=self.ACCENT, activeforeground="#ffffff")
        vm.add_command(label="Expand All", accelerator="Ctrl++",
                       command=self._expand_all)
        vm.add_command(label="Collapse All", accelerator="Ctrl+-",
                       command=self._collapse_all)
        mb.add_cascade(label="View", menu=vm)
        dm = tk.Menu(mb, tearoff=0, bg=self.PANEL, fg=self.FG,
                     activebackground=self.ACCENT, activeforeground="#ffffff")
        dm.add_command(label="Safely remove (disable)", command=self._unbind)
        dm.add_command(label="Re-attach driver (enable)", command=self._bind)
        mb.add_cascade(label="Device", menu=dm)
        hm = tk.Menu(mb, tearoff=0, bg=self.PANEL, fg=self.FG,
                     activebackground=self.ACCENT, activeforeground="#ffffff")
        hm.add_command(label="About", command=self._about)
        mb.add_cascade(label="Help", menu=hm)
        self.root.config(menu=mb)
        # USBTreeView-style row under the menu bar, above the tree:
        # device class filter + substring search with Next-match cycling
        bar = ttk.Frame(self.root)
        bar.pack(fill=tk.X)
        ttk.Label(bar, text=" USB devices:").pack(side=tk.LEFT, padx=(8, 2))
        self.tk_filter = ttk.Combobox(
            bar, width=30, state="readonly",
            values=[lbl for lbl, _ in CLASS_FILTERS])
        self.tk_filter.current(0)
        self.tk_filter.pack(side=tk.LEFT)
        self.tk_filter.bind("<<ComboboxSelected>>", self._retag)
        ttk.Label(bar, text="   Search:").pack(side=tk.LEFT, padx=(10, 2))
        self.search_ent = ttk.Entry(bar, width=34)
        self.search_ent.pack(side=tk.LEFT)
        self.search_ent.bind("<KeyRelease>", self._retag)
        self.search_ent.bind("<Return>", lambda e: self._find_next(1))
        self.search_ent.bind("<Escape>", lambda e: (self.search_ent.delete(0, tk.END),
                                                    self._retag(),
                                                    self.tree.focus()))
        ttk.Button(bar, text="Next", width=5,
                   command=lambda: self._find_next(1)).pack(side=tk.LEFT, padx=4)
        self.match_lbl = ttk.Label(bar, text="")
        self.match_lbl.pack(side=tk.LEFT)
        pw = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        pw.pack(fill=tk.BOTH, expand=True)
        lf = ttk.Frame(pw)
        self.tree = ttk.Treeview(lf, show="tree")
        ty = ttk.Scrollbar(lf, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=ty.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ty.pack(side=tk.RIGHT, fill=tk.Y)
        self.det = tk.Text(pw, bg=self.PANEL, fg=self.FG, insertbackground=self.FG,
                           font=("Consolas", 10), wrap="none", bd=0,
                           highlightthickness=0)
        pw.add(lf, weight=1)
        pw.add(self.det, weight=2)
        self.status = tk.Label(self.root, text="", bg=self.BG, fg=self.MUTED,
                               anchor="w", padx=8)
        self.status.pack(fill=tk.X)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.tag_configure("dim", foreground=self.MUTED)
        self.tree.tag_configure("hit", foreground="#d9b310")
        self.tree.tag_configure("dimhit", foreground="#8a7a30")
        self.root.bind("<F5>", lambda e: self.refresh())
        self.root.bind("<Control-q>", lambda e: self.root.destroy())
        self.root.bind("<Control-plus>", self._expand_all)
        self.root.bind("<Control-minus>", self._collapse_all)
        self.root.bind("<Control-f>", lambda e: (self.search_ent.focus(),
                                                 self.search_ent.select_range(0, tk.END)))
        self.root.bind("<F3>", lambda e: self._find_next(1))
        self.refresh()
        self.root.mainloop()

    # tree ------------------------------------------------------------------
    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        self.nodes = {}
        roots, self.stats = self.scanner.scan(prev_keys=None)
        for n in roots:
            self._add("", n)
        self._retag()

    def _walk_iids(self, parent=None):
        for iid in (self.tree.get_children(parent) if parent is not None
                    else self.tree.get_children("")):
            yield iid
            for x in self._walk_iids(iid):
                yield x

    def _expand_all(self, *_):
        for iid in self._walk_iids():
            if self.tree.get_children(iid):
                self.tree.item(iid, open=True)

    def _collapse_all(self, *_):
        for iid in self._walk_iids():
            if self.tree.get_children(iid):
                self.tree.item(iid, open=False)

    # filter + search (USBTreeView toolbar) ---------------------------------
    def _filter_spec(self):
        try:
            i = self.tk_filter.current()
        except Exception:
            return None
        return CLASS_FILTERS[i][1] if 0 <= i < len(CLASS_FILTERS) else None

    def _needle(self):
        return self.search_ent.get().strip().lower()

    def _retag(self, *_):
        """Dim rows the class-filter excludes (ancestors of matches stay
        bright, like USBTreeView's greying-out) and highlight search hits."""
        spec = self._filter_spec()
        needle = self._needle()
        nhits = 0
        for iid, node in self.nodes.items():
            if not isinstance(node, UsbNode) or not self.tree.exists(iid):
                continue
            tags = []
            if spec is not None and not subtree_passes_filter(node, spec):
                tags.append("dim")
            if needle and needle in node.search_text():
                tags.append("dimhit" if "dim" in tags else "hit")
                nhits += 1
            self.tree.item(iid, tags=tags)
        if needle:
            self.match_lbl.config(
                text=" %d match%s" % (nhits, "" if nhits == 1 else "es"))
        else:
            self.match_lbl.config(text="")

    def _find_next(self, step):
        needle = self._needle()
        if not needle:
            self.match_lbl.config(text=" type a search first")
            return
        hits = [iid for iid in self._walk_iids()
                if isinstance(self.nodes.get(iid), UsbNode)
                and needle in self.nodes[iid].search_text()]
        if not hits:
            self.match_lbl.config(text=" no matches")
            return
        sel = self.tree.selection()
        pos = hits.index(sel[0]) if sel and sel[0] in hits else -1
        k = (pos + step) % len(hits)
        iid = hits[k]
        p = self.tree.parent(iid)
        while p:
            self.tree.item(p, open=True)
            p = self.tree.parent(p)
        self.tree.selection_set(iid)
        self.tree.see(iid)
        self.match_lbl.config(text=" %d of %d" % (k + 1, len(hits)))

    def _add(self, parent_iid, node):
        tk = self.tk
        mark = {"host": "\u25a4", "roothub": "\u25ce", "device": "\u25cf",
                "intf": "\u25aa"}.get(node.kind, "?")
        iid = "%s|%s" % (parent_iid, node.key)
        if self.tree.exists(iid):
            # keys are normally unique, but never let a collision crash the tree
            k = 2
            while self.tree.exists("%s#%d" % (iid, k)):
                k += 1
            iid = "%s#%d" % (iid, k)
        self.tree.insert(parent_iid, tk.END, iid=iid, text="%s %s" % (mark, node.label()))
        self.nodes[iid] = node
        kids = list(node.children) + list(node.ifs) if node.kind == "device" \
            else list(node.children)
        for c in kids:
            if isinstance(c, UsbNode):
                self._add(iid, c)
        self.status.config(text=
            "Host Controllers: %d   Root Hubs: %d   Standard Hubs: %d   "
            "Peripheral Devices: %d   Child Devices: %d   |   "
            "access: %s   %d ms" % (
            self.stats.get("controllers", 0), self.stats.get("roothubs", 0),
            self.stats.get("hubs", 0), self.stats.get("peripherals", 0),
            self.stats.get("child_devices", 0),
            self.stats.get("access", "?"), self.stats.get("ms", 0)))

    def _sel(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return self.nodes.get(sel[0])

    def _on_select(self, _ev):
        tk = self.tk
        n = self._sel()
        if n is None:
            return
        self.det.config(state=tk.NORMAL)
        self.det.delete("1.0", tk.END)
        if isinstance(n, UsbNode):
            self.det.insert(tk.END, n.detail(1))
        else:                                   # interface dict
            i = n
            self.det.insert(tk.END, "Interface %s\n  class %s.%s.%s\n  driver: %s\n"
                            % (i.get("name"), i.get("class"), i.get("subclass"),
                               i.get("protocol"), i.get("driver") or "none"))
        self.det.config(state=tk.DISABLED)

    # actions ---------------------------------------------------------------
    def _save(self, kind):
        roots, stats = self.scanner.scan()
        ext = {"txt": ("txt", "Text report"), "xml": ("xml", "XML report"),
               "html": ("html", "HTML report"), "pdf": ("pdf", "PDF report")}[kind]
        path = self.filedialog.asksaveasfilename(
            title="Save " + ext[1], defaultextension="." + ext[0],
            initialfile="openusbtreeview-report." + ext[0],
            filetypes=[(ext[1], "*." + ext[0])])
        if not path:
            return
        try:
            if kind == "txt":
                open(path, "w").write(build_report(roots, stats, 1) + "\n")
            elif kind == "xml":
                open(path, "w").write(build_report(roots, stats, 1, xml=True) + "\n")
            elif kind == "html":
                open(path, "w").write(build_html(roots, stats, 1))
            else:
                open(path, "wb").write(
                    build_pdf(build_report(roots, stats, 1)))
            self.status.config(text="written: " + path)
        except Exception as e:
            self.messagebox.showerror("Save failed", str(e))

    def _unbind(self):
        n = self._sel()
        if not isinstance(n, UsbNode) or n.kind != "device":
            self.messagebox.showinfo("Safely remove", "select a device first")
            return
        try:
            msg, pairs = self.scanner.unbind_node(n)
            self._unbound[n.key] = pairs
            self.messagebox.showinfo("Safely remove", msg)
        except Exception as e:
            self.messagebox.showerror("Safely remove failed", str(e))
        self.refresh()

    def _bind(self):
        n = self._sel()
        if not isinstance(n, UsbNode) or n.kind != "device":
            self.messagebox.showinfo("Re-attach", "select a device first")
            return
        try:
            msg = self.scanner.bind_node(n, self._unbound.get(n.key))
            self._unbound.pop(n.key, None)
            self.messagebox.showinfo("Re-attach", msg)
        except Exception as e:
            self.messagebox.showerror("Re-attach failed", str(e))
        self.refresh()

    def _relaunch_admin(self):
        import winusb
        if winusb.is_admin():
            self.messagebox.showinfo(
                "openusbtreeview",
                "Already running as Administrator - full IOCTL access active.")
            return
        if winusb.relaunch_elevated():
            self.root.destroy()
        else:
            self.messagebox.showwarning(
                "openusbtreeview",
                "Elevation declined or failed; staying un-elevated "
                "(limited access).")

    def _about(self):
        self.messagebox.showinfo(
            "About openusbtreeview",
            "openusbtreeview v%s - USB Device Tree Viewer\n"
            "Linux + Windows (x64, ARM64)\n\n"
            "Not affiliated with Uwe Sieber; USBTreeView is his separate "
            "Windows tool." % VERSION)


def main():
    ap = argparse.ArgumentParser(
        prog="openusbtreeview", description="USB Device Tree Viewer for Linux and Windows")
    ap.add_argument("--console", action="store_true",
                    help="print report to stdout instead of opening the GUI")
    ap.add_argument("--out", metavar="FILE", help="write report to FILE")
    ap.add_argument("--xml", metavar="FILE", help="write XML report to FILE")
    ap.add_argument("--html", metavar="FILE", help="write HTML report to FILE")
    ap.add_argument("--pdf", metavar="FILE", help="write PDF report to FILE")
    ap.add_argument("--from-xml", metavar="FILE",
                    help="read back a saved XML report and print it")
    ap.add_argument("--verbosity", type=int, default=1, choices=(0, 1, 2),
                    help="0=tree only, 1=standard, 2=extended (hex dumps)")
    ap.add_argument("--elevate", action="store_true",
                    help="restart this run with elevated rights "
                         "(UAC on Windows, sudo on Linux) and exit")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args()

    if args.elevate:
        if os.name == "nt":
            import winusb
            if winusb.is_admin():
                print("already elevated - continuing normally")
            elif winusb.relaunch_elevated():
                print("restarted as Administrator (new window)")
                return 0
            else:
                print("--elevate: UAC prompt declined or failed; "
                      "nothing else changed", file=sys.stderr)
                return 1
        else:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                print("already running as root - continuing normally")
            else:
                import subprocess
                try:
                    return subprocess.call(["sudo", "-E"] + sys.argv)
                except Exception as e:
                    print("--elevate: could not run sudo (%s)" % e,
                          file=sys.stderr)
                    return 1

    if args.from_xml:
        print(parse_report_xml(args.from_xml))
        return 0

    # console hardening: never crash on names the output codepage cannot
    # carry; swap the tree to ASCII connectors when box-drawing won't encode
    import usbdata as _ud
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    try:
        "├─".encode(getattr(sys.stdout, "encoding", "") or "")
    except Exception:
        _ud.TREE_ASCII = True

    scanner = Scanner()
    if args.console or args.xml or args.html or args.pdf:
        roots, stats = scanner.scan()
        wrote = False
        if args.out:
            rep = build_report(roots, stats, args.verbosity, xml=False)
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(rep + "\n")
            print("written: %s" % args.out)
            wrote = True
        if args.xml:
            rep = build_report(roots, stats, args.verbosity, xml=True)
            with open(args.xml, "w", encoding="utf-8") as f:
                f.write(rep + "\n")
            print("written: %s" % args.xml)
            wrote = True
        if args.html:
            with open(args.html, "w", encoding="utf-8") as f:
                f.write(build_html(roots, stats, args.verbosity))
            print("written: %s" % args.html)
            wrote = True
        if args.pdf:
            rep = build_report(roots, stats, args.verbosity, xml=False)
            with open(args.pdf, "wb") as f:
                f.write(build_pdf(rep))
            print("written: %s" % args.pdf)
            wrote = True
        if not wrote:
            print(build_report(roots, stats, args.verbosity,
                               xml=bool(args.xml)))
        return 0

    if not HAVE_GTK:
        if sys.platform.startswith("win"):
            TkApp()
            return 0
        sys.exit("GTK3 / python3-gi not available - use --console or install gir1.2-gtk-3.0")
    app = App()
    app.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
