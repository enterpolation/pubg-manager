#!/usr/bin/env python3
"""
app.py - PUBG Manager (share edition): GUI-менеджер Steam-аккаунтов.

  * добавить по токену / по логину-паролю / из SDA maFile
  * привязка maFile, удаление, переключение Steam
  * Steam Guard коды и подтверждения трейдов/маркета
  * импорт уже залогиненных аккаунтов из Steam (только чтение)

Без API-обогащения (уровни/статистика) — только локальные данные.
Зависимости: requests, cryptography (tkinter входит в Python).
Запуск: python app.py  (от того же пользователя Windows, что и Steam)
"""
import os, json, queue, threading, contextlib, webbrowser, time
from datetime import datetime
from types import SimpleNamespace
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

import manager as core
import steamguard as sg
import steam_login
import steamtokens as st

HERE = os.path.dirname(os.path.abspath(__file__))
NS = SimpleNamespace()

# ---------------- тёмная тема ----------------
DARK = {
    "bg": "#1b1d20", "bg2": "#24272b", "bg3": "#2d3136",
    "fg": "#d8dee6", "fg_dim": "#8a919c",
    "accent": "#3d6ea5", "accent_active": "#4a82c4",
    "border": "#3a3f45", "sel": "#2f5d8f",
}


def apply_dark_theme(root: tk.Tk):
    root.configure(bg=DARK["bg"])
    root.tk_setPalette(background=DARK["bg2"], foreground=DARK["fg"],
                       activeBackground=DARK["bg3"], activeForeground=DARK["fg"],
                       highlightBackground=DARK["border"], highlightColor=DARK["fg"],
                       insertBackground=DARK["fg"], selectBackground=DARK["sel"],
                       selectForeground="#ffffff", troughColor=DARK["bg"])
    s = ttk.Style()
    s.theme_use("clam")
    s.configure(".", background=DARK["bg"], foreground=DARK["fg"],
                fieldbackground=DARK["bg2"], bordercolor=DARK["border"],
                lightcolor=DARK["bg"], darkcolor=DARK["bg"])
    s.configure("TFrame", background=DARK["bg"])
    s.configure("TLabel", background=DARK["bg"], foreground=DARK["fg"])
    s.configure("Dim.TLabel", foreground=DARK["fg_dim"])
    s.configure("TLabelframe", background=DARK["bg"], bordercolor=DARK["border"])
    s.configure("TLabelframe.Label", background=DARK["bg"], foreground=DARK["fg_dim"])
    s.configure("TButton", background=DARK["bg3"], foreground=DARK["fg"],
                bordercolor=DARK["border"], focusthickness=0, padding=(8, 4))
    s.map("TButton", background=[("active", DARK["accent"]), ("pressed", DARK["accent_active"])],
          foreground=[("active", "#ffffff")])
    s.configure("TEntry", fieldbackground=DARK["bg2"], foreground=DARK["fg"],
                insertcolor=DARK["fg"], bordercolor=DARK["border"])
    s.map("TEntry", fieldbackground=[("focus", DARK["bg3"])])
    s.configure("TCheckbutton", background=DARK["bg"], foreground=DARK["fg"])
    s.map("TCheckbutton", background=[("active", DARK["bg"])],
          indicatorcolor=[("selected", DARK["accent"]), ("!selected", DARK["bg3"])])
    s.configure("Treeview", background=DARK["bg2"], fieldbackground=DARK["bg2"],
                foreground=DARK["fg"], bordercolor=DARK["border"], rowheight=24)
    s.configure("Treeview.Heading", background=DARK["bg3"], foreground=DARK["fg"],
                bordercolor=DARK["border"], padding=(4, 4))
    s.map("Treeview", background=[("selected", DARK["sel"])],
          foreground=[("selected", "#ffffff")])
    s.map("Treeview.Heading", background=[("active", DARK["border"])])
    s.configure("TScrollbar", background=DARK["bg3"], troughcolor=DARK["bg"],
                bordercolor=DARK["bg"], arrowcolor=DARK["fg"])
    s.map("TScrollbar", background=[("active", DARK["border"])])
    s.configure("TSeparator", background=DARK["border"])


def dark_menu(parent, **kw):
    return tk.Menu(parent, bg=DARK["bg2"], fg=DARK["fg"],
                   activebackground=DARK["sel"], activeforeground="#ffffff",
                   relief="flat", bd=0, **kw)


def dark_text(widget):
    widget.configure(bg=DARK["bg2"], fg=DARK["fg"], insertbackground=DARK["fg"],
                     relief="flat", borderwidth=0, highlightthickness=1,
                     highlightbackground=DARK["border"], highlightcolor=DARK["accent"])


class LogWriter:
    def __init__(self, q): self.q = q
    def write(self, s):
        if s and s.strip():
            self.q.put(("log", s.rstrip()))
    def flush(self): pass


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        root.title("PUBG Manager — Steam Account Switcher")
        root.geometry("980x620")
        root.minsize(820, 480)
        apply_dark_theme(root)
        self._build_menu()
        self._build_ui()
        self.refresh_tree()
        self.root.after(100, self.pump)
        self.root.after(400, self.act_sync)
        self.root.after(30_000, self._tick_ban)
        self.log("PUBG Manager готов. Двойной клик по аккаунту — свойства, ПКМ — меню.")

    # ---------------- UI ----------------
    def _build_menu(self):
        m = dark_menu(self.root)
        fm = dark_menu(m, tearoff=0)
        fm.add_command(label="Импорт аккаунтов (JSON)…", command=self.act_import)
        fm.add_command(label="Импорт из Steam (залогиненные аккаунты)…", command=self.act_import_steam)
        fm.add_separator()
        fm.add_command(label="Выход", command=self.root.destroy)
        m.add_cascade(label="Файл", menu=fm)

        am = dark_menu(m, tearoff=0)
        am.add_command(label="Добавить по токену…", accelerator="Ctrl+N", command=self.act_add_token)
        am.add_command(label="Добавить по логину/паролю…", command=self.act_login)
        am.add_command(label="Добавить из maFile…", command=self.act_add_mafile)
        am.add_separator()
        am.add_command(label="Привязать maFile…", command=self.act_bind)
        am.add_command(label="Отвязать maFile", command=self.act_unbind)
        am.add_separator()
        am.add_command(label="Удалить аккаунт…", accelerator="Del", command=self.act_remove)
        am.add_command(label="Свойства…", accelerator="Enter", command=self.act_props)
        am.add_separator()
        am.add_command(label="Пометить баном 24ч", command=self.act_ban_24h)
        am.add_command(label="Пометить баном 72ч", command=self.act_ban_72h)
        am.add_command(label="Пометить баном…", command=self.act_ban_custom)
        am.add_command(label="Снять метку бана", command=self.act_unban)
        m.add_cascade(label="Аккаунты", menu=am)

        sm = dark_menu(m, tearoff=0)
        sm.add_command(label="Переключить Steam на аккаунт", accelerator="Ctrl+S", command=self.act_switch)
        sm.add_separator()
        sm.add_command(label="Синхронизировать токены из Steam", command=self.act_sync)
        sm.add_command(label="Проверить токены (Steam API)", command=self.act_check_tokens)
        sm.add_command(label="Перевыпустить токен", command=self.act_refresh)
        sm.add_command(label="Диагностика…", command=self.act_doctor)
        m.add_cascade(label="Steam", menu=sm)

        gm = dark_menu(m, tearoff=0)
        gm.add_command(label="Код Steam Guard…", accelerator="Ctrl+K", command=self.act_code)
        gm.add_command(label="Подтверждения…", command=self.act_conf)
        m.add_cascade(label="Guard", menu=gm)

        hm = dark_menu(m, tearoff=0)
        hm.add_command(label="О программе", command=self.act_about)
        m.add_cascade(label="Справка", menu=hm)
        self.root.config(menu=m)

        self.root.bind("<Control-n>", lambda e: self.act_add_token())
        self.root.bind("<Control-s>", lambda e: self.act_switch())
        self.root.bind("<Control-k>", lambda e: self.act_code())
        self.root.bind("<Delete>", lambda e: self.act_remove())

    def _build_ui(self):
        bar = ttk.Frame(self.root, padding=(6, 4))
        bar.pack(fill="x")
        for text, cmd in (("＋ Добавить", self.act_add_token),
                          ("🗑 Удалить", self.act_remove),
                          ("🔄 Переключить Steam", self.act_switch),
                          ("🔍 Токены", self.act_check_tokens),
                          ("🔑 Код Guard", self.act_code),
                          ("✅ Подтверждения", self.act_conf)):
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=2)

        cols = ("name", "steamid", "persona", "guard", "ban", "token", "added")
        heads = ("Имя", "SteamID", "Persona", "Guard", "Бан", "Токен", "Добавлен")
        widths = (140, 140, 160, 50, 120, 100, 100)
        wrap = ttk.Frame(self.root)
        wrap.pack(fill="both", expand=True, padx=6)
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, heads, widths):
            self.tree.heading(c, text=h)
            self.tree.column(c, width=w, anchor="w" if c in ("name", "persona") else "center")
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.tag_configure("noguard", foreground="#7d8590")
        self.tree.tag_configure("banned", background="#4a2222")
        self.tree.tag_configure("ban_shadow", background="#4a3f22")
        self.tree.tag_configure("ban_ready", background="#224a22")
        self.tree.bind("<Double-1>", lambda e: self.act_props())
        self.tree.bind("<Return>", lambda e: self.act_props())
        self.tree.bind("<Button-3>", self._ctx_menu)

        self.ctx = dark_menu(self.root, tearoff=0)
        for label, cmd in (("Свойства…", self.act_props),
                           ("Переключить Steam", self.act_switch),
                           ("Код Steam Guard…", self.act_code),
                           ("Подтверждения…", self.act_conf),
                           (None, None),
                           ("Привязать maFile…", self.act_bind),
                           ("Отвязать maFile", self.act_unbind),
                           (None, None),
                           ("Пометить баном 24ч", self.act_ban_24h),
                           ("Пометить баном 72ч", self.act_ban_72h),
                           ("Пометить баном…", self.act_ban_custom),
                           ("Снять метку бана", self.act_unban),
                           (None, None),
                           ("Удалить…", self.act_remove)):
            if label is None:
                self.ctx.add_separator()
            else:
                self.ctx.add_command(label=label, command=cmd)

        lf = ttk.LabelFrame(self.root, text="Журнал", padding=2)
        lf.pack(fill="x", padx=6, pady=(4, 0))
        self.logbox = tk.Text(lf, height=8, state="disabled", font=("Consolas", 9),
                              background="#101418", foreground="#c8d0d8")
        lsb = ttk.Scrollbar(lf, orient="vertical", command=self.logbox.yview)
        self.logbox.configure(yscrollcommand=lsb.set)
        self.logbox.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")

        self.status_var = tk.StringVar()
        ttk.Label(self.root, textvariable=self.status_var, anchor="w",
                  padding=(8, 3)).pack(fill="x")
        self.status_ready()

    def _ctx_menu(self, e):
        iid = self.tree.identify_row(e.y)
        if iid:
            self.tree.selection_set(iid)
            self.ctx.post(e.x_root, e.y_root)

    # ---------------- инфраструктура ----------------
    def log(self, msg: str):
        self.q.put(("log", msg))

    def _log(self, msg: str):
        self.logbox.configure(state="normal")
        self.logbox.insert("end", datetime.now().strftime("%H:%M:%S ") + msg + "\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def status_ready(self):
        n = len(core.load_store())
        self.status_var.set(f"Аккаунтов: {n}   |   Steam: {core.find_steam_path()}")

    def pump(self):
        try:
            while True:
                kind, *rest = self.q.get_nowait()
                if kind == "log":
                    self._log(rest[0])
                elif kind == "cb":
                    rest[0]()
                elif kind == "done":
                    self.busy = False
                    self.status_ready()
                    res, done = rest
                    if done:
                        done(res)
                elif kind == "err":
                    self.busy = False
                    self.status_ready()
                    msg, quiet = rest
                    self._log("[!] " + msg)
                    if not quiet:
                        messagebox.showerror("Ошибка", msg)
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def run_bg(self, fn, done=None, quiet=False):
        if self.busy:
            self.log("[!] дождитесь завершения текущей операции")
            return
        self.busy = True
        self.status_var.set("выполняется…")
        def worker():
            try:
                with contextlib.redirect_stdout(LogWriter(self.q)):
                    res = fn()
                self.q.put(("done", res, done))
            except BaseException as e:
                self.q.put(("err", f"{type(e).__name__}: {e}", quiet))
        threading.Thread(target=worker, daemon=True).start()

    def ask_code_sync(self, prompt: str, ma=None):
        ev = threading.Event()
        box = {}
        initial = sg.steam_code(ma["shared_secret"]) if ma and ma.get("shared_secret") else ""
        shown = prompt + (f"\nКод из maFile: {initial}" if initial else "")
        def ask():
            box["code"] = simpledialog.askstring("Steam Guard", shown, parent=self.root,
                                                 initialvalue=initial)
            ev.set()
        self.q.put(("cb", ask))
        ev.wait(300)
        return box.get("code")

    def selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("PUBG Manager", "Выберите аккаунт в списке.")
            return None
        return core.find_rec(core.load_store(), sel[0])

    def refresh_tree(self):
        self.tree.delete(*self.tree.get_children())
        for r in core.load_store():
            state, bmsg = core.ban_status(r)
            tags = []
            if not r.get("mafile"):
                tags.append("noguard")
            if state == "active":
                tags.append("banned")
            elif state == "shadow":
                tags.append("ban_shadow")
            elif state == "ready":
                tags.append("ban_ready")
            self.tree.insert("", "end", iid=r["name"], tags=tuple(tags), values=(
                r["name"], r.get("steamid", ""), r.get("persona", ""),
                "✔" if r.get("mafile") else "—", bmsg, self._token_brief(r),
                (r.get("added") or "")[:10]))
        self.status_ready()

    def _token_brief(self, rec: dict) -> str:
        """aud + сколько дней осталось: только разбор JWT, без запросов в Steam."""
        return core._token_brief(rec)

    def _tick_ban(self):
        if not self.root.winfo_exists():
            return
        recs = {r["name"]: r for r in core.load_store()}
        for iid in self.tree.get_children():
            r = recs.get(iid)
            if not r:
                continue
            state, bmsg = core.ban_status(r)
            cur = list(self.tree.item(iid, "values"))
            if len(cur) >= 5 and cur[4] != bmsg:
                cur[4] = bmsg
                self.tree.item(iid, values=cur)
                tags = []
                if not r.get("mafile"):
                    tags.append("noguard")
                if state == "active":
                    tags.append("banned")
                elif state == "shadow":
                    tags.append("ban_shadow")
                elif state == "ready":
                    tags.append("ban_ready")
                self.tree.item(iid, tags=tuple(tags))
        self.root.after(30_000, self._tick_ban)

    # ---------------- действия ----------------
    def act_add_token(self):
        AddTokenDialog(self)

    def act_login(self):
        LoginDialog(self)

    def act_add_mafile(self):
        path = filedialog.askopenfilename(title="SDA maFile",
                                          filetypes=[("Steam maFile", "*.maFile"), ("Все файлы", "*.*")])
        if not path:
            return
        def work():
            ma = sg.load_mafile(path)
            sess = ma.get("Session") or {}
            token, name = sess.get("RefreshToken"), ma.get("account_name")
            if not token or not name:
                raise ValueError("в maFile нет Session.RefreshToken/account_name — "
                                 "используйте «Добавить по токену»")
            rec = core._new_record(name, token, None, sess.get("SteamID"))
            recs = core.load_store()
            if any(r["name"] == rec["name"] for r in recs):
                raise ValueError(f"{rec['name']} уже в сторе")
            core._bind_mafile(rec, path)
            recs.append(rec)
            core.save_store(recs)
            return rec["name"]
        self.run_bg(work, done=lambda n: (self.refresh_tree(), self.log(f"[+] добавлен {n}")))

    def act_import(self):
        path = filedialog.askopenfilename(title="JSON с аккаунтами", filetypes=[("JSON", "*.json")])
        if not path:
            return
        def work():
            data = json.load(open(path, encoding="utf-8"))
            data = data if isinstance(data, list) else [data]
            recs = core.load_store()
            known = {r["name"] for r in recs}
            n = 0
            for d in data:
                rec = core._new_record(d["name"], d["token"], d.get("persona"), d.get("steamid"))
                if rec["name"] in known:
                    print(f"[=] пропуск {rec['name']} (уже есть)")
                    continue
                recs.append(rec)
                known.add(rec["name"])
                n += 1
            core.save_store(recs)
            return n
        self.run_bg(work, done=lambda n: (self.refresh_tree(), self.log(f"[+] импортировано: {n}")))

    def act_import_steam(self):
        if not messagebox.askyesno(
                "Импорт из Steam",
                "Прочитать аккаунты, уже залогиненные в Steam на этом ПК?\n\n"
                "Токены расшифровываются из local.vdf (DPAPI).\n"
                "Это только чтение — существующие аккаунты и файлы Steam не меняются."):
            return
        def work():
            _, lu, lv = core.steam_paths(NS)
            found = core.extract_steam_accounts(lu, lv)
            recs = core.load_store()
            known = {r["name"] for r in recs}
            n = 0
            for rec in found:
                if rec["name"] in known:
                    print(f"[=] пропуск {rec['name']} (уже в сторе)")
                    continue
                recs.append(rec)
                known.add(rec["name"])
                n += 1
            core.save_store(recs)
            return n
        self.run_bg(work, done=lambda n: (self.refresh_tree(),
                                          self.log(f"[+] импортировано из Steam: {n}")))

    def act_bind(self):
        rec = self.selected()
        if not rec:
            return
        path = filedialog.askopenfilename(title=f"maFile для {rec['name']}",
                                          filetypes=[("Steam maFile", "*.maFile"), ("Все файлы", "*.*")])
        if not path:
            return
        def work():
            recs = core.load_store()
            r = core.find_rec(recs, rec["name"])
            core._bind_mafile(r, path)
            core.save_store(recs)
            return r["name"]
        self.run_bg(work, done=lambda n: (self.refresh_tree(), self.log(f"[+] maFile привязан: {n}")))

    def act_unbind(self):
        rec = self.selected()
        if not rec:
            return
        if not rec.get("mafile"):
            messagebox.showinfo("PUBG Manager", f"{rec['name']}: maFile не привязан.")
            return
        def work():
            recs = core.load_store()
            r = core.find_rec(recs, rec["name"])
            p = os.path.join(HERE, r["mafile"])
            if os.path.exists(p):
                os.remove(p)
            r["mafile"] = None
            core.save_store(recs)
            return r["name"]
        self.run_bg(work, done=lambda n: (self.refresh_tree(), self.log(f"[+] maFile отвязан: {n}")))

    def act_remove(self):
        rec = self.selected()
        if rec:
            RemoveDialog(self, rec)

    def act_switch(self, name: str = None, skip_confirm: bool = False, force: bool = False):
        rec = core.find_rec(core.load_store(), name) if name else self.selected()
        if not rec:
            return
        if not skip_confirm and not messagebox.askyesno(
                "Переключение Steam",
                f"Переключить Steam на {rec['name']}?\n\n"
                "Steam будет закрыт и запущен заново."):
            return

        def work():
            steam_dir, lu, lv = core.steam_paths(NS)
            records = core.load_store()
            r = core.find_rec(records, rec["name"])
            # 0) забрать из local.vdf токен, который Steam мог ротировать сам
            if core.harvest_localvdf(records, lv):
                core.save_store(records)
            # 1) проверить токен ДО перезапуска Steam, иначе пользователь
            #    получит окно "пароль + Steam Guard" без объяснения причины
            if not force:
                res = core.check_token(r)
                if not res["ok"]:
                    return {"state": "dead", "reason": res.get("reason"),
                            "hint": res.get("hint", ""), "name": r["name"]}
            core.kill_steam(False, steam_dir)
            r = core.find_rec(core.load_store(), rec["name"])
            print(f"== injecting {r['name']} ({r['steamid']}) ==")
            core.inject_loginusers(lu, r["steamid"], r["name"],
                                   r.get("persona") or r["name"], False)
            core.inject_accounts(core.config_vdf_path(steam_dir), r["name"], r["steamid"], False)
            core.inject_localvdf(lv, r["name"], r["token"], False)
            core.set_autologin(r["name"], False)
            since = int(time.time())
            core.launch_steam(steam_dir, False)
            out = core.watch_steam_login(steam_dir, since, 45)
            out["name"] = r["name"]
            if out["state"] != "ok":
                core.cleanup_after_failed_login(steam_dir, r["name"])
            # клиент мог записать свой device-bound токен - сохраняем его
            records2 = core.load_store()
            if core.harvest_localvdf(records2, lv, quiet=True):
                core.save_store(records2)
                print("[+] токен, который записал Steam после входа, сохранён в store")
            return out

        def done(r):
            state = r.get("state")
            if state == "dead":
                hint = r.get("hint") or "токен недействителен"
                choice = messagebox.askyesnocancel(
                    "Токен не подходит клиенту",
                    f"{r['name']}: {hint}\n\n"
                    "Да  — войти по логину и паролю (Guard-код из maFile), потом переключить\n"
                    "Нет — переключить принудительно (Steam попросит пароль вручную)\n"
                    "Отмена — ничего не делать")
                if choice is True:
                    LoginDialog(self, account=core.find_rec(core.load_store(), r["name"]),
                                then_switch=True)
                elif choice is False:
                    self.log(f"[!] {r['name']}: принудительное переключение с мёртвым токеном")
                    self.act_switch(r["name"], skip_confirm=True, force=True)
                else:
                    self.log(f"[!] {r['name']}: токен мёртв, переключение отменено")
                return
            if state == "ok":
                self.refresh_tree()
                self.log(f"[+] Steam вошёл в {r['name']} автоматически")
                return
            if state == "credentials":
                self.log(f"[!] Steam показал окно входа: токен не принят клиентом "
                         f"({r.get('detail','')})")
                if messagebox.askyesno(
                        "Steam просит пароль",
                        "Steam открыл окно входа — ни токен, ни код Guard из maFile не подошли.\n\n"
                        "Войти по логину и паролю через менеджер?"):
                    LoginDialog(self, account=core.find_rec(core.load_store(), r["name"]),
                                then_switch=True)
                return
            self.refresh_tree()
            self.log(f"[!] результат логина: {state} — {r.get('detail','')}")

        self.run_bg(work, done=done)

    def act_sync(self):
        def work():
            records = core.load_store()
            _, _, lv = core.steam_paths(NS)
            changed = core.harvest_localvdf(records, lv)
            if changed:
                core.save_store(records)
            return changed

        self.run_bg(work, done=lambda ch: (
            self.refresh_tree(),
            self.log(f"[+] токенов обновлено из local.vdf: {len(ch)}" if ch
                     else "[=] новых токенов в local.vdf нет")))

    def act_check_tokens(self):
        def work():
            out = []
            for r in core.load_store():
                res = core.check_token(r)
                out.append((r["name"], res["ok"], res.get("reason"), res.get("hint", "")))
                print(f"[{'+' if res['ok'] else '!'}] {r['name']}: "
                      + ("client-токен, можно переключаться" if res["ok"]
                         else f"не годится ({res.get('reason')}): {res.get('hint','')}"))
            return out

        def done(out):
            self.refresh_tree()
            bad = [o for o in out if not o[1]]
            if bad:
                messagebox.showwarning(
                    "Проверка токенов",
                    "Не годятся для клиента (нужен вход по паролю):\n\n" +
                    "\n".join(f"• {n}: {why}" for n, ok, why, h in bad))
            else:
                messagebox.showinfo("Проверка токенов",
                                    "Все токены client-типа - переключение без пароля.")

        self.run_bg(work, done=done)

    def act_refresh(self):
        rec = self.selected()
        if not rec:
            return

        def work():
            records = core.load_store()
            r = core.find_rec(records, rec["name"])
            res = st.check(r["token"], r["steamid"])
            if res["ok"]:
                r["token"] = res["refresh_token"] or r["token"]
                r["token_source"] = "rotated"
                core.save_store(records)
            return res

        def done(res):
            self.refresh_tree()
            if res["ok"]:
                cur = core.find_rec(core.load_store(), rec["name"])
                self.log(f"[+] токен {rec['name']} перевыпущен: {st.describe(cur['token'])}")
            else:
                self.log(f"[!] {rec['name']}: {st.eresult(res['eresult'])} — нужен вход по паролю")

        self.run_bg(work, done=done)

    def act_doctor(self):
        self.run_bg(lambda: core.cmd_doctor(SimpleNamespace(offline=False)))

    def act_code(self):
        rec = self.selected()
        if not rec:
            return
        if not rec.get("mafile"):
            messagebox.showinfo("PUBG Manager", "Сначала привяжите maFile (Аккаунты → Привязать maFile).")
            return
        ma = sg.load_mafile(os.path.join(HERE, rec["mafile"]))
        CodeDialog(self, rec, ma)

    def act_conf(self):
        rec = self.selected()
        if not rec:
            return
        if not rec.get("mafile"):
            messagebox.showinfo("PUBG Manager", "Сначала привяжите maFile (Аккаунты → Привязать maFile).")
            return
        ma = sg.load_mafile(os.path.join(HERE, rec["mafile"]))
        if not ma.get("identity_secret"):
            messagebox.showerror("PUBG Manager", "В maFile нет identity_secret.")
            return
        ConfDialog(self, rec, ma)

    def act_props(self):
        rec = self.selected()
        if rec:
            PropsDialog(self, rec)

    def act_ban_24h(self):
        rec = self.selected()
        if not rec:
            return
        def work():
            recs = core.load_store()
            r = core.find_rec(recs, rec["name"])
            r["banned_at"] = datetime.now().isoformat(timespec="seconds")
            r["ban_hours"] = 24
            core.save_store(recs)
            _, msg = core.ban_status(r)
            return r["name"], msg
        def done(res):
            n, msg = res
            self.refresh_tree()
            self.log(f"[+] {n}: бан 24ч → {msg}")
        self.run_bg(work, done=done)

    def act_ban_72h(self):
        rec = self.selected()
        if not rec:
            return
        def work():
            recs = core.load_store()
            r = core.find_rec(recs, rec["name"])
            r["banned_at"] = datetime.now().isoformat(timespec="seconds")
            r["ban_hours"] = 72
            core.save_store(recs)
            _, msg = core.ban_status(r)
            return r["name"], msg
        def done(res):
            n, msg = res
            self.refresh_tree()
            self.log(f"[+] {n}: бан 72ч → {msg}")
        self.run_bg(work, done=done)

    def act_ban_custom(self):
        rec = self.selected()
        if rec:
            BanDialog(self, rec)

    def act_unban(self):
        rec = self.selected()
        if not rec:
            return
        def work():
            recs = core.load_store()
            r = core.find_rec(recs, rec["name"])
            had = r.pop("banned_at", None)
            r.pop("ban_hours", None)
            core.save_store(recs)
            return r["name"], had
        def done(res):
            n, had = res
            self.refresh_tree()
            self.log(f"[+] {n}: метка бана снята" if had else f"[=] {n}: метки бана не было")
        self.run_bg(work, done=done)

    def act_about(self):
        messagebox.showinfo("О программе",
                            "PUBG Manager (share edition)\n\n"
                            "Менеджер Steam-аккаунтов:\n"
                            "инъекция refresh-токена (DPAPI / local.vdf / loginusers.vdf),\n"
                            "проверка токена в Steam API и контроль автологина,\n"
                            "вход по логину/паролю, SDA maFile (Guard-коды, подтверждения).\n\n"
                            "Запускать от пользователя Windows, под которым работает Steam.")


# ---------------- диалоги ----------------
class AddTokenDialog(tk.Toplevel):
    def __init__(self, app: App):
        super().__init__(app.root)
        self.app = app
        self.title("Добавить аккаунт по токену")
        self.geometry("560x300")
        self.resizable(False, False)
        self.configure(bg=DARK["bg"])
        self.transient(app.root)
        self.grab_set()
        f = ttk.Frame(self, padding=10)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="Логин аккаунта (account name):").grid(row=0, column=0, sticky="w")
        self.name = ttk.Entry(f, width=40)
        self.name.grid(row=1, column=0, sticky="we", pady=(0, 8))
        ttk.Label(f, text="Refresh token (JWT, ey…):").grid(row=2, column=0, sticky="w")
        self.token = tk.Text(f, height=7, width=60, font=("Consolas", 9))
        dark_text(self.token)
        self.token.grid(row=3, column=0, sticky="we", pady=(0, 8))
        bf = ttk.Frame(f)
        bf.grid(row=4, column=0, sticky="e", pady=(10, 0))
        ttk.Button(bf, text="Отмена", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(bf, text="Добавить", command=self.ok).pack(side="right")
        f.columnconfigure(0, weight=1)
        self.name.focus_set()

    def ok(self):
        name = self.name.get().strip()
        token = self.token.get("1.0", "end").strip()
        if not name or not token:
            messagebox.showwarning("PUBG Manager", "Заполните логин и токен.", parent=self)
            return
        self.destroy()
        def work():
            rec = core._new_record(name, token)
            recs = core.load_store()
            if any(r["name"] == rec["name"] for r in recs):
                raise ValueError(f"{rec['name']} уже в сторе")
            recs.append(rec)
            core.save_store(recs)
            return rec["name"]
        self.app.run_bg(work, done=lambda n: (self.app.refresh_tree(),
                                              self.app.log(f"[+] добавлен {n}")))


class LoginDialog(tk.Toplevel):
    """
    Вход по логину/паролю -> свежий refresh-токен с IP этого ПК.

    maFile подставляется автоматически (привязанный к аккаунту или найденный
    по логину в mafiles//Downloads), поэтому Guard-код вводится сам.
    """
    def __init__(self, app: App, account: dict = None, then_switch: bool = False):
        super().__init__(app.root)
        self.app = app
        self.account = account
        self.then_switch = then_switch
        self.title("Вход по логину/паролю")
        self.geometry("600x330")
        self.resizable(False, False)
        self.configure(bg=DARK["bg"])
        self.transient(app.root)
        self.grab_set()
        f = ttk.Frame(self, padding=10)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="Логин:").grid(row=0, column=0, sticky="w")
        self.name = ttk.Entry(f, width=40)
        self.name.grid(row=1, column=0, columnspan=2, sticky="we", pady=(0, 6))
        ttk.Label(f, text="Пароль:").grid(row=2, column=0, sticky="w")
        self.pwd = ttk.Entry(f, width=40, show="*")
        self.pwd.grid(row=3, column=0, columnspan=2, sticky="we", pady=(0, 6))
        ttk.Label(f, text="maFile (Guard-код вводится автоматически):").grid(
            row=4, column=0, columnspan=2, sticky="w")
        mf = ttk.Frame(f)
        mf.grid(row=5, column=0, columnspan=2, sticky="we", pady=(0, 6))
        self.mafile = ttk.Entry(mf)
        self.mafile.pack(side="left", fill="x", expand=True)
        ttk.Button(mf, text="Обзор…", command=self.browse).pack(side="left", padx=(6, 0))
        ttk.Button(mf, text="Найти", command=self.autofind).pack(side="left", padx=(4, 0))
        self.hint = tk.StringVar(value="")
        ttk.Label(f, textvariable=self.hint, style="Dim.TLabel").grid(
            row=6, column=0, columnspan=2, sticky="w")
        ttk.Label(f, text="Пароль нужен один раз: Steam выдаст токен с IP этого ПК,\n"
                          "дальше переключение идёт без пароля (пока токен жив).",
                  style="Dim.TLabel").grid(row=7, column=0, columnspan=2, sticky="w")
        bf = ttk.Frame(f)
        bf.grid(row=8, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(bf, text="Отмена", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(bf, text="Войти", command=self.ok).pack(side="right")
        f.columnconfigure(0, weight=1)

        if account:
            self.name.insert(0, account["name"])
            p = core.resolve_mafile(account["name"], account)
            if p:
                self.mafile.insert(0, p)
                self.hint.set(f"Guard-код: {os.path.basename(p)}")
            self.pwd.focus_set()
        else:
            self.name.focus_set()
        self.name.bind("<FocusOut>", lambda e: self.autofind())
        self.name.bind("<Return>", lambda e: self.pwd.focus_set())

    def autofind(self):
        """Подставляет maFile по логину, если поле пустое."""
        if self.mafile.get().strip():
            return
        name = self.name.get().strip().lower()
        p = core.resolve_mafile(name) if name else None
        if p:
            self.mafile.insert(0, p)
            self.hint.set(f"Guard-код: {os.path.basename(p)}")
        elif name:
            self.hint.set("maFile не найден — код Guard придётся ввести вручную")

    def browse(self):
        p = filedialog.askopenfilename(title="SDA maFile", parent=self,
                                       filetypes=[("Steam maFile", "*.maFile"), ("Все файлы", "*.*")])
        if p:
            self.mafile.delete(0, "end")
            self.mafile.insert(0, p)
            self.hint.set(f"Guard-код: {os.path.basename(p)}")

    def ok(self):
        name, pwd = self.name.get().strip().lower(), self.pwd.get()
        mpath = self.mafile.get().strip()
        if not name or not pwd:
            messagebox.showwarning("PUBG Manager", "Заполните логин и пароль.", parent=self)
            return
        if mpath and not os.path.exists(mpath):
            messagebox.showwarning("PUBG Manager", "maFile не найден.", parent=self)
            return
        self.destroy()

        def work():
            return core._login_and_store(name, pwd, mpath or None,
                                         ask_code=self.app.ask_code_sync, log=print)

        def done(r):
            rec, existed = r
            self.app.refresh_tree()
            self.app.log(f"[+] {'токен обновлён' if existed else 'добавлен'} {rec['name']}: "
                         f"свежий токен с IP этого ПК ({st.describe(rec['token'])})")
            if self.then_switch:
                self.app.act_switch(rec["name"], skip_confirm=True, force=True)

        self.app.run_bg(work, done=done)


class RemoveDialog(tk.Toplevel):
    def __init__(self, app: App, rec: dict):
        super().__init__(app.root)
        self.app = app
        self.rec = rec
        self.title("Удалить аккаунт")
        self.geometry("460x190")
        self.resizable(False, False)
        self.configure(bg=DARK["bg"])
        self.transient(app.root)
        self.grab_set()
        f = ttk.Frame(self, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text=f"Удалить аккаунт {rec['name']} ({rec['steamid']})?",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.steam = tk.BooleanVar(value=True)
        ttk.Checkbutton(f, text="Также удалить из Steam (loginusers.vdf, ConnectCache\n"
                                "в local.vdf, автологин) и удалить копию maFile",
                        variable=self.steam).pack(anchor="w", pady=8)
        bf = ttk.Frame(f)
        bf.pack(fill="x", pady=(6, 0))
        ttk.Button(bf, text="Отмена", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(bf, text="Удалить", command=self.ok).pack(side="right")

    def ok(self):
        also_steam = self.steam.get()
        rec = self.rec
        self.destroy()
        def work():
            if also_steam:
                sd, lu, lv = core.steam_paths(NS)
                core.remove_loginusers(lu, rec["steamid"], False)
                core.remove_accounts(core.config_vdf_path(sd), rec["name"], False)
                core.remove_localvdf(lv, rec["name"], False)
                core.clear_autologin_if(rec["name"], False)
            if rec.get("mafile"):
                p = os.path.join(HERE, rec["mafile"])
                if os.path.exists(p):
                    os.remove(p)
                    print(f"  удалён {p}")
            recs = [r for r in core.load_store() if r["name"] != rec["name"]]
            core.save_store(recs)
            return rec["name"]
        self.app.run_bg(work, done=lambda n: (self.app.refresh_tree(),
                                              self.app.log(f"[+] удалён {n}")))


class CodeDialog(tk.Toplevel):
    def __init__(self, app: App, rec: dict, ma: dict):
        super().__init__(app.root)
        self.title(f"Steam Guard — {rec['name']}")
        self.geometry("320x180")
        self.resizable(False, False)
        self.configure(bg=DARK["bg"])
        self.transient(app.root)
        self.ma = ma
        f = ttk.Frame(self, padding=14)
        f.pack(fill="both", expand=True)
        self.code = tk.StringVar()
        self.left = tk.StringVar()
        ttk.Label(f, textvariable=self.code, font=("Consolas", 30, "bold")).pack()
        ttk.Label(f, textvariable=self.left, style="Dim.TLabel").pack(pady=(4, 10))
        ttk.Button(f, text="Копировать", command=self.copy).pack()
        self.tick()

    def tick(self):
        if not self.winfo_exists():
            return
        self.code.set(sg.steam_code(self.ma["shared_secret"]))
        self.left.set(f"обновится через {sg.code_seconds_left()} с")
        self.after(1000, self.tick)

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.code.get())


class ConfDialog(tk.Toplevel):
    def __init__(self, app: App, rec: dict, ma: dict):
        super().__init__(app.root)
        self.app = app
        self.rec = rec
        self.ma = ma
        self.confs = {}
        self.title(f"Подтверждения — {rec['name']}")
        self.geometry("760x400")
        self.configure(bg=DARK["bg"])
        self.transient(app.root)
        f = ttk.Frame(self, padding=8)
        f.pack(fill="both", expand=True)
        cols = ("id", "type", "summary", "time")
        self.tree = ttk.Treeview(f, columns=cols, show="headings", selectmode="extended")
        for c, h, w in zip(cols, ("ID", "Тип", "Описание", "Время"), (140, 140, 330, 130)):
            self.tree.heading(c, text=h)
            self.tree.column(c, width=w)
        self.tree.pack(fill="both", expand=True)
        bf = ttk.Frame(f)
        bf.pack(fill="x", pady=(8, 0))
        ttk.Button(bf, text="Обновить", command=self.reload).pack(side="left")
        ttk.Button(bf, text="Принять выбранные", command=lambda: self.respond(True)).pack(side="left", padx=6)
        ttk.Button(bf, text="Принять все", command=lambda: self.respond(True, all_=True)).pack(side="left")
        ttk.Button(bf, text="Отклонить выбранные", command=lambda: self.respond(False)).pack(side="left", padx=6)
        ttk.Button(bf, text="Закрыть", command=self.destroy).pack(side="right")
        self.reload()

    def reload(self):
        self.app.run_bg(
            lambda: sg.list_confirmations(
                self.ma, self.rec["token"],
                on_new_token=lambda t: core._save_rotated(self.rec, t)),
            done=self.fill, quiet=True)

    def fill(self, confs):
        if not self.winfo_exists():
            return
        self.tree.delete(*self.tree.get_children())
        self.confs = {}
        for c in confs:
            self.confs[c["id"]] = c
            ts = datetime.fromtimestamp(c["timestamp"]).strftime("%d.%m %H:%M") if c.get("timestamp") else ""
            self.tree.insert("", "end", iid=c["id"], values=(
                c["id"], c.get("headline", ""),
                " / ".join(c.get("summary", [])), ts))
        if not confs:
            self.app.log("[=] подтверждений нет")

    def respond(self, accept: bool, all_: bool = False):
        ids = list(self.confs) if all_ else list(self.tree.selection())
        if not ids:
            return
        def work():
            ok = 0
            for cid in ids:
                c = self.confs[cid]
                if sg.respond_confirmation(self.ma, cid, c["nonce"], accept,
                                           self.rec["token"],
                                           on_new_token=lambda t: core._save_rotated(self.rec, t)):
                    ok += 1
                    print(f"[{'+' if accept else '-'}] {cid}")
            return ok
        self.app.run_bg(work, done=lambda n: (self.app.log(f"[+] обработано: {n}"), self.reload()),
                        quiet=True)


class PropsDialog(tk.Toplevel):
    def __init__(self, app: App, rec: dict):
        super().__init__(app.root)
        self.app = app
        self.rec = rec
        self.title(f"Свойства — {rec['name']}")
        self.geometry("640x440")
        self.configure(bg=DARK["bg"])
        self.transient(app.root)
        f = ttk.Frame(self, padding=12)
        f.pack(fill="both", expand=True)
        try:
            tok_info = st.describe(rec["token"])
        except Exception:
            tok_info = "битый токен"
        mp = rec.get("mafile") or core.resolve_mafile(rec["name"], rec)
        _, bmsg = core.ban_status(rec)
        rows = [
            ("Логин", rec["name"]),
            ("SteamID64", rec.get("steamid", "")),
            ("Persona", rec.get("persona", "")),
            ("maFile", mp or "не найден"),
            ("Токен", tok_info),
            ("Источник токена", rec.get("token_source", "-")),
            ("Бан", bmsg),
            ("Добавлен", rec.get("added", "")),
        ]
        info = ttk.Frame(f)
        info.pack(fill="x")
        for i, (k, v) in enumerate(rows):
            ttk.Label(info, text=k + ":", style="Dim.TLabel").grid(row=i, column=0, sticky="w")
            ttk.Label(info, text=str(v)).grid(row=i, column=1, sticky="w", padx=(8, 0))

        self.check_var = tk.StringVar(value="")
        ttk.Label(f, textvariable=self.check_var, style="Dim.TLabel").pack(anchor="w", pady=(6, 0))

        bf = ttk.Frame(f)
        bf.pack(fill="x", pady=8)
        ttk.Button(bf, text="Открыть профиль", command=self.open_profile).pack(side="left")
        ttk.Button(bf, text="Проверить токен", command=self.check_token).pack(side="left", padx=6)
        ttk.Button(bf, text="Копировать токен", command=self.copy_token).pack(side="left", padx=6)
        self.show_tok = tk.BooleanVar(value=False)
        ttk.Checkbutton(bf, text="Показать токен", variable=self.show_tok,
                        command=self.toggle_token).pack(side="left", padx=6)

        ttk.Label(f, text="Refresh token:").pack(anchor="w")
        self.tok = tk.Text(f, height=6, font=("Consolas", 9), state="disabled")
        dark_text(self.tok)
        self.tok.pack(fill="both", expand=True)
        self.toggle_token()

    def toggle_token(self):
        self.tok.configure(state="normal")
        self.tok.delete("1.0", "end")
        self.tok.insert("1.0", self.rec["token"] if self.show_tok.get()
                        else "••• скрыто •••")
        self.tok.configure(state="disabled")

    def copy_token(self):
        self.clipboard_clear()
        self.clipboard_append(self.rec["token"])
        self.app.log(f"[+] токен {self.rec['name']} скопирован в буфер")

    def check_token(self):
        self.check_var.set("проверяем токен в Steam…")
        rec = core.find_rec(core.load_store(), self.rec["name"])

        def work():
            return core.check_token(rec)

        def done(res):
            self.app.refresh_tree()
            if res["ok"]:
                self.check_var.set(f"✔ client-токен ({st.describe(rec['token'])})")
            else:
                self.check_var.set(f"✖ {res.get('hint','')}")

        self.app.run_bg(work, done=done, quiet=True)

    def open_profile(self):
        webbrowser.open(f"https://steamcommunity.com/profiles/{self.rec['steamid']}")


class BanDialog(tk.Toplevel):
    def __init__(self, app: App, rec: dict):
        super().__init__(app.root)
        self.app = app
        self.rec = rec
        self.title(f"Бан — {rec['name']}")
        self.geometry("440x220")
        self.resizable(False, False)
        self.configure(bg=DARK["bg"])
        self.transient(app.root)
        self.grab_set()
        f = ttk.Frame(self, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="Часов бана:").grid(row=0, column=0, sticky="w")
        self.hours = ttk.Entry(f, width=10)
        self.hours.insert(0, "24")
        self.hours.grid(row=0, column=1, sticky="w", pady=4)
        ttk.Label(f, text="Начало бана (ISO, пусто = сейчас):").grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.at = ttk.Entry(f)
        self.at.grid(row=2, column=0, columnspan=2, sticky="we", pady=4)
        ttk.Label(f, text="Пример: 2026-11-15T00:54",
                  style="Dim.TLabel").grid(row=3, column=0, columnspan=2, sticky="w")
        bf = ttk.Frame(f)
        bf.grid(row=4, column=0, columnspan=2, sticky="e", pady=(14, 0))
        ttk.Button(bf, text="Отмена", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(bf, text="OK", command=self.ok).pack(side="right")
        f.columnconfigure(1, weight=1)
        self.hours.focus_set()

    def ok(self):
        try:
            hours = int(self.hours.get().strip())
        except ValueError:
            messagebox.showwarning("PUBG Manager", "Часы — целое число.", parent=self)
            return
        at_txt = self.at.get().strip()
        if at_txt:
            try:
                when = datetime.fromisoformat(at_txt)
            except ValueError:
                messagebox.showwarning("PUBG Manager",
                                       "ISO формат: YYYY-MM-DDTHH:MM", parent=self)
                return
        else:
            when = datetime.now()
        rec = self.rec
        self.destroy()
        def work():
            recs = core.load_store()
            r = core.find_rec(recs, rec["name"])
            r["banned_at"] = when.isoformat(timespec="seconds")
            r["ban_hours"] = hours
            core.save_store(recs)
            _, msg = core.ban_status(r)
            return r["name"], msg
        def done(res):
            n, msg = res
            self.app.refresh_tree()
            self.app.log(f"[+] {n}: бан {hours}ч от {when.isoformat(timespec='minutes')} → {msg}")
        self.app.run_bg(work, done=done)


def main():
    root = tk.Tk()
    App(root)
    if "--smoke" in os.sys.argv:
        root.after(1200, root.destroy)
    root.mainloop()


if __name__ == "__main__":
    main()
