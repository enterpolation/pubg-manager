#!/usr/bin/env python3
"""
selftest.py - проверки pubg_manager без Steam-логина (оффлайн) и с ним (--live).

    python selftest.py           # оффлайн: DPAPI, ключи ConnectCache, инъекция
                                 # в loginusers.vdf/local.vdf, разбор JWT, TOTP
    python selftest.py --live    # + реальные запросы к Steam API по токенам store

Ничего в Steam не пишет: все файловые тесты идут во временной папке.
"""
import base64
import json
import os
import re
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import manager as core          # noqa: E402
import steamguard as sg         # noqa: E402
import steamtokens as st        # noqa: E402

FAILED = []
PASSED = []


def test(fn):
    def wrapper():
        try:
            fn()
        except Exception as e:
            import traceback
            FAILED.append((fn.__name__, traceback.format_exc()))
            print(f"[FAIL] {fn.__name__}: {type(e).__name__}: {e}")
        else:
            PASSED.append(fn.__name__)
            print(f"[ok]   {fn.__name__}")
    wrapper.__name__ = fn.__name__
    return wrapper


def tmpdir():
    d = tempfile.mkdtemp(prefix="pm_selftest_")
    return d


# ---------- DPAPI / ConnectCache ----------
@test
def test_dpapi_roundtrip():
    for name in ("darren417372", "systemkk", "a"):
        blob = core.dpapi_encrypt(b"hello world" * 10, name.encode())
        assert core.dpapi_decrypt(blob, name.encode()) == b"hello world" * 10
        # чужой entropy расшифровать нельзя
        try:
            core.dpapi_decrypt(blob, (name + "x").encode())
        except OSError:
            pass
        else:
            raise AssertionError("decrypt with wrong entropy must fail")


@test
def test_connectcache_key_vectors():
    # ключи, реально записанные Steam в local.vdf (проверено на этой машине)
    assert core.connectcache_key("darren417372") == "be1b41991"
    assert core.connectcache_key("solar_nov") == "a0644ad71"
    assert core.connectcache_key("chriisr69") == "b821325c1"
    assert core.connectcache_key("SYSTEMKK") == core.connectcache_key("systemkk")


@test
def test_steam_written_blob_decrypts():
    """Главная проверка схемы: блоб, который записал сам Steam, должен читаться."""
    lv = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Steam", "local.vdf")
    cache = core.read_connectcache(lv)
    if not cache:
        print("      (local.vdf не найден - тест на реальных блобах пропущен)")
        return
    names = {r["name"] for r in core.load_store()}
    import glob
    for p in glob.glob(os.path.join(os.path.expanduser("~"), "Downloads", "*.maFile")):
        try:
            names.add((sg.load_mafile(p).get("account_name") or "").lower())
        except Exception:
            continue
    found = 0
    for name in sorted(n for n in names if n):
        blob = cache.get(core.connectcache_key(name))
        if not blob:
            continue
        tok = core.dpapi_decrypt(bytes.fromhex(blob), name.encode()).decode()
        assert tok.startswith("ey"), "steam blob must contain a JWT"
        assert st.steamid_of(tok), "token must carry sub (steamid)"
        found += 1
        print(f"      {name}: Steam-блоб расшифрован ({st.describe(tok)})")
    assert found > 0, "ни один блоб Steam не расшифровался - схема DPAPI неверна"


# ---------- loginusers.vdf ----------
@test
def test_loginusers_inject_and_remove():
    d = tmpdir()
    try:
        path = os.path.join(d, "loginusers.vdf")
        with open(path, "w", encoding="utf-8") as f:
            f.write('"users"\n{\n\t"76561198000000001"\n\t{\n'
                    '\t\t"AccountName"\t\t"old"\n\t\t"MostRecent"\t\t"1"\n\t}\n}\n')
        core.inject_loginusers(path, "76561198591655286", "darren417372", "Persona", False)
        text = open(path, encoding="utf-8").read()
        assert '"76561198591655286"' in text
        assert text.count('"MostRecent"\t\t"1"') == 1, "ровно один MostRecent=1"
        assert text.count("\t\t\"MostRecent\"") >= 2
        # Steam пишет "AutoLogin" (см. loginusers.vdf.bak); старые версии - "AllowAutoLogin"
        assert re.search(r'"(?:Allow)?AutoLogin"\t\t"1"', text), "нужен AutoLogin=1"
        assert '"RememberPassword"\t\t"1"' in text
        assert re.search(r'"timestamp"\t\t"\d+"', text, re.I), "нужен timestamp"
        # повторная инъекция того же аккаунта не плодит блоки
        core.inject_loginusers(path, "76561198591655286", "darren417372", "Persona", False)
        text = open(path, encoding="utf-8").read()
        assert text.count('"76561198591655286"') == 1
        core.remove_loginusers(path, "76561198591655286", False)
        text = open(path, encoding="utf-8").read()
        assert '"76561198591655286"' not in text
    finally:
        shutil.rmtree(d, ignore_errors=True)


@test
def test_loginusers_repairs_missing_root():
    """Файл без корня "users" Steam не читает (уносит в .error) - инъекция чинит."""
    d = tmpdir()
    try:
        path = os.path.join(d, "loginusers.vdf")
        with open(path, "w", encoding="utf-8") as f:
            f.write('\t"76561198000000001"\n\t{\n\t\t"AccountName"\t\t"old"\n\t}\n}\n')
        core.inject_loginusers(path, "76561198591655286", "darren417372", "Persona", False)
        text = open(path, encoding="utf-8").read()
        assert text.startswith('"users"\n{\n'), "корень users должен быть восстановлен"
        assert text.count('"76561198000000001"') == 1
        assert text.count('"76561198591655286"') == 1
        assert text.count("{") == text.count("}") == 3
    finally:
        shutil.rmtree(d, ignore_errors=True)


@test
def test_config_vdf_accounts_map():
    """Без Accounts -> <имя> -> SteamID клиент логинится как [U:1:0] и получает Invalid Password."""
    d = tmpdir()
    try:
        path = os.path.join(d, "config.vdf")
        src = ('"InstallConfigStore"\r\n{\r\n\t"Software"\r\n\t{\r\n\t\t"Valve"\r\n\t\t{\r\n\t\t\t"Steam"\r\n'
               '\t\t\t{\r\n\t\t\t\t"Accounts"\r\n\t\t\t\t{\r\n\t\t\t\t\t"old"\r\n\t\t\t\t\t{\r\n'
               '\t\t\t\t\t\t"SteamID"\t\t"76561198000000001"\r\n\t\t\t\t\t}\r\n\t\t\t\t}\r\n'
               '\t\t\t\t"CellIDServerOverride"\t\t"7"\r\n\t\t\t}\r\n\t\t}\r\n\t}\r\n}\r\n')
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(src)
        core.inject_accounts(path, "darren417372", "76561198591655286", False)
        raw = open(path, newline="").read()
        assert "\n" in raw and raw.count("\r") == raw.count("\n"), "переносы как в исходном файле"
        assert re.search(r'"Accounts"\r\n\t{4}\{\r\n\t{5}"darren417372"\r\n\t{5}\{\r\n'
                         r'\t{6}"SteamID"\t\t"76561198591655286"\r\n\t{5}\}', raw)
        assert '"old"' in raw and '"CellIDServerOverride"' in raw, "чужие ключи не трогаем"
        assert raw.count("{") == raw.count("}") == 7
        core.inject_accounts(path, "darren417372", "76561198591655287", False)
        raw = open(path, newline="").read()
        assert raw.count('"darren417372"') == 1 and "76561198591655287" in raw
        assert raw.count("{") == raw.count("}") == 7, "повторная инъекция не плодит блоки"
        core.remove_accounts(path, "darren417372", False)
        raw = open(path, newline="").read()
        assert raw == src, "после удаления файл должен вернуться к исходному"
        # файла нет - создаётся каркас
        os.remove(path)
        core.inject_accounts(path, "newacc", "76561198000000009", False)
        raw = open(path, newline="").read()
        assert raw.count("{") == raw.count("}") == 6 and '"newacc"' in raw
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------- local.vdf ----------
@test
def test_localvdf_inject_replaces_and_keeps_others():
    d = tmpdir()
    try:
        path = os.path.join(d, "local.vdf")
        other_key = core.connectcache_key("otherguy")
        with open(path, "w", encoding="utf-8") as f:
            f.write(core.localvdf_skeleton(other_key, "aa" * 20))
        token = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiI3NjU2MTE5ODU5MTY1NTI4NiJ9.sig"
        name = "darren417372"
        core.inject_localvdf(path, name, token, False)
        cache = core.read_connectcache(path)
        key = core.connectcache_key(name)
        assert key in cache and other_key in cache, "старая запись должна остаться"
        assert core.dpapi_decrypt(bytes.fromhex(cache[key]), name.encode()).decode() == token
        # повторная инъекция - без дублей и с новым токеном
        token2 = token[:-3] + "abc"
        core.inject_localvdf(path, name, token2, False)
        cache = core.read_connectcache(path)
        text = open(path, encoding="utf-8").read()
        assert text.count(f'"{key}"') == 1
        assert core.dpapi_decrypt(bytes.fromhex(cache[key]), name.encode()).decode() == token2
    finally:
        shutil.rmtree(d, ignore_errors=True)


@test
def test_harvest_localvdf_prefers_newer_token():
    d = tmpdir()
    try:
        path = os.path.join(d, "local.vdf")
        old = make_jwt({"sub": "76561198591655286", "exp": int(time.time()) + 100})
        new = make_jwt({"sub": "76561198591655286", "exp": int(time.time()) + 10_000})
        rec = {"name": "darren417372", "steamid": "76561198591655286",
               "token": old, "token_source": "manual"}
        blob = core.dpapi_encrypt(new.encode(), rec["name"].encode())
        with open(path, "w", encoding="utf-8") as f:
            f.write(core.localvdf_skeleton(core.connectcache_key(rec["name"]), blob.hex()))
        changed = core.harvest_localvdf([rec], path, quiet=True)
        assert changed == ["darren417372"], changed
        assert rec["token"] == new and rec["token_source"] == "local.vdf"
        # более старый токен в local.vdf не должен затирать свежий
        old_blob = core.dpapi_encrypt(old.encode(), rec["name"].encode())
        with open(path, "w", encoding="utf-8") as f:
            f.write(core.localvdf_skeleton(core.connectcache_key(rec["name"]), old_blob.hex()))
        assert core.harvest_localvdf([rec], path, quiet=True) == []
        assert rec["token"] == new
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------- store ----------
@test
def test_store_roundtrip_and_find():
    d = tmpdir()
    old = core.STORE
    try:
        core.STORE = os.path.join(d, "accounts.json")
        assert core.load_store() == []
        rec = core._new_record("acct1", make_jwt({"sub": "76561198849871629", "exp": 2_000_000_000}))
        core.save_store([rec])
        assert core.load_store()[0]["name"] == "acct1"
        assert core.find_rec(core.load_store(), "ACCT1")["steamid"] == "76561198849871629"
        with open(core.STORE, "w", encoding="utf-8") as f:
            f.write("{broken")
        assert core.load_store() == [], "битый store не должен ронять приложение"
    finally:
        core.STORE = old
        shutil.rmtree(d, ignore_errors=True)


# ---------- JWT / EResult ----------
def make_jwt(payload: dict, sig: str = "sig") -> str:
    def b64(b):
        return base64.urlsafe_b64encode(b).decode().rstrip("=")
    head = b64(json.dumps({"typ": "JWT", "alg": "EdDSA"}).encode())
    body = b64(json.dumps(payload).encode())
    return f"{head}.{body}.{sig}"


@test
def test_jwt_helpers():
    tok = make_jwt({"sub": "76561198591655286", "aud": ["client", "web", "renew", "derive"],
                    "exp": int(time.time()) + 3600, "ip_subject": "1.2.3.4"})
    assert st.steamid_of(tok) == "76561198591655286"
    assert st.is_client_token(tok) and st.is_derivable(tok)
    assert "client" in st.describe(tok) and "ip=1.2.3.4" in st.describe(tok)
    web = make_jwt({"sub": "1", "aud": ["web", "renew", "derive"], "exp": int(time.time()) + 60})
    assert not st.is_client_token(web) and st.is_derivable(web)
    expired = make_jwt({"sub": "1", "aud": ["client"], "exp": int(time.time()) - 10})
    assert st.is_expired(expired) and not st.is_expired(tok)
    for bad in ("", "abc", "a.b"):
        try:
            st.payload(bad)
        except st.TokenError:
            pass
        else:
            raise AssertionError(f"{bad!r} должен считаться битым")


@test
def test_eresult_messages():
    assert "AccessDenied" in st.eresult(15)
    assert "AccountLogonDenied" in st.eresult(63)
    assert st.hint(15) and st.hint(63)
    assert st.eresult(None).startswith("EResult")


# ---------- Steam Guard ----------
@test
def test_totp_code_shape_and_window():
    secret = base64.b64encode(b"0123456789abcdef").decode()
    t0 = 1_700_000_000
    code = sg.steam_code(secret, t0)
    assert len(code) == 5 and all(c in sg.STEAM_ALPHABET for c in code)
    assert sg.steam_code(secret, t0 + 5) == code, "код не должен меняться внутри окна"
    assert sg.steam_code(secret, t0 + 30) != code, "код должен смениться через 30 с"
    assert 1 <= sg.code_seconds_left(t0) <= 30


@test
def test_confirmation_cookie_fallback():
    """Сессия из maFile мертва -> cookies должны собираться из refresh-токена."""
    ma = {"identity_secret": base64.b64encode(b"x" * 20).decode(),
          "device_id": "android:test", "Session": {"SteamLoginSecure": "stale", "SteamID": "1"}}
    calls = {"derived": 0, "new_token": None}

    def fake_conf_request(ma, cookies, tag, extra=None):
        if cookies.get("steamLoginSecure") == "stale":
            return {"success": False, "message": "Not logged on"}
        return {"success": True, "conf": [{"id": "1"}], "tag": tag}

    prev = sg._conf_request
    sg._conf_request = fake_conf_request
    try:
        def fake_derived(ma, refresh_token=None):
            calls["derived"] += 1
            return {"steamLoginSecure": "fresh", "sessionid": "sid"}, "new-refresh-token"

        sg._derived_cookies = fake_derived
        out = sg.list_confirmations(ma, "old-refresh-token",
                                    on_new_token=lambda t: calls.__setitem__("new_token", t))
        assert out == [{"id": "1"}], out
        assert calls["derived"] == 1 and calls["new_token"] == "new-refresh-token"
        assert ma["Session"]["SteamLoginSecure"] == "fresh"
    finally:
        sg._conf_request = prev


@test
def test_finalize_login_uses_jti_as_nonce():
    """jwt/finalizelogin требует nonce = jti access-токена (иначе step=nonce,error=8)."""
    seen = {}
    access = make_jwt({"jti": "0009_ABC", "sub": "1"})

    class R:
        status_code = 200
        headers = {}
        text = "{}"

        def json(self):
            return {"success": True, "transfer_info": [
                {"url": "https://steamcommunity.com/login/home/",
                 "params": {"steamLoginSecure": "id||tok"}}]}

    def fake_post(url, data=None, timeout=None, headers=None):
        seen["url"], seen["data"] = url, data
        return R()

    prev = st._post
    st._post = fake_post
    try:
        j = st.finalize_login(access, "sid123")
        assert j["success"]
        assert seen["data"]["nonce"] == "0009_ABC"
        assert seen["data"]["access_token"] == access
        assert seen["data"]["sessionid"] == "sid123"
        assert seen["url"].endswith("/jwt/finalizelogin")
    finally:
        st._post = prev



# ---------- вход по паролю ----------
@test
def test_rsa_encrypt_roundtrip():
    """Пароль шифруется тем же RSA/PKCS1v15, что ждёт Steam."""
    import base64
    import steam_login
    from cryptography.hazmat.primitives.asymmetric import rsa, padding

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()
    mod_hex, exp_hex = format(nums.n, "x"), format(nums.e, "x")
    for pwd in ("simple-Pass_123", "пароль с пробелами ", "a"):
        enc = steam_login._rsa_encrypt(pwd, mod_hex, exp_hex)
        blob = base64.b64decode(enc)
        assert len(blob) == key.key_size // 8, "шифротекст должен быть по размеру модуля"
        assert key.decrypt(blob, padding.PKCS1v15()).decode() == pwd


@test
def test_login_error_carries_eresult():
    """EResult 5 (InvalidPassword) должен доехать до вызывающего кода с подсказкой."""
    import steam_login

    class FakeResp:
        status_code = 200
        headers = {"x-eresult": "5"}
        text = '{"response":{"interval":5,"extended_error_message":""}}'

        def json(self):
            return {"response": {"interval": 5}}

    prev = steam_login.requests.post
    steam_login.requests.post = lambda *a, **k: FakeResp()
    try:
        try:
            steam_login._post("BeginAuthSessionViaCredentials", {})
        except steam_login.LoginError as e:
            assert e.eresult == 5, e.eresult
            assert "InvalidPassword" in str(e)
            assert "Steam не различает" in str(e), "нужна подсказка про логин/пароль"
        else:
            raise AssertionError("LoginError не поднялся")
    finally:
        steam_login.requests.post = prev


@test
def test_empty_password_rejected_before_network():
    import steam_login
    prev = steam_login._post
    steam_login._post = lambda *a, **k: (_ for _ in ()).throw(AssertionError("сеть не нужна"))
    try:
        try:
            steam_login.login_with_password("acct", "")
        except steam_login.LoginError as e:
            assert "пустой пароль" in str(e)
        else:
            raise AssertionError("пустой пароль должен отклоняться")
    finally:
        steam_login._post = prev


@test
def test_cli_reports_login_error_without_traceback():
    """Неверный пароль не должен валить CLI трейсбеком."""
    import contextlib
    import io
    import steam_login

    prev_argv = sys.argv
    prev_login = core._login_and_store

    def boom(*a, **k):
        raise steam_login.LoginError(
            "BeginAuthSessionViaCredentials: HTTP 200, EResult 5 (InvalidPassword)",
            5)

    core._login_and_store = boom
    sys.argv = ["manager.py", "login", "--name", "nosuchacct", "--password", "x"]
    out = io.StringIO()
    code = None
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                core.main()
            except SystemExit as e:
                code = e.code
    finally:
        core._login_and_store = prev_login
        sys.argv = prev_argv
    text = out.getvalue()
    assert code == 2, code
    assert "Traceback" not in text, text
    assert "EResult 5" in text, text

# ---------- maFile lookup ----------
@test
def test_find_mafile_by_account_name():
    d = tmpdir()
    try:
        p = os.path.join(d, "some_name.maFile")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"account_name": "target_login", "shared_secret": "x"}, f)
        assert sg.find_mafile("target_login", extra_dirs=[d]) == p
        assert sg.find_mafile("no_such_login", extra_dirs=[d]) is None
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------- логи Steam ----------
@test
def test_watch_steam_login_states():
    d = tmpdir()
    try:
        logs = os.path.join(d, "logs")
        os.makedirs(logs)
        since = time.time() - 1
        with open(os.path.join(logs, "steamui_login.txt"), "w", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [ None ] SetLoginState: "
                    f"WaitingForCredentials - OK\n")
        out = core.watch_steam_login(d, since, timeout=8)
        assert out["state"] == "credentials", out
        since2 = time.time() - 1
        with open(os.path.join(logs, "steamui_login.txt"), "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [ WaitingForLibraryReady ] "
                    f"SetLoginState: Success - OK\n")
        out = core.watch_steam_login(d, since2, timeout=8)
        assert out["state"] == "ok", out
    finally:
        shutil.rmtree(d, ignore_errors=True)


@test
def test_resolve_mafile_prefers_bound_copy():
    d = tmpdir()
    old = core.MAFILES
    try:
        core.MAFILES = os.path.join(d, "mafiles")
        os.makedirs(core.MAFILES)
        bound = os.path.join(core.MAFILES, "acct.maFile")
        with open(bound, "w", encoding="utf-8") as f:
            json.dump({"account_name": "acct", "shared_secret": "x"}, f)
        rec = {"name": "acct", "steamid": "76561198000000001", "mafile": bound}
        assert core.resolve_mafile("acct", rec) == bound
    finally:
        core.MAFILES = old
        shutil.rmtree(d, ignore_errors=True)


# ---------- switch: семантика EResult 63 vs 15 ----------
import contextlib as _ctx


@_ctx.contextmanager
def _patched(mod, **attrs):
    old = {k: getattr(mod, k) for k in attrs}
    for k, v in attrs.items():
        setattr(mod, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(mod, k, v)


def _switch_env(d):
    """store + steam dir + пути во временной папке, аргументы как у CLI."""
    from types import SimpleNamespace
    steam = os.path.join(d, "steam")
    os.makedirs(os.path.join(steam, "logs"), exist_ok=True)
    rec = core._new_record("swtest", make_jwt(
        {"sub": "76561190000000001", "aud": ["client"], "exp": int(time.time()) + 86400}))
    core.save_store([rec])
    args = SimpleNamespace(name="swtest", no_check=False, force=False, dry_run=False,
                           wait=6, steam_dir=steam,
                           local_vdf=os.path.join(d, "local.vdf"),
                           loginusers=os.path.join(d, "loginusers.vdf"),
                           config=os.path.join(d, "config.vdf"),
                           no_launch=False, auto_guard=True, password=None)
    return args, steam


@test
def test_switch_proceeds_with_client_token():
    """client-токен (aud client) инжектится, даже если раньше API отвечал 63."""
    d = tmpdir()
    old_store = core.STORE
    calls = {"kill": 0}
    try:
        core.STORE = os.path.join(d, "accounts.json")
        args, steam = _switch_env(d)
        with _patched(core,
                      check_token=lambda r, save=True: {"ok": True, "reason": "client",
                                                        "aud": ["client"], "hint": ""},
                      kill_steam=lambda dry, sd=None: calls.__setitem__("kill", calls["kill"] + 1),
                      set_autologin=lambda n, dry: None,
                      launch_steam=lambda sd, dry: None,
                      watch_steam_login=lambda sd, since, wait, log=print: {"state": "ok", "detail": "fake"}):
            rc = core.cmd_switch(args)
        assert rc == 0, f"client-токен должен приводить к инъекции, код {rc}"
        assert calls["kill"] == 1
        assert os.path.exists(args.local_vdf), "local.vdf должен быть записан"
        # без Accounts -> имя -> SteamID клиент логинится как [U:1:0] (Invalid Password)
        assert os.path.exists(args.config), "config.vdf Accounts должен быть записан"
        assert '"swtest"' in open(args.config, encoding="utf-8").read()
    finally:
        core.STORE = old_store
        shutil.rmtree(d, ignore_errors=True)


@test
def test_switch_blocks_web_only_token():
    """Веб-токен (aud без client) клиент не примет - Steam не трогаем."""
    d = tmpdir()
    old_store = core.STORE
    calls = {"kill": 0}
    try:
        core.STORE = os.path.join(d, "accounts.json")
        args, _steam = _switch_env(d)
        with _patched(core,
                      check_token=lambda r, save=True: {"ok": False, "reason": "web-only",
                                                        "aud": ["web"], "hint": "web token"},
                      kill_steam=lambda dry, sd=None: calls.__setitem__("kill", calls["kill"] + 1),
                      set_autologin=lambda n, dry: None,
                      launch_steam=lambda sd, dry: None,
                      watch_steam_login=lambda *a, **k: {"state": "ok", "detail": ""}):
            rc = core.cmd_switch(args)
        assert rc == 2, rc
        assert calls["kill"] == 0, "с неподходящим токеном Steam гасить нельзя"
        assert not os.path.exists(args.local_vdf)
    finally:
        core.STORE = old_store
        shutil.rmtree(d, ignore_errors=True)


@test
def test_switch_harvests_client_token_after_login():
    """После входа забираем токен, который Steam записал в local.vdf."""
    d = tmpdir()
    old_store = core.STORE
    try:
        core.STORE = os.path.join(d, "accounts.json")
        args, _steam = _switch_env(d)
        rec = core.load_store()[0]
        fresh = make_jwt({"sub": rec["steamid"], "aud": ["client", "web"],
                          "exp": int(time.time()) + 5_000_000})
        blob = core.dpapi_encrypt(fresh.encode(), rec["name"].encode())
        with open(args.local_vdf, "w", encoding="utf-8") as f:
            f.write(core.localvdf_skeleton(core.connectcache_key(rec["name"]), blob.hex()))
        with _patched(core,
                      check_token=lambda r, save=True: {"ok": True, "reason": "client",
                                                        "aud": ["client"], "hint": ""},
                      kill_steam=lambda dry, sd=None: None,
                      set_autologin=lambda n, dry: None,
                      launch_steam=lambda sd, dry: None,
                      watch_steam_login=lambda *a, **k: {"state": "ok", "detail": "fake"}):
            rc = core.cmd_switch(args)
        assert rc == 0, rc
        assert core.load_store()[0]["token"] == fresh, "токен клиента должен попасть в store"
        assert core.load_store()[0]["token_source"] == "local.vdf"
    finally:
        core.STORE = old_store
        shutil.rmtree(d, ignore_errors=True)


@test
def test_check_token_aud_model():
    """check_token без сети: client-токен ок, веб-токен - нет, истёкший - нет."""
    client = make_jwt({"sub": "76561190000000001", "aud": ["client", "web"],
                       "exp": int(time.time()) + 86400})
    web = make_jwt({"sub": "76561190000000001", "aud": ["web", "renew", "derive"],
                    "exp": int(time.time()) + 86400})
    expired = make_jwt({"sub": "76561190000000001", "aud": ["client"],
                        "exp": int(time.time()) - 100})
    r = core.check_token({"name": "x", "token": client})
    assert r["ok"] and r["reason"] == "client", r
    r = core.check_token({"name": "x", "token": web})
    assert not r["ok"] and r["reason"] == "web-only" and "login" in r["hint"], r
    r = core.check_token({"name": "x", "token": expired})
    assert not r["ok"] and r["reason"] == "expired", r
    r = core.check_token({"name": "x", "token": "not-a-jwt"})
    assert not r["ok"] and r["reason"] == "bad", r


@test
def test_failed_login_stops_retry_loop():
    """После неудачи клиент гасится, иначе он ретраит логин и продлевает лимит."""
    d = tmpdir()
    old_store = core.STORE
    calls = {"kill": 0, "autologin": 0}
    try:
        core.STORE = os.path.join(d, "accounts.json")
        args, _steam = _switch_env(d)
        with _patched(core,
                      check_token=lambda r, save=True: {"ok": True, "reason": "client",
                                                        "aud": ["client"], "hint": ""},
                      kill_steam=lambda dry, sd=None: calls.__setitem__("kill", calls["kill"] + 1),
                      set_autologin=lambda n, dry: None,
                      clear_autologin_if=lambda n, dry: calls.__setitem__("autologin", calls["autologin"] + 1),
                      launch_steam=lambda sd, dry: None,
                      cm_logon_error=lambda sd, since: "LogonFailure Invalid Password",
                      watch_steam_login=lambda *a, **k: {"state": "credentials",
                                                         "detail": "окно входа"}):
            rc = core.cmd_switch(args)
        assert rc == 3, rc
        assert calls["kill"] == 2, f"ожидался kill до инъекции и после неудачи: {calls}"
        assert calls["autologin"] == 1
    finally:
        core.STORE = old_store
        shutil.rmtree(d, ignore_errors=True)


# ---------- live ----------
def run_live():
    print("\n== live: проверка токенов store через Steam API ==")
    records = core.load_store()
    if not records:
        print("[=] store пуст — проверять нечего")
        return
    for r in records:
        res = core.check_token(r)
        print(f"  {r['name']:<18} {'OK' if res['ok'] else st.eresult(res['eresult'])} "
              f"{res.get('hint') or ''}")
    print("\n== live: maFiles в Downloads ==")
    d = os.path.join(os.path.expanduser("~"), "Downloads")
    import glob
    for p in sorted(glob.glob(os.path.join(d, "*.maFile"))):
        try:
            ma = sg.load_mafile(p)
            tok = (ma.get("Session") or {}).get("RefreshToken", "")
            res = st.check(tok, str((ma.get("Session") or {}).get("SteamID") or "")) if tok else {"ok": False, "eresult": 8}
            print(f"  {os.path.basename(p):<28} {'OK' if res['ok'] else st.eresult(res['eresult'])}")
        except Exception as e:
            print(f"  {os.path.basename(p):<28} ошибка: {e}")


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    print(f"== оффлайн-тесты ({len(tests)}) ==")
    for t in tests:
        t()
    print(f"\nитого: {len(PASSED)} ok, {len(FAILED)} fail")
    for name, tb in FAILED:
        print(f"\n--- {name} ---\n{tb}")
    if "--live" in sys.argv:
        try:
            run_live()
        except Exception as e:
            print(f"[!] live-проверка не удалась: {e}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
