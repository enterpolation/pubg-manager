#!/usr/bin/env python3
"""
steam_login.py - вход Steam: по логину/паролю и по refresh-токену.

Два пути:

  login_with_password() - полный вход по паролю с ЭТОГО компьютера.
    Зачем: refresh-токены из maFile/injector привязаны к IP выдачи (ip_subject),
    и Steam отвечает AccessDenied с чужого IP. Вход по паролю выдаёт СВЕЖИЙ
    refresh-токен с текущим IP -> API/client работают без пароля.

  login_with_token() - проверка/использование уже сохранённого refresh-токена
    без пароля и Guard. Именно так Steam-клиент и делает: refresh -> access.
    Если Steam ответил 15/63 - токен мёртв, нужен один вход по паролю.

Flow по паролю (IAuthenticationService):
  1. GetPasswordRSAPublicKey(account_name)      -> RSA mod/exp
  2. RSA PKCS1v15 encrypt(password)             -> base64
  3. BeginAuthSessionViaCredentials(website_id="Client", persistence=1)
  4. если нужен Guard-код: TOTP из maFile (shared_secret) или ручной ввод
     (UpdateAuthSessionWithSteamGuardCode), с повтором на новом окне TOTP
  5. PollAuthSessionStatus                      -> refresh_token + access_token

Возвращает dict: name, steamid, token (refresh, aud=client), access_token.
"""
import base64
import time

import requests
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import steamguard as sg
import steamtokens as st

API = "https://api.steampowered.com/IAuthenticationService"
TIMEOUT = 20
POLL_TIMEOUT = 180          # всего ждём подтверждения до 3 минут
DEVICE_NAME = "pubg_manager"

# EAuthSessionGuardType
GUARD_EMAIL_CODE = 2
GUARD_DEVICE_CODE = 3
GUARD_DEVICE_CONFIRM = 4
GUARD_EMAIL_CONFIRM = 5


class LoginError(Exception):
    """Ошибка входа; eresult - код Steam (если ответ пришёл от API)."""

    def __init__(self, msg: str, eresult=None):
        super().__init__(msg)
        self.eresult = eresult


def _post(method: str, data: dict) -> dict:
    if method == "GetPasswordRSAPublicKey":      # этот эндпоинт только GET
        r = requests.get(f"{API}/{method}/v1", params=data, timeout=TIMEOUT,
                         headers={"User-Agent": st.UA})
    else:
        r = requests.post(f"{API}/{method}/v1", data=data, timeout=TIMEOUT,
                          headers={"User-Agent": st.UA})
    er = r.headers.get("x-eresult")
    em = r.headers.get("x-error_message")
    try:
        er_int = int(er)
    except (TypeError, ValueError):
        er_int = None
    if r.status_code != 200 or (er and er != "1"):
        msg = f"{method}: HTTP {r.status_code}, {st.eresult(er)}"
        if em:
            msg += f", {em}"
        h = st.hint(er)
        if h:
            msg += f" - {h}"
        raise LoginError(msg + f": {r.text[:200]}", er_int)
    j = r.json()
    return j.get("response", j)


def _rsa_encrypt(password: str, mod_hex: str, exp_hex: str) -> str:
    pub = rsa.RSAPublicNumbers(int(exp_hex, 16), int(mod_hex, 16)).public_key()
    blob = pub.encrypt(password.encode("utf-8"), padding.PKCS1v15())
    return base64.b64encode(blob).decode()


def _guard_types(begin: dict) -> list:
    out = []
    for c in (begin.get("allowed_confirmations") or []):
        try:
            out.append(int(c.get("confirmation_type") or 0))
        except (TypeError, ValueError):
            continue
    return out


def login_with_password(account_name: str, password: str,
                        mafile: dict = None, ask_code=None, log=print) -> dict:
    """
    mafile   : SDA maFile dict (shared_secret) - Guard-код вводится автоматически.
    ask_code : callable(prompt)->str для ручного ввода кода (письмо/приложение),
               если maFile нет. По умолчанию кода нет -> ошибка.
    """
    account_name = account_name.strip().lower()
    if not password:
        raise LoginError("пустой пароль: Steam не примет пустую строку")

    k = _post("GetPasswordRSAPublicKey", {"account_name": account_name})
    if not k.get("publickey_mod"):
        raise LoginError(f"нет RSA-ключа для {account_name} (аккаунт не существует?)")
    enc = _rsa_encrypt(password, k["publickey_mod"], k["publickey_exp"])
    log("[1/4] RSA-ключ получен, пароль зашифрован")

    begin = _post("BeginAuthSessionViaCredentials", {
        "account_name": account_name,
        "encrypted_password": enc,
        "encryption_timestamp": k.get("timestamp", ""),
        "persistence": 1,
        "website_id": "Client",
        "device_friendly_name": DEVICE_NAME,
        "platform_type": 1,            # 1=SteamClient -> aud ["client","web","renew","derive"]
        "language": "english",
    })
    client_id, request_id = begin["client_id"], begin["request_id"]
    steamid = str(begin.get("steamid", ""))
    log(f"[2/4] сессия создана: steamid={steamid}")

    if begin.get("captcha_gid"):
        raise LoginError("Steam требует капчу — войдите один раз вручную в клиент Steam "
                         "с этого IP, затем повторите")

    types = _guard_types(begin)
    has_secret = bool(mafile and mafile.get("shared_secret"))

    if GUARD_DEVICE_CODE in types or GUARD_EMAIL_CODE in types:
        is_device = GUARD_DEVICE_CODE in types
        time.sleep(2)          # дать сессии устояться перед отправкой кода

        def send_code(code: str):
            _post("UpdateAuthSessionWithSteamGuardCode", {
                "client_id": client_id, "steamid": steamid,
                "code": code.strip(),
                "code_type": GUARD_DEVICE_CODE if is_device else GUARD_EMAIL_CODE,
            })

        if is_device and has_secret:
            # до 3 попыток: Steam считает код протухшим на границе окна TOTP,
            # а также отвечает 11/15/65/88 на "сессия ещё не готова"
            last_err = None
            for attempt in range(3):
                code = (sg.steam_code(mafile["shared_secret"]) if attempt == 0
                        else sg.wait_next_code(mafile["shared_secret"]))
                log(f"[3/4] Guard-код из maFile: {code}"
                    + (f" (попытка {attempt + 1})" if attempt else ""))
                try:
                    send_code(code)
                    last_err = None
                    break
                except LoginError as e:
                    last_err = e
                    wait = sg.code_seconds_left() + 1
                    if attempt < 2:
                        log(f"[3/4] Steam не принял код ({e}); ждём {wait} с и берём следующий")
                        time.sleep(wait)
            if last_err:
                raise LoginError(f"Steam не принял Guard-код из maFile: {last_err}. "
                                 f"Проверьте, что maFile от этого аккаунта и время на ПК верное")
        elif ask_code:
            prompt = ("Код Steam Guard (аутентификатор):" if is_device
                      else "Код из письма Steam:")
            code = ask_code(prompt)
            if not code:
                raise LoginError("код не введён")
            send_code(code)
        elif is_device:
            raise LoginError("Steam просит код аутентификатора, а maFile не привязан: "
                             "укажите maFile (shared_secret) или введите код вручную")
        else:
            raise LoginError("Steam просит код из письма: нужен ручной ввод или maFile")
        log("[3/4] Guard-код отправлен")
    elif GUARD_DEVICE_CONFIRM in types or GUARD_EMAIL_CONFIRM in types:
        log("[3/4] подтвердите вход в мобильном приложении Steam / по почте…")
    else:
        log("[3/4] подтверждение не требуется")

    interval = max(1, int(begin.get("interval", 5)))
    deadline = time.time() + POLL_TIMEOUT
    last = None
    while time.time() < deadline:
        time.sleep(interval)
        p = _post("PollAuthSessionStatus", {"client_id": client_id, "request_id": request_id})
        last = p
        if p.get("refresh_token"):
            tok = p["refresh_token"]
            log("[4/4] вход выполнен, свежий refresh-токен получен (IP этого ПК)")
            if not st.is_client_token(tok):
                log(f"[i] внимание: у нового токена aud={st.audiences(tok)}")
            return {"name": p.get("account_name") or account_name,
                    "steamid": str(p.get("steamid") or steamid),
                    "token": tok,
                    "access_token": p.get("access_token", "")}
    tail = f" (последний ответ: {str(last)[:160]})" if last else ""
    raise LoginError("время ожидания подтверждения истекло — подтвердите вход "
                     "в приложении Steam и повторите" + tail)


def login_with_token(refresh_token: str, steamid: str = None, log=print) -> dict:
    """Проверка пригодности сохранённого токена для клиента Steam (без сети).

    Критерий - aud содержит "client". Токены веб-сессии (aud web/renew/derive,
    как в maFile) клиент не принимает: их нельзя обменять на client-токен по
    WebAPI (GenerateAccessTokenForApp требует аутентифицированного CM и
    отвечает 63/15 независимо от состояния токена). Поэтому для клиента нужен
    вход по логину/паролю - он сразу выдаёт client-токен.

    Возвращает dict: name, steamid, token, client_ready, aud.
    """
    sid = str(steamid or st.steamid_of(refresh_token) or "")
    if not sid:
        raise LoginError("не удалось определить steamid из токена")
    try:
        aud = st.audiences(refresh_token)
    except st.TokenError as e:
        raise LoginError(f"токен не разбирается: {e}")
    if st.is_expired(refresh_token):
        raise LoginError("токен истёк: нужен вход по паролю (login)")
    if "client" not in aud:
        raise LoginError(f"токен веб-сессии (aud={aud}): клиент Steam его не примет, "
                         f"нужен вход по паролю (login --name ...)")
    log("[+] токен клиентский (aud содержит client) - можно инжектить в клиент")
    return {"name": "", "steamid": sid, "token": refresh_token,
            "client_ready": True, "aud": aud, "access_token": "", "rotated": False}


if __name__ == "__main__":
    import argparse, getpass, json
    ap = argparse.ArgumentParser(description="Steam login: password -> fresh token")
    ap.add_argument("--name", required=True)
    ap.add_argument("--password")
    ap.add_argument("--mafile", help="SDA maFile для автоматического Guard-кода")
    ap.add_argument("-o", "--output", help="записать результат в JSON")
    args = ap.parse_args()
    pwd = args.password or getpass.getpass(f"password for {args.name}: ")
    ma = sg.load_mafile(args.mafile) if args.mafile else None
    res = login_with_password(args.name, pwd, ma, ask_code=input)
    print(json.dumps({k: v for k, v in res.items() if k != "access_token"}, indent=2))
    if args.output:
        json.dump(res, open(args.output, "w", encoding="utf-8"), indent=2)
        print(f"[+] -> {args.output}")
