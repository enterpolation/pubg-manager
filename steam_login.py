#!/usr/bin/env python3
"""
steam_login.py - полный вход Steam по логину/паролю с ЭТОГО компьютера.

Зачем: refresh-токены из maFile/injector привязаны к IP выдачи (ip_subject),
и Steam API отвечает AccessDenied с чужого IP. Вход по паролю выдаёт СВЕЖИЙ
refresh-токен с текущим IP -> API работает, аккаунт полностью рабочий локально.

Flow (IAuthenticationService):
  1. GetPasswordRSAPublicKey(account_name)      -> RSA mod/exp
  2. RSA PKCS1v15 encrypt(password)             -> base64
  3. BeginAuthSessionViaCredentials(website_id="Client", persistence=1)
  4. если нужен Guard-код: TOTP из maFile (shared_secret) или ручной ввод
     (UpdateAuthSessionWithSteamGuardCode, code_type 'd'/'e')
  5. PollAuthSessionStatus                      -> refresh_token + access_token

Возвращает dict: name, steamid, token (refresh), access_token.
"""
import base64, json, time
import requests
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import serialization

import steamguard as sg

API = "https://api.steampowered.com/IAuthenticationService"
TIMEOUT = 20
POLL_TIMEOUT = 180          # всего ждём подтверждения до 3 минут
DEVICE_NAME = "pubg_manager"


class LoginError(Exception):
    pass


def _post(method: str, data: dict) -> dict:
    if method == "GetPasswordRSAPublicKey":      # этот эндпоинт только GET
        r = requests.get(f"{API}/{method}/v1", params=data, timeout=TIMEOUT)
    else:
        r = requests.post(f"{API}/{method}/v1", data=data, timeout=TIMEOUT)
    er = r.headers.get("x-eresult")
    if r.status_code != 200 or (er and er != "1"):
        raise LoginError(f"{method}: HTTP {r.status_code}, EResult {er}: {r.text[:200]}")
    j = r.json()
    return j.get("response", j)


def _rsa_encrypt(password: str, mod_hex: str, exp_hex: str) -> str:
    pub = rsa.RSAPublicNumbers(int(exp_hex, 16), int(mod_hex, 16)).public_key()
    blob = pub.encrypt(password.encode("utf-8"), padding.PKCS1v15())
    return base64.b64encode(blob).decode()


def login_with_password(account_name: str, password: str,
                        mafile: dict = None, ask_code=None, log=print) -> dict:
    """
    mafile   : SDA maFile dict (shared_secret) — Guard-код вводится автоматически.
    ask_code : callable(prompt)->str для ручного ввода кода (письмо/приложение),
               если maFile нет. По умолчанию кода нет -> ошибка.
    """
    account_name = account_name.lower()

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

    confs = begin.get("allowed_confirmations") or []
    types = [c.get("confirmation_type") for c in confs]
    # EAuthSessionGuardType: 2=EmailCode, 3=DeviceCode(TOTP), 4=DeviceConfirmation(push), 5=EmailConfirmation
    if 3 in types or 2 in types:
        is_device = 3 in types
        time.sleep(2)          # дать сессии устояться перед отправкой кода

        def send_code(code: str):
            _post("UpdateAuthSessionWithSteamGuardCode", {
                "client_id": client_id, "steamid": steamid,
                "code": code.strip(), "code_type": 3 if is_device else 2,
            })

        if is_device and mafile and mafile.get("shared_secret"):
            code = sg.steam_code(mafile["shared_secret"])
            log(f"[3/4] Guard-код из maFile: {code}")
            try:
                send_code(code)
            except LoginError as e:
                if "EResult 11" in str(e) or "EResult 88" in str(e):
                    # код мог протухнуть / сессия не готова: ждём новое окно TOTP
                    wait = sg.code_seconds_left() + 1
                    log(f"[3/4] повтор кода через {wait} с ({e})")
                    time.sleep(wait)
                    send_code(sg.steam_code(mafile["shared_secret"]))
                else:
                    raise
        elif ask_code:
            prompt = ("Код Steam Guard (аутентификатор):" if is_device
                      else "Код из письма Steam:")
            code = ask_code(prompt)
            if not code:
                raise LoginError("код не введён")
            send_code(code)
        else:
            raise LoginError("нужен Guard-код: привяжите maFile или введите код вручную")
        log("[3/4] Guard-код отправлен")
    elif 4 in types or 5 in types:
        log("[3/4] подтвердите вход в мобильном приложении Steam / почте…")
    else:
        log("[3/4] подтверждение не требуется")

    interval = max(1, int(begin.get("interval", 5)))
    deadline = time.time() + POLL_TIMEOUT
    while time.time() < deadline:
        time.sleep(interval)
        p = _post("PollAuthSessionStatus", {"client_id": client_id, "request_id": request_id})
        if p.get("refresh_token"):
            log("[4/4] вход выполнен, свежий refresh-токен получен (IP этого ПК)")
            return {"name": p.get("account_name") or account_name,
                    "steamid": str(p.get("steamid") or steamid),
                    "token": p["refresh_token"],
                    "access_token": p.get("access_token", "")}
    raise LoginError("время ожидания подтверждения истекло")


def _jwt_payload(token: str) -> dict:
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


def login_with_token(refresh_token: str, steamid: str = None, log=print) -> dict:
    """Вход по существующему refresh-токену БЕЗ пароля и Guard-кода.

    GenerateAccessTokenForApp принимает refresh-токен и выдаёт access-токен.
    Если токен привязан к чужому IP (ip_subject) или протух — Steam ответит
    AccessDenied/InvalidToken: тогда нужен одноразовый вход по паролю
    (login_with_password) для свежего токена с IP этого ПК.
    """
    sid = str(steamid or _jwt_payload(refresh_token).get("sub", ""))
    if not sid:
        raise LoginError("не удалось определить steamid из токена")
    r = requests.post(f"{API}/GenerateAccessTokenForApp/v1",
                      data={"steamid": sid, "refresh_token": refresh_token}, timeout=TIMEOUT)
    er = r.headers.get("x-eresult")
    if r.status_code != 200 or (er and er != "1"):
        raise LoginError(f"GenerateAccessTokenForApp: HTTP {r.status_code}, EResult {er}: "
                         f"{r.text[:200]} (токен IP-bound/протух — нужен вход по паролю)")
    j = r.json().get("response", {})
    access = j.get("access_token", "")
    if not access:
        raise LoginError("Steam не выдал access-токен по refresh-токену (IP-bound/протух)")
    log("[+] refresh-токен принят БЕЗ пароля, access-токен получен")
    return {"name": _jwt_payload(refresh_token).get("aud", ""),
            "steamid": sid, "token": refresh_token, "access_token": access}


if __name__ == "__main__":
    import argparse, getpass, json
    ap = argparse.ArgumentParser(description="Steam login by password -> fresh refresh token")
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
