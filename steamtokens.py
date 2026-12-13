#!/usr/bin/env python3
"""
steamtokens.py - Steam JWT helpers: decode, health-check, client-token derive, web cookies.

Зачем отдельный модуль:
  * refresh-токен Steam привязан к IP выдачи (claim ip_subject) и к сессии;
    при смене IP / после "Выйти" / после ротации Steam отвечает
    EResult 15 (AccessDenied) или 63 (AccountLogonDenied), а клиент Steam
    показывает окно "введите пароль и код Steam Guard".
  * Проверить токен ДО перезапуска Steam и внятно сказать, что он мёртв,
    дешевле, чем гонять пользователя по окну логина.
  * Steam выдаёт свежий refresh-токен в ответе GenerateAccessTokenForApp
    (ротация) - его нужно сохранять, иначе следующее переключение снова
    упрётся в пароль.
  * maFile хранит только веб-сессию; чтобы подтверждения трейдов/маркета
    работали, cookies надо собирать через
    GenerateAccessTokenForApp -> jwt/finalizelogin (nonce = jti access-токена).

Здесь нет ничего, что пишет на диск - только сеть и разбор JWT.
"""
import base64
import json
import time

import requests

API = "https://api.steampowered.com/IAuthenticationService"
LOGIN = "https://login.steampowered.com"
TIMEOUT = 20
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) pubg_manager"

# --- EResult ---------------------------------------------------------------
ERESULT = {
    0: "Invalid", 1: "OK", 2: "Fail", 3: "NoConnection", 5: "InvalidPassword",
    6: "LoggedInElsewhere", 7: "InvalidProtocolVer", 8: "InvalidParam",
    9: "FileNotFound", 10: "Busy", 11: "InvalidState", 12: "InvalidName",
    13: "InvalidEmail", 14: "DuplicateName", 15: "AccessDenied", 16: "Timeout",
    17: "Banned", 18: "AccountNotFound", 19: "InvalidSteamID",
    20: "ServiceUnavailable", 21: "NotLoggedOn", 22: "Pending",
    23: "EncryptionFailure", 24: "InsufficientPrivilege", 25: "LimitExceeded",
    26: "Revoked", 27: "Expired", 28: "AlreadyRedeemed", 29: "DuplicateRequest",
    31: "IPNotFound", 32: "PersistFailed", 33: "LockingFailed",
    34: "LogonSessionReplaced", 35: "ConnectFailed", 36: "HandshakeFailed",
    37: "IOFailure", 38: "RemoteDisconnect", 40: "Blocked", 41: "Ignored",
    42: "NoMatch", 43: "AccountDisabled", 44: "ServiceReadOnly",
    45: "AccountNotFeatured", 46: "AdministratorOK", 47: "ContentVersion",
    48: "TryAnotherCM", 49: "PasswordRequiredToKickSession",
    50: "AlreadyLoggedInElsewhere", 51: "Suspended", 52: "Cancelled",
    53: "DataCorruption", 54: "DiskFull", 55: "RemoteCallFailed",
    56: "PasswordUnset", 57: "ExternalAccountUnlinked", 58: "PSNTicketInvalid",
    59: "ExternalAccountAlreadyLinked", 60: "RemoteFileConflict",
    61: "IllegalPassword", 62: "SameAsPreviousValue", 63: "AccountLogonDenied",
    64: "CannotUseOldPassword", 65: "InvalidLoginAuthCode",
    66: "AccountLogonDeniedNoMail", 67: "HardwareNotCapableOfIPT",
    68: "IPTInitError", 69: "ParentalControlRestricted",
    70: "FacebookQueryError", 71: "ExpiredLoginAuthCode",
    72: "IPLoginRestrictionFailed", 73: "AccountLockedDown",
    74: "AccountLogonDeniedVerifiedEmailRequired", 75: "NoMatchingURL",
    76: "BadResponse", 77: "RequirePasswordReEntry", 78: "ValueOutOfRange",
    79: "UnexpectedError", 80: "Disabled", 81: "OKSpecial",
    82: "InvalidCEGSubmission", 83: "RestrictedDevice", 84: "RateLimitExceeded",
    85: "AccountLoginDeniedNeedTwoFactor", 86: "ItemDeleted",
    87: "AccountLoginDeniedThrottle", 88: "TwoFactorCodeMismatch",
    89: "TwoFactorActivationCodeMismatch", 90: "AccountAssociatedToMultiplePartners",
    91: "NotModified", 92: "NoMobileDevice", 93: "TimeNotSynced",
    94: "SmsCodeFailed", 95: "AccountLimitExceeded",
    96: "AccountActivityLimitExceeded", 97: "PhoneActivityLimitExceeded",
    98: "RefundToWallet", 99: "EmailSendFailure", 100: "NotSettled",
    101: "NeedCaptcha", 102: "GSLTDenied", 103: "GSOwnerDenied",
    104: "InvalidItemType", 105: "IPBanned", 106: "GSLTExpired",
    107: "InsufficientFunds", 108: "TooManyPending",
    109: "NoSiteLicensesFound", 110: "WGNetworkSendExceeded",
    111: "AccountNotFriends", 112: "LimitedUserAccount",
}

# Что это значит на практике (для сообщений в GUI/CLI).
HINTS = {
    15: "Steam не принял токен: он выдан с другого IP (claim ip_subject), "
        "либо сессия отозвана/ротирована (например, после «Выйти» в Steam). "
        "Нужен один вход по логину и паролю - новый токен будет с IP этого ПК.",
    63: "Steam не отдаёт по этому токену access-токен через API (AccountLogonDenied, "
        "хочет Guard), но клиент Steam такие токены принимает и после входа пишет "
        "в local.vdf свой токен. Менеджер пробует инжект; если клиент попросит код - "
        "он есть в maFile (manager.py code NAME).",
    65: "Неверный код Steam Guard (попробуйте следующий).",
    88: "Неверный код Steam Guard (попробуйте следующий).",
    5:  "Неверный пароль. Steam не различает «нет такого аккаунта» и «неверный пароль», "
        "поэтому проверьте и логин (опечатка/регистр), и пароль. Если пароль точно верный - "
        "он мог быть изменён на аккаунте, либо Steam ограничил вход с этого IP: попробуйте "
        "войти на steamcommunity.com в браузере с того же IP, затем повторите.",
    18: "Аккаунт не найден (опечатка в логине?).",
    43: "Аккаунт заблокирован.",
    51: "Аккаунт в бане/заморожен.",
    84: "Слишком много попыток входа (rate limit). Подождите 15-30 минут.",
    87: "Steam притормаживает вход (throttle). Подождите несколько минут.",
    101: "Steam требует капчу: войдите один раз в браузере/клиенте с этого IP.",
    72: "Steam ограничил вход с этого IP (IPLoginRestrictionFailed).",
    56: "У аккаунта не задан пароль (PasswordUnset).",
}


def eresult(code) -> str:
    try:
        code = int(code)
    except (TypeError, ValueError):
        return f"EResult {code}"
    name = ERESULT.get(code)
    return f"EResult {code}" + (f" ({name})" if name else "")


def hint(code) -> str:
    try:
        return HINTS.get(int(code), "")
    except (TypeError, ValueError):
        return ""


# --- JWT --------------------------------------------------------------------
class TokenError(Exception):
    pass


def payload(token: str) -> dict:
    """Разбор payload JWT без проверки подписи (нам подпись не нужна)."""
    if not token:
        raise TokenError("empty token")
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("token is not a JWT (ey...header.payload.sig)")
    part = parts[1]
    part += "=" * (-len(part) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(part))
    except Exception as e:
        raise TokenError(f"bad JWT payload: {e}")


def steamid_of(token: str) -> str:
    try:
        return str(payload(token).get("sub") or "")
    except TokenError:
        return ""


def audiences(token: str):
    try:
        aud = payload(token).get("aud") or []
    except TokenError:
        return []
    return [str(a) for a in aud] if isinstance(aud, list) else [str(aud)]


def is_client_token(token: str) -> bool:
    """Токен, который Steam-клиент принимает без «перевыпуска» (aud содержит client)."""
    return "client" in audiences(token)


def is_derivable(token: str) -> bool:
    """Токен вообще можно обменять на клиентский (нужен aud derive)."""
    return "derive" in audiences(token)


def describe(token: str) -> str:
    """Короткая строка для таблицы/лога: aud, срок, ip выдачи."""
    try:
        p = payload(token)
    except TokenError as e:
        return f"bad token ({e})"
    aud = ",".join(audiences(token)) or "?"
    exp = p.get("exp")
    left = ""
    if isinstance(exp, (int, float)):
        days = (exp - time.time()) / 86400
        left = f", {days:.0f} d left" if days >= 0 else ", EXPIRED"
    ip = p.get("ip_subject") or "?"
    return f"aud=[{aud}]{left}, ip={ip}"


def expires_at(token: str):
    try:
        exp = payload(token).get("exp")
        return int(exp) if exp else None
    except TokenError:
        return None


def is_expired(token: str, skew: int = 60) -> bool:
    exp = expires_at(token)
    return bool(exp and exp - skew < time.time())


# --- HTTP -------------------------------------------------------------------
def _post(url: str, data: dict, timeout: int = TIMEOUT) -> requests.Response:
    return requests.post(url, data=data, timeout=timeout,
                         headers={"User-Agent": UA})


def _eresult_of(resp: requests.Response) -> int:
    raw = resp.headers.get("x-eresult")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return -1


def generate_access_token_for_app(refresh_token: str, steamid: str,
                                  token_renewal_type: str = "") -> dict:
    """
    Обмен refresh-токена на клиентский access-токен (и, как правило, новый
    refresh-токен - Steam их ротирует).

    Возвращает dict: ok, eresult, access_token, refresh_token, body.
    ВАЖНО: при успехе в refresh_token лежит актуальный токен - его нужно
    сохранить, иначе ротация «убьёт» сохранённую копию.
    """
    data = {"refresh_token": refresh_token, "steamid": str(steamid)}
    if token_renewal_type:
        data["token_renewal_type"] = token_renewal_type
    try:
        r = _post(f"{API}/GenerateAccessTokenForApp/v1/", data)
    except requests.RequestException as e:
        return {"ok": False, "eresult": -1, "error": str(e), "access_token": "",
                "refresh_token": "", "body": {}}
    er = _eresult_of(r)
    try:
        body = r.json().get("response", {}) or {}
    except ValueError:
        body = {}
    at = str(body.get("access_token") or "")
    rt = str(body.get("refresh_token") or "")
    return {"ok": er == 1 and bool(at), "eresult": er, "access_token": at,
            "refresh_token": rt, "body": body}


def check(refresh_token: str, steamid: str = "") -> dict:
    """
    Проверка живости refresh-токена.
      ok=True  -> токен рабочий (и в res['refresh_token'] свежий, ротированный)
      ok=False -> res['eresult']/res['hint'] говорят, почему Steam отказал
    ВНИМАНИЕ: успешная проверка ротирует токен - сохраните res['refresh_token'].
    """
    sid = str(steamid or steamid_of(refresh_token) or "")
    res = generate_access_token_for_app(refresh_token, sid)
    res["steamid"] = sid
    res.setdefault("hint", hint(res.get("eresult")))
    res["client_aud"] = is_client_token(refresh_token)
    return res


def finalize_login(access_token: str, sessionid: str,
                   redir: str = "https://steamcommunity.com/login/home/?goto=") -> dict:
    """
    Обмен access-токена на веб-cookies (steamLoginSecure) через
    login.steampowered.com/jwt/finalizelogin.
    nonce = jti access-токена - без него Steam отвечает
    {"success": false, "step": "nonce", "error": 8}.
    """
    try:
        jti = str(payload(access_token).get("jti") or "")
    except TokenError as e:
        raise TokenError(f"finalize_login: {e}")
    if not jti:
        raise TokenError("finalize_login: access token has no jti")
    r = _post(f"{LOGIN}/jwt/finalizelogin",
              {"nonce": jti, "sessionid": sessionid, "redir": redir,
               "access_token": access_token})
    try:
        j = r.json()
    except ValueError:
        raise TokenError(f"finalize_login: HTTP {r.status_code}: {r.text[:200]}")
    if not j.get("success"):
        raise TokenError(f"finalize_login failed: step={j.get('step')} "
                         f"error={j.get('error')} (HTTP {r.status_code})")
    return j


def web_cookies_from_refresh(refresh_token: str, steamid: str,
                             sessionid: str) -> dict:
    """
    Полный путь refresh -> access -> cookies.
    Возвращает {'cookies': {...}, 'refresh_token': <актуальный>, 'access_token': ...}
    """
    der = generate_access_token_for_app(refresh_token, steamid)
    if not der["ok"]:
        raise TokenError(f"не удалось обменять refresh-токен: "
                         f"{eresult(der['eresult'])}. {hint(der['eresult'])}".strip())
    j = finalize_login(der["access_token"], sessionid)
    for ti in j.get("transfer_info", []):
        if "steamcommunity.com" in str(ti.get("url", "")):
            params = ti.get("params") or {}
            if not params.get("steamLoginSecure"):
                continue
            return {"cookies": {"steamLoginSecure": params["steamLoginSecure"],
                                "sessionid": sessionid},
                    "refresh_token": der["refresh_token"] or refresh_token,
                    "access_token": der["access_token"]}
    raise TokenError("finalize_login: в transfer_info нет steamcommunity.com")
