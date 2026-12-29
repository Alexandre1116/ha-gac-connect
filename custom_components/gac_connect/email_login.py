"""Sign-in by email code: an identifier containing "@" uses the app's email route.

The SMS route is left to the library. The endpoint comes from the GAC Android app;
``type: 2`` for email is inferred from ``type: 1`` for mobile.
"""
from __future__ import annotations

from gac_connect.client import GacClient
from gac_connect.errors import LoginError

_EMAIL_TYPE = 2


class EmailGacClient(GacClient):
    async def request_sms(self, mobile: str, x: int) -> None:
        if "@" not in mobile:
            return await super().request_sms(mobile, x)
        c = await self._verify_captcha(x)
        resp = await self._main_call(
            "/support/api/message/verify-code/email/send-verify-code/sec",
            {"msgBizCode": "userLogin", "countryTelCode": "", "mobile": "",
             "email": mobile.strip(), "captchaType": "blockPuzzle",
             "captchaTicket": c.ticket(x), "captchaRandomStr": c.point_json(x),
             "type": _EMAIL_TYPE, "sendType": None},
        )
        data = self._data(resp)
        if not self._ok(resp) or not (data or {}).get("verifyCodeTicket"):
            raise LoginError(f"could not send email code: {resp.get('msg')} ({resp.get('code')})")
        self._verify_ticket = data["verifyCodeTicket"]

    async def login_sms(self, mobile: str, code: str) -> None:
        if "@" not in mobile:
            return await super().login_sms(mobile, code)
        ticket = getattr(self, "_verify_ticket", None)
        if not ticket:
            raise LoginError("request the email code first")
        resp = await self._main_call("/iam/api/user/login/code/sec", {
            "verifyCodeTicket": ticket, "verifyCode": code.strip(), "type": _EMAIL_TYPE,
            "countryTelCode": "", "mobile": "", "email": mobile.strip(),
            "protocolList": ["COMMON_PRIVACY_POLICY", "COMMON_USER_AGREEMENT"],
        })
        if not self._ok(resp):
            raise LoginError(f"email code login failed: {resp.get('msg')} ({resp.get('code')})")
        data = self._data(resp)
        self._session.main_token = data.get("token")
        self._session.main_refresh_token = data.get("refreshToken")
        await self._establish_iov()
