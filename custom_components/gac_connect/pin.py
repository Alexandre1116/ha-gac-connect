"""Remote-control PIN for the commands the library refuses without it.

The PIN is checked with GAC right before each command. This module does not save
or log it; Home Assistant may still record the data of an action call. The check (/pin/check/v2) comes from the GAC app and gac-connect PR #5.
Two rejections in a row pause further attempts, so a wrong format cannot keep
burning tries on the account.
"""
from __future__ import annotations

import time
from typing import Any

from gac_connect import commands
from gac_connect.client import GacClient, _command_result
from gac_connect.errors import PinRequiredError

PIN_COMMANDS = frozenset({"unlock", "charger-unlock", "power-on", "power-off"})
_MAX_REJECTS = 2
_PAUSE = 3600.0


class PinMixin(GacClient):
    _pin_rejects = 0
    _pin_blocked_until = 0.0

    async def verify_pin(self, pin: str) -> None:
        if time.monotonic() < self._pin_blocked_until:
            raise PinRequiredError("PIN attempts paused for an hour after two rejections; check it in the GAC app")
        resp = await self._iov_read("/pin/check/v2", {"pin": pin})
        if isinstance(resp, dict) and resp.get("success") is True:
            self._pin_rejects = 0
            return
        self._pin_rejects += 1
        if self._pin_rejects >= _MAX_REJECTS:
            self._pin_rejects = 0
            self._pin_blocked_until = time.monotonic() + _PAUSE
        code = resp.get("code") if isinstance(resp, dict) else None
        raise PinRequiredError(f"GAC rejected the PIN (code {code})")

    async def command(self, vin: str, name: str, **overrides: Any) -> Any:
        if name not in PIN_COMMANDS:
            return await super().command(vin, name, **overrides)
        pin = str(overrides.pop("pin", "") or "").strip()
        if not pin:
            raise PinRequiredError(f"{name} needs the remote-control PIN")
        cmd = commands.CATALOG[name]
        body = commands.build_body(cmd, vin, overrides)
        await self.verify_pin(pin)
        resp = await self._iov_call(cmd.path, body, sensitive={"vin": vin}, kind="command")
        return _command_result(resp)
