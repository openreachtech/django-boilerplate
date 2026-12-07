from __future__ import annotations

from collections.abc import Callable
from typing import Any

from app.auth import Principal

ActionHandler = Callable[[Principal, Any], Any]


class ActionError(Exception):
    """Expected action failure returned with HTTP 200 and isError set to true."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(code)
        self.code = code
        self.message = message

    def as_result(self) -> dict[str, str]:
        return {"error": self.code, "message": self.message}
