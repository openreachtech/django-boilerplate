from typing import Literal, NotRequired, TypedDict


class HealthzResponse(TypedDict):
    ok: bool


class MeUser(TypedDict):
    id: int
    username: str
    email: str


class CustomerAccess(TypedDict):
    id: int
    name: str
    can_write: bool


class MeResponse(TypedDict):
    user: MeUser
    customers: list[CustomerAccess]


class LogoutResponse(TypedDict):
    ok: bool


class ItemSummary(TypedDict):
    id: int
    code: str
    name: str
    status: Literal["active", "archived"]
    created_at: str


class ListItemsArguments(TypedDict):
    limit: NotRequired[int]
    offset: NotRequired[int]


class ListItemsResult(TypedDict):
    items: list[ItemSummary]
    limit: int
    offset: int
    total: int
