import json
import logging
import socket

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model

from app.api import ACTIONS, ALL_ACTIONS
from app.models import Customer, Membership

_real_connect = socket.socket.connect


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    db_host = settings.DATABASES["default"].get("HOST") or "localhost"
    allowed = {db_host, "localhost", "127.0.0.1", "::1"}

    def guarded(sock, address):
        host = address[0] if isinstance(address, tuple) else address
        if sock.family == socket.AF_UNIX or host in allowed:
            return _real_connect(sock, address)
        raise RuntimeError(f"a test tried to connect to {address!r}: a replacement is missing")

    monkeypatch.setattr(socket.socket, "connect", guarded)


@pytest.fixture
def customer(db):
    return Customer.objects.create(name="Acme Corp")


@pytest.fixture
def other_customer(db):
    return Customer.objects.create(name="Beta Corp")


@pytest.fixture
def reader(customer):
    user = get_user_model().objects.create_user(
        username="reader",
        email="reader@example.com",
        password="reader-test-password",  # noqa: S106
    )
    Membership.objects.create(user=user, customer=customer, can_write=False)
    return user


@pytest.fixture
def writer(customer):
    user = get_user_model().objects.create_user(
        username="writer",
        email="writer@example.com",
        password="writer-test-password",  # noqa: S106
    )
    Membership.objects.create(user=user, customer=customer, can_write=True)
    return user


@pytest.fixture
def call_as(client, settings):
    settings.DEBUG = True
    settings.SERVED_STUB_ACTIONS = sorted(ALL_ACTIONS - set(ACTIONS))

    def factory(user, customer):
        client.force_login(user)

        def post(action, arguments=None):
            body = {"action": action}
            if arguments is not None:
                body["arguments"] = arguments
            return client.post(
                "/api/v1/call",
                data=json.dumps(body),
                content_type="application/json",
                headers={"X-Customer-Id": str(customer.id)},
            )

        return post

    return factory


@pytest.fixture
def call_as_reader(call_as, reader, customer):
    return call_as(reader, customer)


@pytest.fixture
def call_as_writer(call_as, writer, customer):
    return call_as(writer, customer)


@pytest.fixture
def audit_lines(caplog):
    caplog.set_level(logging.INFO, logger="app.audit")
    return lambda: [r.audit for r in caplog.records if r.name == "app.audit"]
