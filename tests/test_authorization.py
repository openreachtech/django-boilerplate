"""Write permission is held per customer account, never across accounts.

Protects:
- a caller who may write in one account may not write in another
- the scoped principal carries the account and right of the header account only
"""

import pytest
from django.contrib.auth import get_user_model
from django.test import RequestFactory

from app.auth import Principal, may_write, scope
from app.models import Membership

pytestmark = pytest.mark.django_db


def _scoped(user, customer_id):
    request = RequestFactory().post("/api/v1/call", headers={"X-Customer-Id": str(customer_id)})
    principal = Principal(user_id=user.id, username=user.get_username(), email=user.email)
    return scope(request, principal)


def test_a_reader_may_not_write(reader, customer):
    principal, _ = _scoped(reader, customer.id)
    assert may_write(principal) is False


def test_a_writer_may_write(writer, customer):
    principal, _ = _scoped(writer, customer.id)
    assert may_write(principal) is True


def test_the_right_in_one_account_gives_none_in_another(customer, other_customer):
    user = get_user_model().objects.create_user(username="mixed")
    Membership.objects.create(user=user, customer=customer, can_write=True)
    Membership.objects.create(user=user, customer=other_customer, can_write=False)
    in_a, _ = _scoped(user, customer.id)
    in_b, _ = _scoped(user, other_customer.id)
    assert (may_write(in_a), may_write(in_b)) == (True, False)


def test_the_scoped_principal_carries_the_header_account(writer, customer):
    principal, _ = _scoped(writer, customer.id)
    assert (principal.customer_id, principal.user_id) == (customer.id, writer.id)
