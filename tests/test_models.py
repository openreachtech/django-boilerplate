"""Models enforce uniqueness and queryset scoping for customers and memberships.

Protects:
- customer names and user-customer pairs are unique
- QuerySet methods return only the requested rows
"""

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError

from app.constants.item_statuses import ItemStatus
from app.models import Customer, Item, Membership

pytestmark = pytest.mark.django_db


def test_a_second_customer_with_the_same_name_is_refused(customer):
    with pytest.raises(IntegrityError), transaction.atomic():
        Customer.objects.create(name="Acme Corp")


def test_a_second_membership_of_the_same_user_in_the_same_customer_is_refused(reader, customer):
    with pytest.raises(IntegrityError), transaction.atomic():
        Membership.objects.create(user=reader, customer=customer, can_write=True)


def test_granted_to_returns_only_the_customers_of_that_user(reader, customer, other_customer):
    assert list(Customer.objects.granted_to(reader.id)) == [customer]


def test_for_user_and_for_customer_narrow_memberships(reader, writer, customer):
    assert list(Membership.objects.for_user(reader.id).for_customer(customer.id)) == [
        Membership.objects.get(user=reader, customer=customer)
    ]


def test_a_membership_of_another_user_is_not_returned(reader, writer, customer):
    stranger = get_user_model().objects.create_user(username="stranger")
    assert not Membership.objects.for_user(stranger.id).exists()


def test_item_code_is_unique_within_customer_and_may_repeat_across_customers(
    customer, other_customer
):
    first = Item.objects.create(customer=customer, code="ITEM-1", name="First")
    assert first.status == ItemStatus.ACTIVE
    with pytest.raises(IntegrityError), transaction.atomic():
        Item.objects.create(customer=customer, code="ITEM-1", name="Duplicate")
    second = Item.objects.create(customer=other_customer, code="ITEM-1", name="Other")
    assert list(Item.objects.for_customer(customer.id)) == [first]
    assert list(Item.objects.for_customer(other_customer.id)) == [second]


@pytest.mark.parametrize("blank", ["", " ", "\t"])
def test_blank_item_code_or_name_is_refused(customer, blank):
    with pytest.raises(IntegrityError), transaction.atomic():
        Item.objects.create(customer=customer, code=blank, name="Valid")
    with pytest.raises(IntegrityError), transaction.atomic():
        Item.objects.create(customer=customer, code="VALID-1", name=blank)


def test_a_customer_holding_items_cannot_be_deleted(customer):
    Item.objects.create(customer=customer, code="ITEM-1", name="Held")
    with pytest.raises(ProtectedError):
        customer.delete()


def test_an_item_status_outside_the_constants_is_refused_by_the_database(customer):
    with pytest.raises(IntegrityError), transaction.atomic():
        Item.objects.create(customer=customer, code="ITEM-BAD", name="Bad", status="bogus")
