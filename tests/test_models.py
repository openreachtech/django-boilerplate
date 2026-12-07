"""Models enforce uniqueness and queryset scoping for customers and memberships.

Protects:
- customer names and user-customer pairs are unique
- QuerySet methods return only the requested rows
"""

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction

from app.models import Customer, Membership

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
