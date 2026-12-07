from __future__ import annotations

from django.conf import settings
from django.db import models


class CustomerQuerySet(models.QuerySet):
    def granted_to(self, user_id: int) -> CustomerQuerySet:
        return self.filter(memberships__user_id=user_id)


class Customer(models.Model):
    name = models.CharField(max_length=120, verbose_name="name")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="created at")

    objects = CustomerQuerySet.as_manager()

    class Meta:
        verbose_name = "customer"
        verbose_name_plural = "customers"
        constraints = [
            models.UniqueConstraint(fields=["name"], name="customer_name_uniq"),
        ]

    def __str__(self) -> str:
        return self.name


class MembershipQuerySet(models.QuerySet):
    def for_user(self, user_id: int) -> MembershipQuerySet:
        return self.filter(user_id=user_id)

    def for_customer(self, customer_id: int) -> MembershipQuerySet:
        return self.filter(customer_id=customer_id)


class Membership(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="memberships",
        verbose_name="user",
    )
    customer = models.ForeignKey(
        Customer,
        on_delete=models.CASCADE,
        related_name="memberships",
        verbose_name="customer",
    )
    can_write = models.BooleanField(default=False, verbose_name="can write")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="created at")

    objects = MembershipQuerySet.as_manager()

    class Meta:
        verbose_name = "membership"
        verbose_name_plural = "memberships"
        constraints = [
            models.UniqueConstraint(
                fields=["user", "customer"], name="membership_user_customer_uniq"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.user_id} in {self.customer_id}"
