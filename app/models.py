from __future__ import annotations

from django.conf import settings
from django.db import models

from app.constants.item_statuses import ItemStatus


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


class ItemQuerySet(models.QuerySet):
    def for_customer(self, customer_id: int) -> ItemQuerySet:
        return self.filter(customer_id=customer_id)


class Item(models.Model):
    customer = models.ForeignKey(
        Customer,
        on_delete=models.PROTECT,
        related_name="items",
        verbose_name="customer",
    )
    code = models.CharField(max_length=64, verbose_name="code")
    name = models.CharField(max_length=120, verbose_name="name")
    status = models.CharField(
        max_length=16,
        choices=ItemStatus.choices,
        default=ItemStatus.ACTIVE,
        verbose_name="status",
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="created at")

    objects = ItemQuerySet.as_manager()

    class Meta:
        verbose_name = "item"
        verbose_name_plural = "items"
        indexes = [
            models.Index(fields=["customer", "created_at"], name="item_customer_created"),
        ]
        constraints = [
            models.UniqueConstraint(fields=["customer", "code"], name="item_customer_code_uniq"),
            models.CheckConstraint(condition=models.Q(code__regex=r"\S"), name="item_code_present"),
            models.CheckConstraint(condition=models.Q(name__regex=r"\S"), name="item_name_present"),
            models.CheckConstraint(
                condition=models.Q(status__in=ItemStatus.values), name="item_status_valid"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.code} ({self.status})"
