"""Migrations and models describe the same schema.

Protects:
- no model change is left without a migration
"""

import pytest
from django.core.management import call_command


@pytest.mark.django_db
def test_no_model_change_is_missing_its_migration():
    call_command("makemigrations", "--check", "--dry-run")
