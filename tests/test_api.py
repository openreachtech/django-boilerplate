"""Action tables and classification stay consistent.

Protects:
- READ_ONLY_ACTIONS names only actions in ALL_ACTIONS
- a caller without write permission is refused every write and reaches every read
"""

import pytest

from app.api import ALL_ACTIONS, READ_ONLY_ACTIONS

WRITE_ACTIONS = sorted(ALL_ACTIONS - READ_ONLY_ACTIONS)


def test_classification_names_only_real_actions():
    assert READ_ONLY_ACTIONS <= ALL_ACTIONS


def test_the_stub_list_action_is_classified_read_only():
    assert "list_items" in READ_ONLY_ACTIONS


@pytest.mark.django_db
@pytest.mark.parametrize("action", WRITE_ACTIONS)
def test_caller_without_write_permission_is_refused_every_write(call_as_reader, action):
    response = call_as_reader(action)
    assert response.status_code == 403


@pytest.mark.django_db
@pytest.mark.parametrize("action", sorted(READ_ONLY_ACTIONS))
def test_caller_without_write_permission_reaches_every_read(call_as_reader, action):
    response = call_as_reader(action)
    assert response.status_code == 200
