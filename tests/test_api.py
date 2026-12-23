"""Action tables and classification stay consistent.

Protects:
- READ_ONLY_ACTIONS names only actions in ALL_ACTIONS
- every action is named here as a write or in READ_ONLY_ACTIONS as a read
- a caller without write permission is refused every write and reaches every read
"""

import pytest

from app.api import ALL_ACTIONS, READ_ONLY_ACTIONS

WRITE_ACTIONS: frozenset[str] = frozenset()


def test_classification_names_only_real_actions():
    assert READ_ONLY_ACTIONS <= ALL_ACTIONS


def test_every_action_is_classified_as_a_read_or_a_write():
    assert ALL_ACTIONS - READ_ONLY_ACTIONS == WRITE_ACTIONS, (
        "Name a read in READ_ONLY_ACTIONS of app/api.py and a write in WRITE_ACTIONS of this file."
    )


def test_the_stub_list_action_is_classified_read_only():
    assert "list_items" in READ_ONLY_ACTIONS


@pytest.mark.django_db
@pytest.mark.parametrize("action", sorted(WRITE_ACTIONS))
def test_caller_without_write_permission_is_refused_every_write(call_as_reader, action):
    response = call_as_reader(action)
    assert response.status_code == 403


@pytest.mark.django_db
@pytest.mark.parametrize("action", sorted(READ_ONLY_ACTIONS))
def test_caller_without_write_permission_reaches_every_read(call_as_reader, action):
    response = call_as_reader(action)
    assert response.status_code == 200
