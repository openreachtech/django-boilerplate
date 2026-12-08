from __future__ import annotations


def assert_shape(value: dict, typed_dict: type) -> None:
    keys = set(value)
    allowed = typed_dict.__required_keys__ | typed_dict.__optional_keys__
    assert typed_dict.__required_keys__ <= keys, typed_dict.__required_keys__ - keys
    assert keys <= allowed, keys - allowed
