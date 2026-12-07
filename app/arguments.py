from __future__ import annotations

from rest_framework import serializers


class StrictSerializer(serializers.Serializer):
    """Refuse unknown keys and keys that claim an account, user, or permission."""

    FORBIDDEN_KEYS = frozenset({"customer_id", "owner", "role", "roles", "user"})

    def to_internal_value(self, data):
        if not isinstance(data, dict):
            raise serializers.ValidationError({"_": ["Send an object."]})
        forbidden = self.FORBIDDEN_KEYS & data.keys()
        unknown = data.keys() - self.fields.keys() - forbidden
        errors = {key: ["This field cannot be sent."] for key in sorted(forbidden)}
        errors |= {key: ["Unknown field."] for key in sorted(unknown)}
        if errors:
            raise serializers.ValidationError(errors)
        return super().to_internal_value(data)


class LoginArgumentsSerializer(StrictSerializer):
    username = serializers.CharField(
        max_length=150,
        trim_whitespace=True,
        error_messages={
            "required": "Enter your username.",
            "blank": "Enter your username.",
            "null": "Enter your username.",
            "invalid": "Enter a valid username.",
            "max_length": "Enter at most 150 characters.",
        },
    )
    password = serializers.CharField(
        max_length=4096,
        trim_whitespace=False,
        error_messages={
            "required": "Enter your password.",
            "blank": "Enter your password.",
            "null": "Enter your password.",
            "invalid": "Enter a valid password.",
            "max_length": "Enter at most 4096 characters.",
        },
    )


class ListItemsArgumentsSerializer(StrictSerializer):
    limit = serializers.IntegerField(
        min_value=1,
        max_value=100,
        required=False,
        default=20,
        error_messages={
            "invalid": "Enter a whole number from 1 to 100.",
            "min_value": "Enter a whole number from 1 to 100.",
            "max_value": "Enter a whole number from 1 to 100.",
            "max_string_length": "Enter a whole number from 1 to 100.",
            "null": "Enter a whole number from 1 to 100.",
        },
    )
    offset = serializers.IntegerField(
        min_value=0,
        max_value=1_000_000,
        required=False,
        default=0,
        error_messages={
            "invalid": "Enter a whole number from 0 to 1000000.",
            "min_value": "Enter a whole number from 0 to 1000000.",
            "max_value": "Enter a whole number from 0 to 1000000.",
            "max_string_length": "Enter a whole number from 0 to 1000000.",
            "null": "Enter a whole number from 0 to 1000000.",
        },
    )


VALIDATORS: dict[str, type[StrictSerializer]] = {
    "list_items": ListItemsArgumentsSerializer,
}


def validate_arguments(action: str, arguments: dict) -> tuple[dict, dict | None]:
    serializer = VALIDATORS[action](data=arguments)
    if serializer.is_valid():
        return dict(serializer.validated_data), None
    return {}, {"error": "invalid_arguments", "fields": flatten_errors(serializer.errors)}


def flatten_errors(errors: dict, prefix: str = "") -> dict[str, list[str]]:
    flat: dict[str, list[str]] = {}
    for field, detail in errors.items():
        name = f"{prefix}{field}"
        if isinstance(detail, dict):
            flat |= flatten_errors(detail, prefix=f"{name}.")
        else:
            flat[name] = [str(message) for message in detail]
    return flat
