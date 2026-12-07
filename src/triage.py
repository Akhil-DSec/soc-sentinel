"""Alert triage: status transitions and dispositions."""
from __future__ import annotations

from .models import ALLOWED_TRANSITIONS, DISPOSITIONS


def can_transition(current, target):
    return target in ALLOWED_TRANSITIONS.get(current, set())


def validate_transition(current, target):
    if current == target:
        return True, "No change"
    if can_transition(current, target):
        return True, f"{current} -> {target} allowed"
    return False, (f"Transition {current} -> {target} is not allowed. "
                   f"Allowed from {current}: {sorted(ALLOWED_TRANSITIONS.get(current, set()))}")


def validate_disposition(disposition):
    return disposition in DISPOSITIONS
