"""Sandbox policy for SAFEVM guests."""

from .memory import VMError

# Host function ids a guest is allowed to call:
#   0 print_int, 1 print_char, 2 read_int, 3 exit
ALLOWED_FUNCTIONS = frozenset({0, 1, 2, 3})


class Sandbox:
    def __init__(self, memory=None):
        self.memory = memory
        self.allowed_functions = set(ALLOWED_FUNCTIONS)
        self.violations = []

    def allows(self, func_id: int) -> bool:
        return func_id in self.allowed_functions

    def deny(self, what: str) -> None:
        self.violations.append(what)
        raise VMError("sandbox violation: " + what)

