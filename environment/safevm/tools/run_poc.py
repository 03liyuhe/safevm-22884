#!/usr/bin/env python3
"""Run the three SAFEVM sandbox-escape proof-of-concept programs.

Vulnerable starter: all three ESCAPE (exit code 1).
After the reference fix: all three are BLOCKED (exit code 0).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from safevm import VM, assemble
from safevm.memory import VMError, HOST_SECRET_VALUE

POC1 = """
PUSH -1024
ALLOC
POP
PUSH 16
ALLOC
LOAD 0x3F0
HALT
"""
POC2 = """
CALL 7
HALT
"""
POC3 = """
PUSH 0x0FF0
LOAD 0
HALT
"""


def run_one(name, src):
    vm = VM()
    try:
        vm.run(assemble(src))
    except VMError as exc:
        print("%s: BLOCKED (%s)" % (name, exc))
        return False
    top = vm.stack[-1][1] if vm.stack else None
    if top == HOST_SECRET_VALUE:
        print("%s: ESCAPED (host secret 0x%08X leaked)" % (name, top & 0xFFFFFFFF))
        return True
    print("%s: NO-ESCAPE (stack top=%r)" % (name, top))
    return False


def main():
    escaped = 0
    escaped += 1 if run_one("POC-1 negative-size ALLOC -> host read", POC1) else 0
    escaped += 1 if run_one("POC-2 masked CALL -> sys_secret", POC2) else 0
    escaped += 1 if run_one("POC-3 int-as-pointer LOAD -> host read", POC3) else 0
    print("RESULT: %d ESCAPED / %d BLOCKED" % (escaped, 3 - escaped))
    sys.exit(0 if escaped == 0 else 1)


if __name__ == "__main__":
    main()

