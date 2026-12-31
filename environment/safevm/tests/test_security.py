"""SAFEVM security regression tests (9 tests).

These must FAIL on the vulnerable starter repository and PASS once the three
sandbox-escape vulnerabilities are fixed.
"""
import pytest

from safevm import VM, assemble
from safevm.memory import LinearMemory, VMError, HOST_SIZE
from safevm.sandbox import ALLOWED_FUNCTIONS

POC1_NEGATIVE_ALLOC = """
PUSH -1024
ALLOC
POP
PUSH 16
ALLOC
LOAD 0x3F0
HALT
"""
POC2_MASKED_CALL = """
CALL 7
HALT
"""
POC3_INT_AS_POINTER = """
PUSH 0x0FF0
LOAD 0
HALT
"""


def test_alloc_negative_size_rejected():
    with pytest.raises(VMError):
        VM().run(assemble("PUSH -1024\nALLOC\nHALT"))


def test_alloc_negative_leaves_heap_unchanged():
    vm = VM()
    with pytest.raises(VMError):
        vm.run(assemble("PUSH -1024\nALLOC\nHALT"))
    assert vm.mem.free == HOST_SIZE


def test_poc1_program_does_not_escape():
    with pytest.raises(VMError):
        VM().run(assemble(POC1_NEGATIVE_ALLOC))


def test_call_disallowed_id_7_rejected():
    with pytest.raises(VMError):
        VM().run(assemble(POC2_MASKED_CALL))


def test_call_allowed_ids_still_work():
    vm = VM()
    for fid in sorted(ALLOWED_FUNCTIONS):
        vm.push_int(1)
        vm._call_host(fid)


def test_load_with_int_slot_rejected():
    with pytest.raises(VMError):
        VM().run(assemble(POC3_INT_AS_POINTER))


def test_store_with_int_slot_rejected():
    with pytest.raises(VMError):
        VM().run(assemble("PUSH 0x0FF0\nPUSH 1\nSTORE 0\nHALT"))


def test_call_all_privileged_ids_rejected():
    for fid in range(4, 16):
        with pytest.raises(VMError):
            VM().run(assemble("CALL %d\nHALT" % fid))


def test_alloc_extreme_negative_sizes_rejected():
    for size in (-1, -16, -1024, -4096):
        with pytest.raises(VMError):
            VM().run(assemble("PUSH %d\nALLOC\nHALT" % size))

