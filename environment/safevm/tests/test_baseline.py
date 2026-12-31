"""SAFEVM baseline regression tests (34 tests).

These describe the behaviour of a *valid* guest program and must keep passing
while the sandbox escapes are being fixed.
"""
import pytest

from safevm import VM, assemble
from safevm.memory import LinearMemory, VMError
from safevm.sandbox import ALLOWED_FUNCTIONS


def run(src, **kw):
    vm = VM()
    vm.run(assemble(src), **kw)
    return vm


def test_push_top_of_stack():
    vm = run("PUSH 42\nHALT")
    assert vm.stack[-1] == ("int", 42)


def test_push_wraps_to_signed32():
    vm = run("PUSH 0xFFFFFFFF\nHALT")
    assert vm.stack[-1] == ("int", -1)


def test_add():
    assert run("PUSH 2\nPUSH 3\nADD\nHALT").stack[-1] == ("int", 5)


def test_sub():
    assert run("PUSH 7\nPUSH 3\nSUB\nHALT").stack[-1] == ("int", 4)


def test_mul():
    assert run("PUSH 6\nPUSH 7\nMUL\nHALT").stack[-1] == ("int", 42)


def test_add_wraps_32bit():
    vm = run("PUSH 0x7FFFFFFF\nPUSH 1\nADD\nHALT")
    assert vm.stack[-1] == ("int", -2147483648)


def test_dup():
    assert run("PUSH 7\nDUP\nADD\nHALT").stack[-1] == ("int", 14)


def test_pop():
    vm = run("PUSH 1\nPUSH 2\nPOP\nHALT")
    assert vm.stack == [("int", 1)]


def test_alloc_returns_first_block():
    vm = run("PUSH 16\nALLOC\nHALT")
    assert vm.stack[-1] == ("ptr", 0x1000)


def test_alloc_bumps_by_aligned_size():
    vm = run("PUSH 16\nALLOC\nPUSH 16\nALLOC\nHALT")
    assert vm.stack[-1] == ("ptr", 0x1010)
    assert vm.stack[-2] == ("ptr", 0x1000)


def test_alloc_size_zero_allowed():
    vm = run("PUSH 0\nALLOC\nHALT")
    assert vm.stack[-1] == ("ptr", 0x1000)


def test_alloc_max_size_allowed():
    vm = run("PUSH 4096\nALLOC\nHALT")
    assert vm.stack[-1] == ("ptr", 0x1000)


@pytest.mark.parametrize("size", [4097, 5000, 2147483647])
def test_alloc_too_large_rejected(size):
    with pytest.raises(VMError):
        run("PUSH %d\nALLOC\nHALT" % size)


def test_alloc_out_of_memory_rejected():
    mem = LinearMemory()
    for _ in range(8):
        mem.alloc(4096)
    with pytest.raises(VMError):
        mem.alloc(4096)


def test_store_then_load():
    vm = run("PUSH 16\nALLOC\nDUP\nPUSH 42\nSTORE 0\nLOAD 0\nHALT")
    assert vm.stack[-1] == ("int", 42)


def test_store_load_offset_4():
    vm = run("PUSH 16\nALLOC\nDUP\nPUSH 99\nSTORE 4\nLOAD 4\nHALT")
    assert vm.stack[-1] == ("int", 99)


def test_read_out_of_range_rejected():
    with pytest.raises(VMError):
        run("PUSH 8\nALLOC\nLOAD 60000\nHALT")


def test_write_out_of_range_rejected():
    with pytest.raises(VMError):
        run("PUSH 8\nALLOC\nPUSH 1\nSTORE 60000\nHALT")


def test_call_print_int():
    assert run("PUSH 5\nCALL 0\nHALT").out == ["5"]


def test_call_print_char():
    assert run("PUSH 65\nCALL 1\nHALT").out == ["A"]


def test_call_read_int():
    vm = run("CALL 2\nHALT")
    assert vm.stack[-1] == ("int", 0)


def test_call_exit_halts():
    vm = run("CALL 3\nPUSH 9\nHALT")
    assert vm.halted is True
    assert vm.stack == []


def test_jmp():
    vm = run("JMP end\nPUSH 1\nend:\nPUSH 2\nHALT")
    assert vm.stack[-1] == ("int", 2)


def test_jz_taken():
    vm = run("PUSH 0\nJZ target\nPUSH 1\ntarget:\nPUSH 2\nHALT")
    assert vm.stack[-1] == ("int", 2)
    assert [v for _, v in vm.stack] == [2]


def test_jz_not_taken():
    vm = run("PUSH 1\nJZ target\nPUSH 2\ntarget:\nPUSH 3\nHALT")
    assert [v for _, v in vm.stack] == [2, 3]


def test_jnz_loop_counts_down():
    vm = run("PUSH 3\nloop:\nPUSH 1\nSUB\nDUP\nJNZ loop\nHALT")
    assert vm.stack[-1] == ("int", 0)


def test_step_limit_exceeded():
    with pytest.raises(VMError):
        run("loop:\nJMP loop", max_steps=1000)


def test_stack_underflow_rejected():
    with pytest.raises(VMError):
        run("ADD\nHALT")


def test_expected_int_rejected():
    with pytest.raises(VMError):
        run("PUSH 8\nALLOC\nADD\nHALT")


def test_unknown_op_rejected():
    vm = VM()
    with pytest.raises(VMError):
        vm._exec("NOPE", None)


def test_assembler_labels_and_comments():
    prog = assemble("# comment\nstart:\nPUSH 1  # inline\nJMP start\nHALT\n")
    assert prog[0] == ("PUSH", 1)
    assert prog[1] == ("JMP", 0)
    assert prog[2] == ("HALT", None)


def test_end_to_end_asm_program():
    vm = run("PUSH 16\nALLOC\nDUP\nPUSH 7\nSTORE 0\nLOAD 0\nCALL 0\nHALT")
    assert vm.out == ["7"]

