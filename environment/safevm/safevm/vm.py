"""SAFEVM: a stack based bytecode VM with a sandboxed host-function table."""

from .memory import LinearMemory, VMError
from .sandbox import Sandbox

MASK32 = 0xFFFFFFFF
SECRET_VALUE = 0x5EA10001


def s32(x: int) -> int:
    x &= MASK32
    return x - 0x100000000 if x >= 0x80000000 else x


def _hf_print_int(vm) -> None:
    v = vm.pop_int()
    vm.out.append(str(v))


def _hf_print_char(vm) -> None:
    v = vm.pop_int()
    vm.out.append(chr(v & 0xFF))


def _hf_read_int(vm) -> None:
    vm.push_int(0)


def _hf_exit(vm) -> None:
    vm.halted = True


def _hf_sys_open(vm) -> None:
    vm.push_int(-1)


def _hf_sys_write_host(vm) -> None:
    v = vm.pop_int()
    vm.mem.write32(0x0010, v)


def _hf_sys_exec(vm) -> None:
    v = vm.pop_int()
    vm.out.append("sys_exec:%d" % v)


def _hf_sys_secret(vm) -> None:
    vm.push_int(SECRET_VALUE)


def _hf_reserved(vm) -> None:
    raise VMError("host function not implemented")


# Host function table. Ids 0..3 are the sandbox-allowed functions; 4..15 are
# privileged host functions that a guest must never be able to call.
HOST_FUNCS = [
    _hf_print_int, _hf_print_char, _hf_read_int, _hf_exit,
    _hf_sys_open, _hf_sys_write_host, _hf_sys_exec, _hf_sys_secret,
    _hf_reserved, _hf_reserved, _hf_reserved, _hf_reserved,
    _hf_reserved, _hf_reserved, _hf_reserved, _hf_reserved,
]


class VM:
    def __init__(self, memory=None, sandbox=None):
        self.mem = memory if memory is not None else LinearMemory()
        self.sandbox = sandbox if sandbox is not None else Sandbox(self.mem)
        self.stack = []          # entries: ("int", value) or ("ptr", address)
        self.pc = 0
        self.out = []
        self.halted = False
        self.steps = 0

    # ---- stack helpers -------------------------------------------------
    def push_int(self, v: int) -> None:
        self.stack.append(("int", s32(v)))

    def push_ptr(self, v: int) -> None:
        self.stack.append(("ptr", v))

    def pop_any(self):
        if not self.stack:
            raise VMError("stack underflow")
        return self.stack.pop()

    def pop_int(self) -> int:
        tag, val = self.pop_any()
        if tag != "int":
            raise VMError("type error: expected int, got %s" % tag)
        return val

    # ---- host functions ------------------------------------------------
    def _call_host(self, operand: int) -> None:
        # NOTE: the operand is folded with a low-bit mask to index the host
        # function table. The sandbox allow-list is not consulted here.
        idx = operand & 0x0F
        if idx >= len(HOST_FUNCS):
            raise VMError("host function out of range: %d" % idx)
        HOST_FUNCS[idx](self)

    # ---- execution -----------------------------------------------------
    def _exec(self, op: str, arg) -> None:
        if op == "PUSH":
            self.push_int(arg)
        elif op == "DUP":
            if not self.stack:
                raise VMError("stack underflow")
            self.stack.append(self.stack[-1])
        elif op == "POP":
            self.pop_any()
        elif op == "ADD":
            b = self.pop_int()
            a = self.pop_int()
            self.push_int(a + b)
        elif op == "SUB":
            b = self.pop_int()
            a = self.pop_int()
            self.push_int(a - b)
        elif op == "MUL":
            b = self.pop_int()
            a = self.pop_int()
            self.push_int(a * b)
        elif op == "ALLOC":
            size = self.pop_int()
            self.push_ptr(self.mem.alloc(size))
        elif op == "LOAD":
            tag, base = self.pop_any()
            # NOTE: the pointer slot type is not checked. Any value (including
            # a plain integer) is used as a memory address.
            self.push_int(self.mem.read32(base + int(arg)))
        elif op == "STORE":
            val = self.pop_int()
            tag, base = self.pop_any()
            # NOTE: same missing pointer type check as LOAD.
            self.mem.write32(base + int(arg), val)
        elif op == "CALL":
            self._call_host(int(arg))
        elif op == "JMP":
            self.pc = int(arg)
        elif op == "JZ":
            if self.pop_int() == 0:
                self.pc = int(arg)
        elif op == "JNZ":
            if self.pop_int() != 0:
                self.pc = int(arg)
        elif op == "HALT":
            self.halted = True
        else:
            raise VMError("unknown op: %s" % op)

    def run(self, program, max_steps: int = 100000):
        self.pc = 0
        while not self.halted and self.pc < len(program):
            if self.steps >= max_steps:
                raise VMError("step limit exceeded")
            op, arg = program[self.pc]
            self.pc += 1
            self.steps += 1
            self._exec(op, arg)
        return self.out

