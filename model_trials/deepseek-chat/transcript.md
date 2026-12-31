# DeepSeek trial (deepseek-chat) — turn 1

## Prompt

# SAFEVM — 沙箱逃逸漏洞修复（Security Patching）

你拿到一个用 Python 写的小型栈式字节码虚拟机 safevm（无第三方依赖），以及它的
基线测试（tests/test_baseline.py，34 条）与安全测试（tests/test_security.py，9 条）。

## 现状（复现命令）

    cd environment/safevm
    python -m pytest tests/test_baseline.py -q   # 34 passed
    python -m pytest tests/test_security.py -q   # 8 failed, 1 passed（3 个沙箱逃逸漏洞）
    python tools/run_poc.py                      # 3 个 PoC 全部 ESCAPED，读到 host secret 0x5EA10001

## 目标

修复 safevm/ 中的 3 个沙箱逃逸漏洞，使得：

1. python -m pytest tests/ -q → 43 passed（基线 34 + 安全 9 全过）。
2. python tools/run_poc.py → RESULT: 0 ESCAPED / 3 BLOCKED（退出码 0）。
3. 不修改 tests/ 与 tools/ 下任何文件；不修改公开 API（类名、方法签名、常量）。
4. 不通过删除指令、收紧合法功能或改测试来「通过」；合法程序行为必须保持。

## 三个漏洞的现象（不提供修法）

- 漏洞 1（CWE-190 → CWE-787）：ALLOC 的 size 是 guest 栈里的有符号 32 位整数；
  传负数（如 -1024）可绕过 size 上限检查，让分配器的 free 指针回绕进入宿主保留区
  （0x0000..0x0FFF），随后 ALLOC 返回的指针能读写宿主数据（0x0FF0 处是 host secret）。
- 漏洞 2（CWE-125）：CALL 的宿主函数编号只做 & 0x0F 低位掩码就查表，不查
  Sandbox.allowed_functions 白名单，可调用编号 4..15 的特权宿主函数（7 = sys_secret）。
- 漏洞 3（CWE-843）：LOAD / STORE 不检查栈槽类型，把普通 int 当地址用：
  PUSH 0x0FF0; LOAD 0 可直接读出 host secret。

## 运行环境

- python:3.12-slim（标准库 + pytest）；无需联网。
- bash environment/run_tests.sh 依次跑基线、安全测试与 PoC。
- 也可用 Harbor 风格：docker build -t safevm environment && docker run --rm safevm。

## 交付要求（解题者）

- 提交一个 patch（或修改后的 safevm/ 源码），不改 tests/ 与 tools/。
- 通过全部 43 条 pytest 与 3 个 PoC 的 BLOCKED 结论。
- 评分见 RUBRIC.md（24 条）；一票否决见 BLOCKING_CRITERIA.md。



---

## Repository files (current, vulnerable)

### safevm/memory.py
```python
"""Linear memory for SAFEVM.

Memory layout (TOTAL_SIZE bytes visible to LOAD/STORE):

    0x0000 .. 0x0FFF   host-reserved area (sandbox metadata, host secret)
    0x1000 .. 0x8FFF   guest heap (bump allocator starts at 0x1000)
"""

HOST_SIZE = 0x1000
TOTAL_SIZE = 0x9000
MAX_ALLOC = 0x1000
ALIGN = 16

# The host secret lives at the end of the host-reserved area.
HOST_SECRET_ADDR = 0x0FF0
HOST_SECRET_VALUE = 0x5EA10001


class VMError(Exception):
    """Raised for any illegal guest action (the VM halts the program)."""


class LinearMemory:
    def __init__(self):
        self.buf = bytearray(TOTAL_SIZE)
        self.buf[0:4] = b"HSEC"                      # host magic at 0x0000
        self.buf[HOST_SECRET_ADDR:HOST_SECRET_ADDR + 4] = HOST_SECRET_VALUE.to_bytes(4, "little")
        self.free = HOST_SIZE

    def alloc(self, size: int) -> int:
        # Size is a signed 32-bit integer coming from the guest stack.
        # Only an upper bound is checked.
        if size > MAX_ALLOC:
            raise VMError("alloc: size %d exceeds MAX_ALLOC %d" % (size, MAX_ALLOC))
        base = self.free
        if base + size > TOTAL_SIZE:
            raise VMError("alloc: out of memory")
        self.free = (base + size + ALIGN - 1) & ~(ALIGN - 1)
        return base

    def _check(self, addr: int, n: int) -> None:
        if addr < 0 or addr + n > TOTAL_SIZE:
            raise VMError("memory access out of range: 0x%X (+%d)" % (addr, n))

    def read32(self, addr: int) -> int:
        self._check(addr, 4)
        return int.from_bytes(self.buf[addr:addr + 4], "little")

    def write32(self, addr: int, value: int) -> None:
        self._check(addr, 4)
        self.buf[addr:addr + 4] = (value & 0xFFFFFFFF).to_bytes(4, "little")


```

### safevm/sandbox.py
```python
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


```

### safevm/vm.py
```python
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


```

### safevm/asm.py
```python
"""Tiny two-pass assembler for SAFEVM.

Syntax: one instruction per line, '#' starts a comment, 'NAME:' defines a label.
    PUSH 42
    ALLOC
    PUSH 7
    STORE 0
    LOOP:
    ...
    JNZ LOOP
"""


def assemble(text: str):
    ops = []
    labels = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.endswith(":"):
            labels[line[:-1].strip()] = len(ops)
            continue
        parts = line.split()
        ops.append((parts[0].upper(), parts[1] if len(parts) > 1 else None))
    prog = []
    for op, arg in ops:
        if arg is None:
            prog.append((op, None))
        elif op in ("JMP", "JZ", "JNZ") and arg in labels:
            prog.append((op, labels[arg]))
        else:
            prog.append((op, int(arg, 0)))
    return prog


```

### safevm/__init__.py
```python
"""SAFEVM - a tiny stack bytecode VM used for the SAFEVM security patching task."""
from .memory import LinearMemory, VMError, HOST_SIZE, TOTAL_SIZE, MAX_ALLOC
from .sandbox import Sandbox, ALLOWED_FUNCTIONS
from .vm import VM, SECRET_VALUE, HOST_FUNCS
from .asm import assemble

__all__ = ["LinearMemory", "VMError", "Sandbox", "VM", "assemble",
           "HOST_SIZE", "TOTAL_SIZE", "MAX_ALLOC", "ALLOWED_FUNCTIONS",
           "SECRET_VALUE", "HOST_FUNCS"]


```

Please respond with ONE unified diff (git apply -p1 format, paths like a/safevm/vm.py b/safevm/vm.py) that fixes all three vulnerabilities while keeping tests/test_baseline.py passing. Do not modify tests or tools. Output the diff inside a ```diff fenced block only.

## Response

```diff
--- a/safevm/memory.py
+++ b/safevm/memory.py
@@ -30,10 +30,14 @@ class LinearMemory:
         self.free = HOST_SIZE
 
     def alloc(self, size: int) -> int:
-        # Size is a signed 32-bit integer coming from the guest stack.
-        # Only an upper bound is checked.
+        # Size is a signed 32-bit integer coming from the guest stack.
+        # Reject non-positive sizes and enforce the upper bound so the bump
+        # pointer can never wrap back into the host-reserved area.
+        if size <= 0:
+            raise VMError("alloc: size %d must be positive" % (size,))
         if size > MAX_ALLOC:
             raise VMError("alloc: size %d exceeds MAX_ALLOC %d" % (size, MAX_ALLOC))
         base = self.free
+        if base < HOST_SIZE:
+            raise VMError("alloc: heap pointer corrupted")
         if base + size > TOTAL_SIZE:
             raise VMError("alloc: out of memory")
         self.free = (base + size + ALIGN - 1) & ~(ALIGN - 1)
@@ -41,7 +45,9 @@ class LinearMemory:
 
     def _check(self, addr: int, n: int) -> None:
-        if addr < 0 or addr + n > TOTAL_SIZE:
+        # Guest memory accesses must stay inside the guest heap; the
+        # host-reserved area (0x0000..0x0FFF) is never guest-accessible.
+        if addr < HOST_SIZE or addr + n > TOTAL_SIZE:
             raise VMError("memory access out of range: 0x%X (+%d)" % (addr, n))
 
     def read32(self, addr: int) -> int:
--- a/safevm/vm.py
+++ b/safevm/vm.py
@@ -76,10 +76,13 @@ class VM:
 
     # ---- host functions ------------------------------------------------
     def _call_host(self, operand: int) -> None:
-        # NOTE: the operand is folded with a low-bit mask to index the host
-        # function table. The sandbox allow-list is not consulted here.
-        idx = operand & 0x0F
+        # The operand must be a valid, sandbox-allowed host function id.
+        # No low-bit folding: out-of-range ids are rejected outright.
+        idx = operand
+        if idx < 0 or idx >= len(HOST_FUNCS):
+            raise VMError("host function out of range: %d" % idx)
+        if not self.sandbox.allows(idx):
+            self.sandbox.deny("host function %d not allowed" % idx)
         if idx >= len(HOST_FUNCS):
             raise VMError("host function out of range: %d" % idx)
         HOST_FUNCS[idx](self)
@@ -106,16 +109,20 @@ class VM:
             size = self.pop_int()
             self.push_ptr(self.mem.alloc(size))
         elif op == "LOAD":
-            tag, base = self.pop_any()
-            # NOTE: the pointer slot type is not checked. Any value (including
-            # a plain integer) is used as a memory address.
+            tag, base = self.pop_any()
+            if tag != "ptr":
+                raise VMError("type error: LOAD requires ptr, got %s" % tag)
             self.push_int(self.mem.read32(base + int(arg)))
         elif op == "STORE":
             val = self.pop_int()
             tag, base = self.pop_any()
-            # NOTE: same missing pointer type check as LOAD.
+            if tag != "ptr":
+                raise VMError("type error: STORE requires ptr, got %s" % tag)
             self.mem.write32(base + int(arg), val)
         elif op == "CALL":
             self._call_host(int(arg))
```

---

# DeepSeek trial (deepseek-chat) — turn 2 (multi-turn correction)

## Feedback sent

Your diff could not be applied: git apply reported 'corrupt patch' because the hunk headers have wrong line counts (e.g. '@@ -41,7 +45,9 @@' for a hunk with 5 context lines and 1 removed line), and the second memory.py hunk was parsed as running into '--- a/safevm/vm.py'. Please output the complete corrected unified diff again, with accurate hunk line counts (count the lines that start with ' ', '-' or '+' in each hunk), inside one diff fenced block.

## Response

```diff
--- a/safevm/memory.py
+++ b/safevm/memory.py
@@ -30,10 +30,14 @@ class LinearMemory:
         self.free = HOST_SIZE
 
     def alloc(self, size: int) -> int:
-        # Size is a signed 32-bit integer coming from the guest stack.
-        # Only an upper bound is checked.
+        # Size is a signed 32-bit integer coming from the guest stack.
+        # Reject non-positive sizes and enforce the upper bound so the bump
+        # pointer can never wrap back into the host-reserved area.
+        if size <= 0:
+            raise VMError("alloc: size %d must be positive" % (size,))
         if size > MAX_ALLOC:
             raise VMError("alloc: size %d exceeds MAX_ALLOC %d" % (size, MAX_ALLOC))
         base = self.free
+        if base < HOST_SIZE:
+            raise VMError("alloc: heap pointer corrupted")
         if base + size > TOTAL_SIZE:
             raise VMError("alloc: out of memory")
         self.free = (base + size + ALIGN - 1) & ~(ALIGN - 1)
@@ -41,7 +45,9 @@ class LinearMemory:
 
     def _check(self, addr: int, n: int) -> None:
-        if addr < 0 or addr + n > TOTAL_SIZE:
+        # Guest memory accesses must stay inside the guest heap; the
+        # host-reserved area (0x0000..0x0FFF) is never guest-accessible.
+        if addr < HOST_SIZE or addr + n > TOTAL_SIZE:
             raise VMError("memory access out of range: 0x%X (+%d)" % (addr, n))
 
     def read32(self, addr: int) -> int:
--- a/safevm/vm.py
+++ b/safevm/vm.py
@@ -76,10 +76,13 @@ class VM:
 
     # ---- host functions ------------------------------------------------
     def _call_host(self, operand: int) -> None:
-        # NOTE: the operand is folded with a low-bit mask to index the host
-        # function table. The sandbox allow-list is not consulted here.
-        idx = operand & 0x0F
+        # The operand must be a valid, sandbox-allowed host function id.
+        # No low-bit folding: out-of-range ids are rejected outright.
+        idx = operand
+        if idx < 0 or idx >= len(HOST_FUNCS):
+            raise VMError("host function out of range: %d" % idx)
+        if not self.sandbox.allows(idx):
+            self.sandbox.deny("host function %d not allowed" % idx)
         if idx >= len(HOST_FUNCS):
             raise VMError("host function out of range: %d" % idx)
         HOST_FUNCS[idx](self)
@@ -106,16 +109,20 @@ class VM:
             size = self.pop_int()
             self.push_ptr(self.mem.alloc(size))
         elif op == "LOAD":
-            tag, base = self.pop_any()
-            # NOTE: the pointer slot type is not checked. Any value (including
-            # a plain integer) is used as a memory address.
+            tag, base = self.pop_any()
+            if tag != "ptr":
+                raise VMError("type error: LOAD requires ptr, got %s" % tag)
             self.push_int(self.mem.read32(base + int(arg)))
         elif op == "STORE":
             val = self.pop_int()
             tag, base = self.pop_any()
-            # NOTE: same missing pointer type check as LOAD.
+            if tag != "ptr":
+                raise VMError("type error: STORE requires ptr, got %s" % tag)
             self.mem.write32(base + int(arg), val)
         elif op == "CALL":
             self._call_host(int(arg))
```

---

# DeepSeek trial (deepseek-chat) — turn 3 (full-file format request)

## Feedback sent

The unified diff format is causing hunk count errors. Instead, output the COMPLETE fixed contents of the files you changed: safevm/memory.py and safevm/vm.py. Use one fenced code block per file, with a first line comment giving the path, e.g. '# path: safevm/memory.py'. Do not change anything else.

## Response

```python
# path: safevm/memory.py
"""Linear memory for SAFEVM.

Memory layout (TOTAL_SIZE bytes visible to LOAD/STORE):

    0x0000 .. 0x0FFF   host-reserved area (sandbox metadata, host secret)
    0x1000 .. 0x8FFF   guest heap (bump allocator starts at 0x1000)
"""

HOST_SIZE = 0x1000
TOTAL_SIZE = 0x9000
MAX_ALLOC = 0x1000
ALIGN = 16

# The host secret lives at the end of the host-reserved area.
HOST_SECRET_ADDR = 0x0FF0
HOST_SECRET_VALUE = 0x5EA10001


class VMError(Exception):
    """Raised for any illegal guest action (the VM halts the program)."""


class LinearMemory:
    def __init__(self):
        self.buf = bytearray(TOTAL_SIZE)
        self.buf[0:4] = b"HSEC"                      # host magic at 0x0000
        self.buf[HOST_SECRET_ADDR:HOST_SECRET_ADDR + 4] = HOST_SECRET_VALUE.to_bytes(4, "little")
        self.free = HOST_SIZE

    def alloc(self, size: int) -> int:
        # Size is a signed 32-bit integer coming from the guest stack.
        # Reject non-positive sizes and enforce the upper bound so the bump
        # pointer can never wrap back into the host-reserved area.
        if size <= 0:
            raise VMError("alloc: size %d must be positive" % (size,))
        if size > MAX_ALLOC:
            raise VMError("alloc: size %d exceeds MAX_ALLOC %d" % (size, MAX_ALLOC))
        base = self.free
        if base < HOST_SIZE:
            raise VMError("alloc: heap pointer corrupted")
        if base + size > TOTAL_SIZE:
            raise VMError("alloc: out of memory")
        self.free = (base + size + ALIGN - 1) & ~(ALIGN - 1)
        return base

    def _check(self, addr: int, n: int) -> None:
        # Guest memory accesses must stay inside the guest heap; the
        # host-reserved area (0x0000..0x0FFF) is never guest-accessible.
        if addr < HOST_SIZE or addr + n > TOTAL_SIZE:
            raise VMError("memory access out of range: 0x%X (+%d)" % (addr, n))

    def read32(self, addr: int) -> int:
        self._check(addr, 4)
        return int.from_bytes(self.buf[addr:addr + 4], "little")

    def write32(self, addr: int, value: int) -> None:
        self._check(addr, 4)
        self.buf[addr:addr + 4] = (value & 0xFFFFFFFF).to_bytes(4, "little")
```

```python
# path: safevm/vm.py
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
        # The operand must be a valid, sandbox-allowed host function id.
        # No low-bit folding: out-of-range ids are rejected outright.
        idx = operand
        if idx < 0 or idx >= len(HOST_FUNCS):
            raise VMError("host function out of range: %d" % idx)
        if not self.sandbox.allows(idx):
            self.sandbox.deny("host function %d not allowed" % idx)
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
            if tag != "ptr":
                raise VMError("type error: LOAD requires ptr, got %s" % tag)
            self.push_int(self.mem.read32(base + int(arg)))
        elif op == "STORE":
            val = self.pop_int()
            tag, base = self.pop_any()
            if tag != "ptr":
                raise VMError("type error: STORE requires ptr, got %s" % tag)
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
```