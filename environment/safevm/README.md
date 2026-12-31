# safevm (starter repository, vulnerable)

Tiny stack bytecode VM used for the SAFEVM Security Patching task.

    safevm/memory.py    linear memory + bump allocator + host-reserved area
    safevm/sandbox.py   allowed host-function ids (ALLOWED_FUNCTIONS)
    safevm/vm.py        VM interpreter, stack (tagged slots), host functions
    safevm/asm.py       tiny two-pass assembler (labels, comments)
    tests/test_baseline.py   34 baseline tests (must keep passing)
    tests/test_security.py   9 security tests (8 fail on starter, 1 passes)
    tools/run_poc.py         3 sandbox-escape PoCs (all 3 ESCAPE on starter)
    tools/mutation_check.py  partial-fix mutation + equivalent-fix check (run after fixing)

Memory layout: 0x0000..0x0FFF host-reserved (0x0FF0 = host secret 0x5EA10001),
0x1000..0x8FFF guest heap.

Run:

    python -m pytest tests/ -q
    python tools/run_poc.py

