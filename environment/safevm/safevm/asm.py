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

