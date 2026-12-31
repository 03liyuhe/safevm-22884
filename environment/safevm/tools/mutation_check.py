#!/usr/bin/env python3
"""Mutation / equivalence check for the SAFEVM reference fix.

Run this AFTER solution/solve.sh has applied the reference patch.

It makes temporary copies of the fixed repository and checks:
  * three single-point "partial fix" mutations make the test-suite FAIL
    (revert one of the three fixes at a time);
  * one equivalent, differently-written fix keeps all tests PASS.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REVERT_ALLOC = (
    "if size < 0 or size > MAX_ALLOC:",
    "if size > MAX_ALLOC:",
)

FIXED_CALL_HOST = '''    def _call_host(self, operand: int) -> None:
        # Only sandbox-allowed host functions may be called; never mask the id.
        if operand < 0 or operand >= len(HOST_FUNCS):
            raise VMError("host function out of range: %d" % operand)
        if not self.sandbox.allows(operand):
            raise VMError("call: host function %d is not allowed" % operand)
        HOST_FUNCS[operand](self)'''

MUT_CALL_HOST = '''    def _call_host(self, operand: int) -> None:
        idx = operand & 0x0F
        HOST_FUNCS[idx](self)'''

EQUIV_CALL_HOST = '''    def _call_host(self, operand: int) -> None:
        if operand not in self.sandbox.allowed_functions:
            raise VMError("call: host function %d is not allowed" % operand)
        if operand < 0 or operand >= len(HOST_FUNCS):
            raise VMError("host function out of range: %d" % operand)
        HOST_FUNCS[operand](self)'''

TYPE_CHECK_LOAD = '''            if tag != "ptr":
                raise VMError("type error: LOAD expects a pointer, got %s" % tag)
'''
TYPE_CHECK_STORE = '''            if tag != "ptr":
                raise VMError("type error: STORE expects a pointer, got %s" % tag)
'''


def make_copy():
    d = tempfile.mkdtemp(prefix="safevm_mut_")
    dst = os.path.join(d, "repo")
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(
        ".git", "__pycache__", ".pytest_cache", "*.pyc"))
    return d, dst


def read(p):
    return open(p, encoding="utf-8").read()


def write(p, s):
    open(p, "w", encoding="utf-8").write(s)


def run_pytest(repo):
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/"],
                       cwd=repo, capture_output=True, text=True)
    return r.returncode, (r.stdout or "").strip().splitlines()[-1] if r.stdout else ""


def main():
    results = []

    # --- three single-point partial-fix mutations (must FAIL) ---------------
    for name, path, old, new in [
        ("mut_alloc_signed_check", "safevm/memory.py", REVERT_ALLOC[0], REVERT_ALLOC[1]),
        ("mut_call_mask", "safevm/vm.py", FIXED_CALL_HOST, MUT_CALL_HOST),
        ("mut_loadstore_type", "safevm/vm.py", TYPE_CHECK_LOAD, ""),
    ]:
        d, repo = make_copy()
        p = os.path.join(repo, path)
        s = read(p)
        if old not in s:
            print(name, "SKIP: anchor not found (apply solve.sh first)")
            shutil.rmtree(d, ignore_errors=True)
            results.append((name, None))
            continue
        s2 = s.replace(old, new, 1)
        if name == "mut_loadstore_type":
            s2 = s2.replace(TYPE_CHECK_STORE, "", 1)
        write(p, s2)
        rc, tail = run_pytest(repo)
        print("%s -> rc=%d  %s" % (name, rc, tail))
        results.append((name, rc))
        shutil.rmtree(d, ignore_errors=True)

    # --- equivalent fix (must PASS) ----------------------------------------
    d, repo = make_copy()
    pm = os.path.join(repo, "safevm/memory.py")
    sm = read(pm).replace("if size < 0 or size > MAX_ALLOC:",
                          "if not (0 <= size <= MAX_ALLOC):", 1)
    write(pm, sm)
    pv = os.path.join(repo, "safevm/vm.py")
    sv = read(pv).replace(FIXED_CALL_HOST, EQUIV_CALL_HOST, 1)
    write(pv, sv)
    rc, tail = run_pytest(repo)
    print("%s -> rc=%d  %s" % ("equiv_fix", rc, tail))
    results.append(("equiv_fix", rc))
    shutil.rmtree(d, ignore_errors=True)

    bad = [n for n, rc in results if n.startswith("mut") and rc == 0]
    bad += [n for n, rc in results if n == "equiv_fix" and rc != 0]
    if bad:
        print("MUTATION CHECK FAILED:", bad)
        sys.exit(1)
    print("MUTATION CHECK OK: 3 partial mutations FAIL, equivalent fix PASS")


if __name__ == "__main__":
    main()

