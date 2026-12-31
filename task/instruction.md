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

