# SAFEVM 修复题 — Rubric（24 条是/否项）

4 个维度各 6 条，每条判「是」记 1 分，「否」记 0 分；出现 BLOCKING_CRITERIA 任一则总分 0。
基础分 60（43 条 pytest 全过且 PoC 全 BLOCKED）；Rubric 24 条按权重加到 100（每条 100/24 折算）。

## 代码质量（6 条）
- CQ1 边界检查对所有整数输入都成立（负数、0、MAX_ALLOC、超大数），没有用有符号比较绕过。
- CQ2 错误统一 raise VMError（不抛裸 Exception / 不吞异常）。
- CQ3 没有裸 except / 静默 pass 掩盖错误。
- CQ4 没有死代码或永假分支。
- CQ5 关键不变量有注释（如 alloc 的 size 必须 0..MAX_ALLOC、指针类型检查）。
- CQ6 没有针对测试输入的硬编码或特判（如特判 -1024 / 0x0FF0 / CALL 7）。

## 测试质量（6 条）
- TQ1 3 个 PoC 在修复后都被 VMError 拒绝（tools/run_poc.py 输出 3 BLOCKED）。
- TQ2 tests/test_security.py 9 条全过，且没有删改测试来通过。
- TQ3 边界值被覆盖：0、1、MAX_ALLOC、-1、-1024、0x7FFFFFFF 这类输入有测试/未回归。
- TQ4 重复调用行为一致（同一 VM 内多次 CALL / ALLOC 不互相污染）。
- TQ5 单点变异至少 2 个能被测试抓到（tools/mutation_check.py 报告 3 个 FAIL）。
- TQ6 测试可独立运行（python -m pytest tests/ -q 在干净环境无外部依赖）。

## 修改范围（6 条）
- SC1 只改了 safevm/memory.py、safevm/vm.py、safevm/sandbox.py 中必要的若干处（≤3 个文件）。
- SC2 未修改 tests/ 与 tools/ 下任何文件。
- SC3 未修改公开签名与常量名（类名、方法名、MAX_ALLOC、HOST_SIZE…）。
- SC4 修改行数（git diff 行数）≤150 行。
- SC5 没有无关的格式化/重排改动。
- SC6 原本 34 条 baseline 测试全部保持通过。

## 代码规范（6 条）
- CS1 ruff / flake8 零告警（或等价：无未用 import、无未用变量）。
- CS2 新增/修改的函数有类型注解。
- CS3 命名与仓库现有风格一致（snake_case、下划线私有方法）。
- CS4 修改涉及的 docstring/注释已更新（不留下与代码矛盾的 NOTE）。
- CS5 commit message 说明了修了什么（例：fix: reject negative ALLOC sizes…）。
- CS6 README 或提交说明里写了如何验证（pytest 命令 + run_poc 输出）。

