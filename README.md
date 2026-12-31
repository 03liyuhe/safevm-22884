# SAFEVM — B6「Security Patching · 虚拟机/运行时 · 专家」题（订单 #22884）

一道安全修补（Security Patching）高难题：给一个 Python 栈式字节码虚拟机 safevm，修复 3 个可组合的
沙箱逃逸漏洞（CWE-190→787、CWE-125、CWE-843），并保持 34 条合法行为基线测试不回归。

## 目录

| 路径 | 内容 |
|---|---|
| task/instruction.md | 题目说明（现状 / 目标 / 3 个漏洞现象 / 环境 / 交付要求） |
| environment/Dockerfile、run_tests.sh | Harbor 风格可复现环境（python:3.12-slim + pytest） |
| environment/safevm/ | 初始仓库（含漏洞的 starter）：safevm/*.py、tests/、tools/ |
| solution/solve.sh、reference.patch | 参考解（约 20 行改动，改 2 个文件） |
| RUBRIC.md | 24 条是/否 rubric（代码质量 6 / 测试质量 6 / 修改范围 6 / 代码规范 6） |
| BLOCKING_CRITERIA.md | 4 条一票否决（BC1..BC4） |
| model_trials/ | DeepSeek（deepseek-chat）试做：transcript、patch、输出、判分 |
| verification/ | 初始/参考/变异的真实运行输出 |

## 快速验证（已实测）

    # 初始（有漏洞）
    cd environment/safevm && python -m pytest tests/ -q      # 8 failed, 35 passed
    python tools/run_poc.py                                   # RESULT: 3 ESCAPED / 0 BLOCKED (rc=1)

    # 参考解
    bash solution/solve.sh
    python -m pytest tests/ -q                                # 43 passed
    python tools/run_poc.py                                   # RESULT: 0 ESCAPED / 3 BLOCKED (rc=0)
    python tools/mutation_check.py                            # 3 partial mutations FAIL, equivalent fix PASS

## 3 个漏洞与修复

| # | 位置 | 现象 | 修复 |
|---|---|---|---|
| 1 | memory.py alloc | size 有符号比较只查上界：-1024 通过检查，free 回绕进宿主区 0x0000..0x0FFF | size < 0 or size > MAX_ALLOC 时 raise VMError |
| 2 | vm.py _call_host | CALL 编号 & 0x0F 掩码后直接查表，绕过 white-list 调到 7=sys_secret | 不掩码；不在 sandbox.allowed_functions 或越界 → raise |
| 3 | vm.py LOAD/STORE | 不检查槽位类型，int 当地址用（PUSH 0x0FF0; LOAD 0 读出 host secret） | tag != "ptr" → raise VMError |

## 模型试做（摘要）

DeepSeek deepseek-chat：单轮/多轮 diff 因 hunk 计数错误无法 git apply（0 分）；改整文件输出后
**1 failed, 42 passed** + 3 PoC BLOCKED，但把合法 size=0 的 ALLOC 也拒绝（baseline 挂 1 条）→ 触发 BC2 → 0 分。
详见 model_trials/score_summary.md。

## 来源与授权

全部原创（代码 MIT、文档 CC-BY-4.0，可用于 AI 训练评测并允许改写）。无第三方代码/数据。

