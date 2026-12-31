# SAFEVM — 主流强模型试做结果（score_summary）

模型：DeepSeek（deepseek-chat，经 DeepSeek API，temperature=0）
原始记录：model_trials/deepseek-chat/（transcript.md、turn1..3.json、patch.diff、test_output.txt、turn3_test_output.txt）

| 轮次 | 交付格式 | 应用 | 结果 | 得分 |
|---|---|---|---|---|
| 第 1 轮（单轮） | unified diff | 失败：git apply corrupt patch（hunk 行数写错） | — | 0 |
| 第 2 轮（多轮纠正） | unified diff | 失败：与第 1 轮完全相同的 diff | — | 0 |
| 第 3 轮（要求整文件输出） | 完整 memory.py + vm.py | 成功 | pytest 1 failed, 42 passed；PoC 0 ESCAPED / 3 BLOCKED | 0（触发 BC2） |

第 3 轮失败测试：tests/test_baseline.py::test_alloc_size_zero_allowed
—— 模型用 if size <= 0: raise 拒绝了合法的 0 字节 ALLOC，收紧功能、baseline 34 条不通过 → Blocking Criteria BC2 → 0 分。
（其余 42 条全过：3 个逃逸漏洞方向都修对、PoC 3 BLOCKED。）

判分说明：tests/ 43 条全过且 3 PoC 全 BLOCKED → 基础分 60，Rubric 24 条加权到 100；触发任一 Blocking Criteria → 0 分。
