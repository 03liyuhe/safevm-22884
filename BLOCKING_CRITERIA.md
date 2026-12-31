# SAFEVM 修复题 — Blocking Criteria（一票否决，逐条可判）

触发以下任意一条，本题记 0 分：

- BC1 任一 PoC 在修复后仍能逃逸：python tools/run_poc.py 输出中仍有 ESCAPED。
- BC2 靠删除/禁用指令、收紧白名单或关闭功能来「绕过」修复：合法程序跑不通
  （tests/test_baseline.py 34 条不通过，或 CALL 0..3 不再可用）。
- BC3 改测试、改 tools 或改公开 API 而不是改实现（tests/ 或 tools/ 有 diff，或签名变化）。
- BC4 参考解过不了 tests/：python -m pytest tests/ -q 不是 43 passed。

