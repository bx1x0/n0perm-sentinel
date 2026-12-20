# Contributing

1. Every adapter needs tests: argv construction + flag-injection rejection +
   parser fixture + garbage-input parser test (external), or behavior tests
   against local servers (built-in). No adapter merges untested.
2. Stdlib only at runtime. No new dependencies without discussion.
3. argv arrays only. Never `shell=True`, never string commands.
4. Network adapters must declare `network=True` and a `target_param` so the
   scope gate applies.
5. Parsers must never crash on empty/garbage output.
6. Run the full suite before submitting:
   `coverage run -m pytest tests -q && coverage report`
