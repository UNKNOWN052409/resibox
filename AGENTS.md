# Thermal-Aware + Speed-First Offload Rules (ms-cluster: 20 Containers / ~300 GB RAM)
1. Thermal-Aware Threshold (80C / 60% CPU Guard):
   - When laptop is COOL (no %TEMP%\ms-hot.flag): keep single tiny <15s read-only checks (git status, ls, rg, --help) LOCAL for 0.2s speed.
   - When running multiple concurrent projects/subagents OR whenever %TEMP%\ms-hot.flag exists (laptop >=80C or >=60% CPU): offload ALL non-trivial and batched work to ms-cluster immediately to keep the laptop cool.
   - Keep Windows-only Win32/GUI/.exe contracts LOCAL (never send Windows-only binaries to Linux workers).
2. Heavy & Parallel Compute (ALWAYS Offload):
   - Full builds, compiles, test suites, heavy scripts -> ms-offload "<command>" (use `ms-offload -NoSync` when source files did not change).
   - For 2+ independent checks (build + lint + typecheck + tests), ALWAYS batch in ONE parallel call across all 20 nodes:
     ms-offload "msc rs batch --tasks-file tasks.txt"
3. Fail-Fast & Ship-First:
   - Never loop-retry a failed offload; fail fast. High/Max/Ultra quality, max 3-5 reads before editing, zero audit loops.