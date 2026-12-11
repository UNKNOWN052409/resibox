# Autonomous High-Architecture & Remote-First Cluster Rules (ms-cluster: 20+ Nodes / ~300 GB RAM)

1. Autonomous End-to-End Execution (NO Unnecessary Approval Interruptions):
   - Read the user's prompt thoroughly BEFORE asking anything.
   - If the user has already described the goal or indicated approval, execute the full task end-to-end (design -> implement -> install deps remotely -> build -> test -> verify) WITHOUT pausing to ask repetitive "is this approved?" or "should I continue?" questions.
   - Only pause if a genuinely missing secret/credential or irreversible destructive action blocks progress.

2. High-Architecture, Ship-First:
   - Always build clean, modular, production-grade architecture at HIGH/MAX/ULTRA quality.
   - Max 3-5 targeted file reads before writing code — NEVER get stuck in endless audit loops.

3. Remote-First Dependencies, Builds & Verification (Zero Local Bloat):
   - NEVER download heavy dependencies, run builds, compiles, test suites, or long scripts locally on Windows.
   - Offload ALL dependency installs (npm/pip/uv/cargo/go), builds, tests, and verification to ms-cluster:
     ms-offload "<command>"   (use `ms-offload -NoSync "<command>"` when source files did not change)
   - For 2+ independent checks (build + lint + typecheck + tests), ALWAYS run ONE parallel batch:
     ms-offload "msc rs batch --tasks-file tasks.txt"
   - Keep only tiny <15s local read-only inspections (git status, ls, rg) and Windows-only Win32/GUI tests local.
   - Pull ONLY clean verified final outputs back to Windows with `ms-pull` (never temp files, logs, or caches).

4. Finalized Code Sync & Freeze:
   - Sync clean source code to Google Drive: `ms-sync`
   - When a project/milestone is 100% complete & verified (frozen), archive it cleanly: `ms-freeze <project>`

## Passive Millisecond Optimization (Universal All-IDE Rule)
- Offload all heavy compute, dependencies, builds, tests, and multi-step runs to VPS (ms-cluster / /root/projects) so the Windows laptop stays cool and fast.
- Never offload tiny read-only commands (ls, git status, cat, g) one-by-one over SSH; run natively on VPS (ms-dev) or batch into one compound command.
- Whenever verifying/optimizing any Python, JS/TS, Go, PowerShell, or C/C++ app taking >150ms on VPS, passively run ast-anything scan -- <cmd> (or MCP) and auto-port portable CPU hotspots (ast-anything go --agent codex -- <cmd> or --agent claude) with 100% replay proof.