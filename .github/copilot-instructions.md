

## Passive Millisecond Optimization (Universal All-IDE Rule)
- Offload all heavy compute, dependencies, builds, tests, and multi-step runs to VPS (ms-cluster / /root/projects) so the Windows laptop stays cool and fast.
- Never offload tiny read-only commands (ls, git status, cat, g) one-by-one over SSH; run natively on VPS (ms-dev) or batch into one compound command.
- Whenever verifying/optimizing any Python, JS/TS, Go, PowerShell, or C/C++ app taking >150ms on VPS, passively run ast-anything scan -- <cmd> (or MCP) and auto-port portable CPU hotspots (ast-anything go --agent codex -- <cmd> or --agent claude) with 100% replay proof.