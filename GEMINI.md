
# Mandatory Cluster Offload (ms-cluster: 20 Nodes / 50 vCPUs / 309 GB RAM)
- Keep file reading/editing local, and offload ALL shell commands (installs, builds, tests, scripts, linters, heavy runs) to the 20-node cluster:
  ms-offload "<command>"
- For parallel multi-task or subagent batches, use:
  ms-offload "msc rs batch --tasks-file tasks.txt"
- To pull generated files back locally, run: ms-pull

## Passive Millisecond Optimization (Universal All-IDE Rule)
- Offload all heavy compute, dependencies, builds, tests, and multi-step runs to VPS (ms-cluster / /root/projects) so the Windows laptop stays cool and fast.
- Never offload tiny read-only commands (ls, git status, cat, g) one-by-one over SSH; run natively on VPS (ms-dev) or batch into one compound command.
- Whenever verifying/optimizing any Python, JS/TS, Go, PowerShell, or C/C++ app taking >150ms on VPS, passively run ast-anything scan -- <cmd> (or MCP) and auto-port portable CPU hotspots (ast-anything go --agent codex -- <cmd> or --agent claude) with 100% replay proof.