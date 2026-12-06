
# Mandatory Cluster Offload (ms-cluster: 20 Nodes / 50 vCPUs / 309 GB RAM)
- Keep file reading/editing local, and offload ALL shell commands (installs, builds, tests, scripts, linters, heavy runs) to the 20-node cluster:
  ms-offload "<command>"
- For parallel multi-task or subagent batches, use:
  ms-offload "msc rs batch --tasks-file tasks.txt"
- To pull generated files back locally, run: ms-pull
