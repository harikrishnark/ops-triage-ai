#!/usr/bin/env bash
set -euo pipefail

echo "=== OpsTriage Quick Endpoint Health Check ==="
echo "Hostname : $(hostname)"
echo "OS       : $(uname -srm)"
echo "Date     : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo ""
echo "--- Disk Utilization (/) ---"
df -h / | awk 'NR==1 || NR==2 {print}'
echo ""
echo "--- Localhost Resolution ---"
python3 -c "import socket; print('localhost ->', socket.gethostbyname('localhost'))"
echo "=== Check Complete ==="
