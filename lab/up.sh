#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Bring up the VIGIA lab. Creates the access host bridge, then deploys the
# containerlab topology. Requires: docker, containerlab, root (for the bridge).
set -euo pipefail
cd "$(dirname "$0")"

BR=br-access
if ! ip link show "$BR" >/dev/null 2>&1; then
    echo "creating host bridge $BR"
    sudo ip link add name "$BR" type bridge
    sudo ip link set "$BR" up
fi

echo "deploying topology"
sudo containerlab deploy -t topology.clab.yml

cat <<'EOF'

Lab is up. Next:
  * Routers r1..r5 should form OSPF adjacencies (check:
      sudo docker exec clab-vigia-r1 vtysh -c 'show ip ospf neighbor')
  * Start the sensor (see lab/README.md "Running the sensor").
  * Reproduce attacks from the attacker node (see lab/attacks/README.md);
    they refuse to run unless VIGIA_LAB_CONFIRM=1 is set.
EOF
