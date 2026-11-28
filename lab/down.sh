#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Tear down the VIGIA lab and remove the access host bridge.
set -euo pipefail
cd "$(dirname "$0")"

sudo containerlab destroy -t topology.clab.yml --cleanup || true

BR=br-access
if ip link show "$BR" >/dev/null 2>&1; then
    echo "removing host bridge $BR"
    sudo ip link set "$BR" down
    sudo ip link delete "$BR" type bridge
fi
