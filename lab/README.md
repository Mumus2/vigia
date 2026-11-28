# VIGIA lab

A reproducible, **isolated** OSPF network for exercising the sensor and
measuring detection. containerlab + FRRouting.

```
         area 0 (backbone)                      area 1
     ┌──────────────────────┐          ┌───────────────────────┐
     │   r1 ─── r2 ─── r3    │          │  r3(ABR) ─ r4 ─ r5     │
     │    └──────────┘ (ABR) │          │                  │     │
     └──────────────────────┘          └──────────────────┼─────┘
                                                           │ eth2 (10.1.50.1/24)
                                               ┌───────────┴───────────┐
                                               │   br-access (L2)       │
                                               └───┬───────────────┬────┘
                                            attacker              sensor
                                         10.1.50.66/24        (promisc tap)

   management net 172.30.30.0/24  =  out-of-band attestation channel
```

There is **no route to the outside world**. The management network is the OOB
plane; in a real deployment the attestation agents ship signatures over it,
never over the OSPF VLANs.

## Requirements

- Docker
- [containerlab](https://containerlab.dev/)
- Linux host with root (to create the access bridge)

## Bring up / tear down

```sh
cd lab
./up.sh       # creates br-access, then `containerlab deploy`
./down.sh     # destroys the lab and removes the bridge
```

Check adjacencies:

```sh
sudo docker exec clab-vigia-r1 vtysh -c 'show ip ospf neighbor'
sudo docker exec clab-vigia-r3 vtysh -c 'show ip ospf database'
```

## Why r5's access port is insecure on purpose

`r5` runs OSPF on its access interface (`eth2`) with **no `passive-interface`
and no authentication** — a common real-world misconfiguration. That is exactly
the foothold the attack matrix exploits. The hardened configuration
(`passive-interface` + RFC 5709 HMAC-SHA-256, with per-link keys rotated by the
HKDF daemon) is produced by [`../hardening/`](../hardening/); switching r5 to it
and re-running the matrix is how you show the gap closing.

## Running the sensor

The `sensor` node mounts the repo at `/opt/vigia`. On first boot (needs
internet) build and run it:

```sh
sudo docker exec -it clab-vigia-sensor bash
apt-get update && apt-get install -y gcc make libseccomp-dev
cd /opt/vigia/sensor && make sensor
./build/vigia-sensor -i eth1 | tee /tmp/obs.ndjson
```

Pipe `obs.ndjson` into the collector (`vigia-collector ingest`) to get alerts
and the tamper-evident log.

## Reproducing attacks

See [`attacks/README.md`](attacks/README.md). The injector refuses to transmit
unless it is in the lab subnet and `VIGIA_LAB_CONFIRM=1` is set.
