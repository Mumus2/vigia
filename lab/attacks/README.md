# Attack matrix — lab only

> **Authorised testing only.** Everything here is for the isolated VIGIA lab
> (no route to the outside world) to measure detection. These reproduce
> *published* IGP attacks (Nakibly, Kirshon, Gonikman, Boneh — *Persistent OSPF
> Attacks*, NDSS 2012) so that VIGIA's coverage — and its blind spots — can be
> quantified. Do not run the injector on any network you are not explicitly
> authorised to test.

## Safety rails

`inject.py` refuses to transmit unless **both**:

1. `VIGIA_LAB_CONFIRM=1` is set, and
2. the sending interface's IPv4 address is inside the lab access subnet
   `10.1.50.0/24`.

## The matrix

Each attack is launched from the `attacker` node on the access VLAN; the sensor
observes the segment and the collector correlates against attestations. For
each attack we record: **detected?**, **detection latency**, **false
positives**, and **where VIGIA fails**. The filled-in results and methodology
live in [`../../docs/DETECTION-MATRIX.md`](../../docs/DETECTION-MATRIX.md).

| Attack | Injector | Expected VIGIA verdict |
|--------|----------|------------------------|
| Unattested LSA injection | `unattested` | `LSA_WITHOUT_ATTESTATION` (critical) |
| Phantom router-id | `new-router` | `NEW_ROUTER_ID` (critical) |
| Premature MaxAge flush | `maxage` | `MAXAGE_FORGERY` (critical) |
| MaxSeq | `maxseq` | `MAXSEQ_ANOMALY` + unattested |
| Disguised LSA | `disguised` | `DISGUISED_LSA` + `LSA_WITHOUT_ATTESTATION` |
| Stolen router key | (n/a here) | **not detected** — documented limit |

## Usage

```sh
# inside the attacker node (netshoot ships scapy)
cd /opt/attacks
export VIGIA_LAB_CONFIRM=1
python3 inject.py unattested
python3 inject.py disguised
```

## Pure forging (no network)

`lsa_forge.py` builds the LSA/packet bytes with stdlib only and is unit-tested
(`test_lsa_forge.py`). It is what the detection-matrix tooling uses to generate
reproducible stimuli and the corresponding observation streams without needing
a live injection, so the matrix is reproducible in CI as well as in the lab.
