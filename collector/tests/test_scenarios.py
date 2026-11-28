# SPDX-License-Identifier: Apache-2.0
from vigia_collector import scenarios
from vigia_collector.detection import (
    DISGUISED_LSA,
    LSA_WITHOUT_ATTESTATION,
    NEW_ROUTER_ID,
)


def test_matrix_runs_and_asserts_hold():
    results = scenarios.run_matrix()
    by_name = {r.name: r for r in results}

    # Baseline control raises nothing.
    assert not by_name["legitimate attested LSA"].detected

    # Every attack except the stolen-key case is detected.
    detected = {r.name for r in results if r.detected}
    assert "unattested LSA injection" in detected
    assert "phantom router-id" in detected
    assert "disguised LSA" in detected

    # Disguised is caught twice over.
    dis = by_name["disguised LSA"]
    assert DISGUISED_LSA in dis.alert_kinds
    assert LSA_WITHOUT_ATTESTATION in dis.alert_kinds

    # Phantom router-id is critical.
    assert by_name["phantom router-id"].severity == "critical"
    assert NEW_ROUTER_ID in by_name["phantom router-id"].alert_kinds


def test_stolen_key_is_the_documented_blind_spot():
    results = scenarios.run_matrix()
    stolen = next(r for r in results if r.name == "stolen router key")
    assert not stolen.detected  # the honest gap


def test_no_false_positives_on_legitimate_traffic():
    assert scenarios.false_positive_count(50) == 0


def test_markdown_table_renders():
    table = scenarios.format_markdown(scenarios.run_matrix())
    assert table.startswith("| Attack |")
    assert "stolen router key" in table
