#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Print the detection-matrix table and false-positive count (source of truth
for docs/DETECTION-MATRIX.md)."""
from vigia_collector import scenarios

print(scenarios.format_markdown(scenarios.run_matrix()))
print()
print("false positives over 50 legitimate attested observations:",
      scenarios.false_positive_count(50))
