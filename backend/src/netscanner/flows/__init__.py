# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Flow records independent of the protocol, and their interval aggregation.

add-netflow-v5-input design D2: sFlow samples and NetFlow records become
``FlowRecord`` values, and one aggregator turns them into interval records.
"""
