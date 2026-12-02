# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow v5 input of the flow receiver (add-netflow-v5-input).

Decoding, exporter attribution, sampling, flow time and lost flows. The
``sflow`` service runs it; the common flow aggregation does the rest.
"""
