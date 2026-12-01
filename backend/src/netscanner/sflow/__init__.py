# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""sFlow v5 reception (add-sflow-analysis, sflow-receiver spec).

``classify`` tells flow protocols apart by their first bytes (D14) and
``decode`` reads sFlow v5 datagrams with a bounds check before every read
(D4). Neither imports the SNMP client or the credential store.
"""
