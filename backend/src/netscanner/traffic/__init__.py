# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Reading of sFlow traffic data (add-sflow-analysis D7, D9, D10; traffic-analysis spec).

Everything here is computed when reading from the stored aggregates, counter
samples and reception records: interface usage, counter-sample rates, top
senders, receivers and protocols over a range, the receiver status and the
deviations. Nothing is stored, and nothing is sent to the network.
"""
