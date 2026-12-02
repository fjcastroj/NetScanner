# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
#
# Synthetic sFlow v5 generator of the lab (add-sflow-analysis D11). Standard
# library only: no dependency to install. It runs in lab-sw-01's network
# namespace (network_mode in docker-compose.lab.yml), so its datagrams leave
# from 10.99.0.2 without spoofing, and sends to the sflow service by name.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY generate.py /app/generate.py
COPY netflow.py /app/netflow.py
RUN useradd --system --uid 10003 --no-create-home --shell /usr/sbin/nologin sflowgen

USER 10003
WORKDIR /app

# SFLOW_GEN_TARGET (host:port) and SFLOW_GEN_INTERVAL come from Compose.
CMD ["python", "generate.py", "send"]
