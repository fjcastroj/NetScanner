/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  build: {
    // The declared browser support of the web-ui spec (refresh-ui-style D2),
    // set explicitly so it does not move with Vite's Baseline date. It also
    // drives cssTarget.
    target: ['chrome111', 'edge111', 'firefox114', 'safari16.4'],
  },
  server: {
    // In development the API runs locally (python -m netscanner.api).
    proxy: { '/api': 'http://127.0.0.1:8000' },
  },
  test: {
    environment: 'jsdom',
    restoreMocks: true,
  },
})
