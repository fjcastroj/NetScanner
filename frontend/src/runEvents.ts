/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Francisco Javier Castro Jiménez
 * Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
 * Computer Engineering, Universidad Internacional de La Rioja (UNIR).
 */

// "A discovery run has just finished", from the page that saw it to the
// summary bar (refresh-ui-style D7). The discovery page already polls the run
// it follows; it announces the end once, and the bar refreshes its three
// values once. The event carries no data and causes no request by itself.
export const RUN_FINISHED_EVENT = 'netscanner:run-finished'

export function announceRunFinished(): void {
  window.dispatchEvent(new Event(RUN_FINISHED_EVENT))
}
