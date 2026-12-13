<!--
  SPDX-License-Identifier: Apache-2.0
  Copyright 2026 Francisco Javier Castro Jiménez
  Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
  Computer Engineering, Universidad Internacional de La Rioja (UNIR).
-->

# Instructions for coding agents

This file is the source of truth for how coding agents commit in this
repository. An agent that keeps its own notes or memory keeps them in step
with this file, and this file wins when they differ.

## Pre-commit hooks: all must pass

Every commit runs the hooks of `.pre-commit-config.yaml`:

- confidentiality check;
- licence header check;
- gitleaks (`Detect hardcoded secrets`);
- Ruff (`ruff check` and `ruff format`).

Every hook must run and pass. Never bypass them: no `--no-verify` and no
`SKIP=`.

There is one exception, for the two Ruff hooks. `ruff check` or
`ruff format` may show `Skipped` only when all three conditions hold for
that hook:

1. its reason is exactly `(no files to check)`;
2. `git diff --cached --name-only -- '*.py'` is empty, checked right before
   `git commit`;
3. `SKIP` is not defined in the environment of the commit.

Any other skip means stop the commit and report it to the author. That
includes:

- `SKIP=` being set;
- a hook that is not installed, or does not run;
- any skip of the confidentiality check, the licence header check or
  gitleaks.

A failing hook also means stop and report. Never work around a hook.

## Commits from a Linux container

On the Windows workstation, commits are made from an ephemeral
`python:3.12-slim` container. The steps:

1. **Before.** Save `git config --local --list`.
2. **Run the container:**
   - `docker run --rm`, with no named volumes;
   - the repository mounted at `/repo`;
   - the pre-commit cache in a folder outside the repository, mounted at
     `/root/.cache/pre-commit` (on the workstation:
     `C:\desarrollos\.precommit-cache`, created if missing);
   - network access only to install git, pre-commit and the hook
     environments. The first run compiles gitleaks; later runs use the cache.
3. **Inside the container:**
   - `apt-get install git`;
   - `pip install pre-commit`;
   - `git config --global --add safe.directory /repo`;
   - `git add <paths>`;
   - the exception checks above: the staged `*.py` list and `SKIP`;
   - `git commit`.
4. **Identity.** Use the repository's own identity, from
   `git config --local`. Never pass another one with `-c` or environment
   variables.
5. **The hook.** The installed hook (`.git/hooks/pre-commit`) falls back to
   the `pre-commit` on the `PATH` when it cannot find the Windows Python it
   was installed with, so the hooks run inside the container.
   - It must have LF line endings and start with `#!/usr/bin/env bash`.
   - After a `pre-commit install` from Windows, `cannot exec
     '.git/hooks/pre-commit'` or `Syntax error: "(" unexpected` means CR
     characters or an extra `#!/bin/sh` first line. Remove both:
     `sed -i 's/\r$//; 1{/^#!\/bin\/sh$/d}' .git/hooks/pre-commit`.
6. **Settings.** Change no repository setting (`core.filemode`,
   `core.autocrlf`, `core.worktree`, `core.hooksPath`). Do not export
   `GIT_DIR`.
7. **After.** Compare `git config --local --list` with the saved copy; it
   must be unchanged.
8. **Report** the commit hash, the output of every hook and the result of the
   exception checks.

The README section "Commits from a Linux container" gives a PowerShell
example of the same steps.
