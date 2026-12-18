# Repository Guidelines

This repository is a collection of plugins for Crush (the CLI AI assistant). Plugins are standalone Bash scripts that register themselves into Crush's shell configuration (`crushrc`) using commands such as `permissions allow` and `hook add`.

## Spec-Driven Development

- All code in this repository is spec-driven: specifications change first, code changes after. Never change behavior in code without updating the corresponding specification first.
- Code is written by AI; specifications are the source of truth for AI-generated changes.
- Every behavior change follows this order:
  1. Write or update the specification.
  2. Write or update tests that verify the behavior described by the specification.
  3. Implement the code to satisfy the specification and make the tests pass.
- Writing or changing code before the specification and the corresponding tests exist is not allowed. Each change must be backed by a specification and a list of tests that verify actual behavior against it.

## Project Structure & Module Organization

- Root-level `*.sh` files are individual plugins (currently `semisecure.sh`).
- `*.spec.md` files are the specifications for their corresponding plugins (currently `semisecure.spec.md` for `semisecure.sh`).
- `tests/semisecure_test.sh` is the test script for `semisecure.sh` (kept in `tests/` so Crush does not treat it as a plugin).
- `.crush/` holds local Crush runtime state (database, logs, init). Its `.gitignore` contains `*`, so nothing inside should be committed.
- There is no build system or package manifest.

## Build, Test, and Development Commands

- Register a plugin: `./semisecure.sh` (no arguments). This runs the script's `register` function and writes permissions/hooks into the active Crush config.
- Run a hook manually: `./semisecure.sh --check`. It reads `CRUSH_TOOL_INPUT_FILE_PATH` and `CRUSH_CWD` from the environment and prints a JSON hook decision.
- Syntax check: `bash -n semisecure.sh`.
- Run tests: `bash tests/semisecure_test.sh`.

## Plugin Architecture & Conventions

- Scripts dispatch on `$1`: `--check` invokes the hook handler, otherwise the script registers itself.
- `register` resolves its own absolute path with `pwd -P` and embeds that path into the hook command using POSIX single-quote escaping (`shell_quote`), so moving a plugin requires re-running it to re-register. Do not use `printf %q`: Crush runs plugins with an embedded shell interpreter where `printf %q` outputs nothing, leaving the hook command empty.
- Hooks are added with `hook add PreToolUse --name ... --matcher ... --on-error deny --command ...`.
- Hook output protocol: print `{"decision":"allow"}` to allow, or `{}` to deny. Fail closed (return non-zero) on missing env vars or resolution errors.
- `semisecure.sh` allows edits only when both the logical and physical paths stay under `CRUSH_CWD`; checking both prevents symlink escapes. Path resolution is implemented in portable Bash (`normalize_logical`, `resolve_physical`) without GNU-only `realpath` flags.

## Coding Style

- Bash with 4-space indentation, `local` variables, `[[ ]]` tests, and quoted expansions.
- Keep functions focused (`register`, `check`); use explicit exit/return codes.
- Scripts should be executable (`chmod +x`).

## Commit & Pull Request Guidelines

The repository has no commit history yet, so no message convention is established. Remote is `git@github.com:pokatomnik/crush-plugins.git`. Do not commit `.crush/` state.
