# crush-plugins

Plugins for [Crush](https://github.com/charmbracelet/crush) (the CLI AI assistant).

## Plugins

### `semisecure.sh`

A semi-secure tool policy plugin. It registers Crush permissions and hooks so that:

- read-only and non-filesystem tools are allowed;
- `edit`, `write`, `multiedit`, and `download` are allowed only inside the current working directory, otherwise they fall back to Ask;
- `bash` is allowed by default, but commands matching the dangerous-pattern blacklist (`BASH_BLACKLIST`) fall back to Ask;
- destructive `rm` commands are allowed only for simple commands targeting paths strictly inside temporary directories (`/tmp`, `/private/tmp`, `$TMPDIR`);
- user approvals given on Ask for `bash` are persisted to `allowed.txt` and exact matching commands are allowed automatically afterwards.

The full policy is described in [`semisecure.spec.md`](semisecure.spec.md).

## Installation

Install the plugins from GitHub with Crush's plugin manager (installs every non-hidden `*.sh` at the repository root into the user-wide plugins directory):

```bash
crush plugin install pokatomnik/crush-plugins
```

To install into the current project's `.crush/plugins` instead (so the pinned version can be committed and shared with the team):

```bash
crush plugin install pokatomnik/crush-plugins --project
```

You can pin a branch, tag, or commit with `@ref`, e.g. `pokatomnik/crush-plugins@v1.0.0`. Other useful commands:

```bash
crush plugin list                              # see installed plugins and pinned commits
crush plugin update pokatomnik/crush-plugins   # update to the latest commit
crush plugin uninstall pokatomnik/crush-plugins
```

Crush executes the installed plugin scripts automatically on startup, so no manual registration is needed.

## Usage

After installation no manual registration is required. To register manually from a local checkout (adds permissions and hooks to the active Crush shell config):

```bash
./semisecure.sh
```

Run the hook handler manually:

```bash
./semisecure.sh --check
./semisecure.sh --permission-result
```

Run tests:

```bash
bash tests/semisecure_test.sh
```

## Development

This repository is spec-driven: update `*.spec.md` first, then implementation and tests.

## License

MIT. See [`LICENSE`](LICENSE).
