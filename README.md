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

## Usage

Register the plugin (adds permissions and hooks to the active Crush shell config):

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
