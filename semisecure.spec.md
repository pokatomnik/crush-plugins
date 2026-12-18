# semisecure.sh — Tool Policy Specification

This specification describes the target tool policy that the `semisecure.sh`
plugin must enforce (Crush v1.1.0; see `allToolNames()` in
`internal/config/config.go`, `internal/permission/permission.go`,
`internal/agent/hooked_tool.go`).

## How Crush Interprets Policies

- **Allow** — the call runs without a permission prompt. Granted via
  `permissions allow <tool>`, `permissions allow <tool>:<action>`, a
  `PreToolUse` hook `decision: allow` (per call), `--yolo`/`sysadmin`, a session
  grant, or `--skip-permission` on a custom tool.
- **Ask** — default behavior: Crush shows a permission prompt.
- **Deny** — the call is forbidden. Two different mechanisms:
  - `permissions deny <tool>` — hides the tool from the agent entirely (stronger
    than `allow`: deny wins if a tool is in both lists);
  - a `PreToolUse` hook with `{"decision":"deny",...}` / `exit 2` /
    `--on-error deny` — blocks the specific call; the agent sees an error.
- An empty hook response `{}` is **not Deny**, it means "no opinion": the call
  falls through to the normal permission flow (Ask, or Allow if the tool is in
  `permissions allow`).

## Policy Table

The policies in the table are target policies (the result the script must
produce). `local` — the path is inside `CRUSH_CWD` (the current Crush directory
and its subdirectories; both the logical and physical paths are checked).
`global` — the path is outside `CRUSH_CWD`. For tools that do not work with the
filesystem, the policy is the same in both columns (noted in Comment).

| Tool Name | Policy (local) | Policy (global) | Comment |
| --- | --- | --- | --- |
| agent | Allow | Allow | Does not touch the filesystem. `permissions allow agent`; interactive only, not available to subagents. |
| agent_dispatch | Allow | Allow | Does not touch the filesystem. `permissions allow agent_dispatch`. |
| agent_send | Allow | Allow | Does not touch the filesystem. `permissions allow agent_send`. |
| agent_status | Allow | Allow | Does not touch the filesystem. `permissions allow agent_status`. |
| agent_stop | Allow | Allow | Does not touch the filesystem. `permissions allow agent_stop`. |
| agentic_fetch | Allow | Allow | Does not touch the filesystem directly (internal `web_fetch`/`web_search` work in their own temp directory). `permissions allow agentic_fetch`. |
| bash | Allow | Allow | Allow by default. Runs commands/filesystem operations anywhere. If the full command line is present in `allowed.txt` (persisted after a user grants an Ask), the hook immediately returns `{"decision":"allow"}`. Otherwise, if the command matches a pattern in `BASH_BLACKLIST` (stored in `semisecure.sh`), the hook returns `{}` and the policy falls back to Ask (user prompt), except for the `rm`-inside-temp exception (see below). `bash` is not in `permissions allow`: Allow comes only from the hook. |
| crush_info | Allow | Allow | Does not touch the filesystem. `permissions allow crush_info`. |
| crush_logs | Allow | Allow | Does not touch the filesystem (reads the Crush log). `permissions allow crush_logs`. |
| download | Allow | Ask | Writes to `file_path`. `semisecure` hook in matcher: local → `{"decision":"allow"}`; global → `{}` (no opinion) → normal permission flow, i.e. Ask. Important: Ask only works if `download` is not in `permissions allow` (it is present in the current global `crushrc` → effectively Allow; that entry must be removed from `crushrc`). |
| edit | Allow | Ask | Modifies a file by `file_path`. `semisecure` hook: local → `{"decision":"allow"}`; global → `{}` (no opinion) → Ask. Important: Ask only works if `edit` is not in `permissions allow` (it is present in the current global `crushrc` → effectively Allow; that entry must be removed from `crushrc`). |
| fetch | Allow | Allow | Does not touch the filesystem (loads a URL into memory). `permissions allow fetch`. |
| glob | Allow | Allow | Reads the filesystem anywhere (pattern search). `permissions allow glob`; the hook does not restrict reads. |
| grep | Allow | Allow | Reads the filesystem anywhere. `permissions allow grep`; the hook does not restrict reads. |
| job_kill | Allow | Allow | Does not touch the filesystem. `permissions allow job_kill`. |
| job_list | Allow | Allow | Does not touch the filesystem. `permissions allow job_list`. |
| job_output | Allow | Allow | Does not touch the filesystem (reads background job output). `permissions allow job_output`. |
| list_mcp_resources | Allow | Allow | Does not touch the filesystem. Built-in MCP resource tool (not `mcp__*`). `permissions allow list_mcp_resources`. |
| ls | Allow | Allow | Reads the filesystem anywhere. `permissions allow ls`; the hook does not restrict reads. |
| lsp_call_hierarchy | Allow | Allow | Does not touch the filesystem directly (LSP query). `permissions allow lsp_call_hierarchy`. |
| lsp_definition | Allow | Allow | Reads/queries the LSP for `file_path`. `permissions allow lsp_definition`. |
| lsp_diagnostics | Allow | Allow | Does not touch the filesystem directly (LSP diagnostics). `permissions allow lsp_diagnostics`. |
| lsp_references | Allow | Allow | Reads/queries the LSP. `permissions allow lsp_references`. |
| lsp_rename | Allow | Allow | **Modifies files** (semantic rename, may touch multiple files), but the script explicitly allows it globally and the hook does not cover it. Potential gap in the semi-secure model: if writes outside cwd must require confirmation, add it to the hook matcher and change to Allow/Ask. |
| lsp_replace_symbol | Allow | Allow | **Modifies a file** by `file_path`, but the script explicitly allows it globally and the hook does not cover it. Same potential gap as `lsp_rename`. |
| lsp_restart | Allow | Allow | Does not touch the filesystem directly (restarts LSP). `permissions allow lsp_restart`. |
| lsp_symbols | Allow | Allow | Does not touch the filesystem directly (LSP symbols). `permissions allow lsp_symbols`. |
| multiedit | Allow | Ask | Modifies a file by `file_path`. `semisecure` hook: local → `{"decision":"allow"}`; global → `{}` (no opinion) → Ask. Important: Ask only works if `multiedit` is not in `permissions allow` (it is present in the current global `crushrc` → effectively Allow; that entry must be removed from `crushrc`). |
| question | Allow | Allow | Does not touch the filesystem. `permissions allow question`; interactive only. |
| read_mcp_resource | Allow | Allow | Does not touch the filesystem. Built-in MCP resource tool (not `mcp__*`). `permissions allow read_mcp_resource`. |
| recall | Ask | Ask | The tool exists in the source (`internal/agent/tools/recall.go`), but is absent from `allToolNames()` in v1.1.0 and is not exposed to the agent. Not managed by the script → Ask. |
| sourcegraph | Allow | Allow | Does not touch the filesystem. `permissions allow sourcegraph`. |
| terminal | Allow | Allow | Does not touch the filesystem directly (interactive PTY session). `permissions allow terminal`; available in interactive mode only, not to subagents. |
| todos | Allow | Allow | Does not touch the filesystem. `permissions allow todos`. |
| view | Allow | Allow | Reads the filesystem anywhere. `permissions allow view`; the hook does not restrict reads. |
| write | Allow | Ask | Creates/overwrites a file by `file_path`. `semisecure` hook: local → `{"decision":"allow"}`; global → `{}` (no opinion) → Ask. Important: Ask only works if `write` is not in `permissions allow` (it is present in the current global `crushrc` → effectively Allow; that entry must be removed from `crushrc`). |

## Excluded from the Table

- **MCP tools** (`mcp__<server>__<tool>`, currently `mcp__cql__*`, `mcp__jql__*`,
  `mcp__webmcp__*`) — excluded by requirement; managed by separate
  `permissions allow` entries in `crushrc`.
- **Internal tools `web_fetch` and `web_search`** — not part of
  `allToolNames()`, called only inside `agentic_fetch`, and not exposed to the
  agent directly; not managed by the script.
- **Custom tools** (`tool add` from plugins) — names are defined dynamically by
  plugins. Ask by default; Allow is granted by `--skip-permission true` or
  `permissions allow <name>[:<action>]`; Deny by `permissions deny <name>`.

## How the Script Changes Policies

- `permissions allow` in `register()` moves the listed tools to Allow
  (globally, not tied to a directory): `view ls grep glob`,
  `todos question terminal`, `job_output job_kill job_list`, all `lsp_*`,
  `agent*`, `crush_info crush_logs`, `fetch agentic_fetch sourcegraph`,
  `list_mcp_resources read_mcp_resource`.
- `hook add PreToolUse --matcher '^(edit|write|multiedit|download|bash)$' --on-error deny`
  adds checks for filesystem tools and `bash`:
  - filesystem tools: the path (both logical and physical, with symlinks
    resolved) is under `CRUSH_CWD` → `{"decision":"allow"}` (local Allow);
    otherwise it prints `{}` (no opinion) → the call goes through the normal
    permission flow, i.e. Ask (if the tool is not in `permissions allow`);
  - `bash` (`CRUSH_TOOL_NAME=bash`): if the command is single-line and present in
    `allowed.txt` → `{"decision":"allow"}` immediately (overrides blacklist);
    otherwise, if it contains at least one pattern from `BASH_BLACKLIST` → `{}`
    (no opinion) → Ask (user prompt), except a simple `rm` targeting only temp
    dirs which stays Allow; otherwise → `{"decision":"allow"}` (Allow);
  - error/missing env (including an empty/missing `CRUSH_TOOL_INPUT_COMMAND` for
    `bash`)/unresolvable path → `return 2` + `--on-error deny` → Deny.
- `bash` is not in the script's `permissions allow`: Allow for safe commands is
  granted by the hook, so `{}` for dangerous commands really results in Ask.
- `hook add PermissionResult --name semisecure-allowed --matcher '^bash$' --command '/bin/bash <script> --permission-result'`
  records user decisions on Ask for `bash` (see the next section).
- `register()` resolves the script path with `pwd -P` and embeds it into the
  hook commands using POSIX single-quote escaping (`shell_quote`). It must not
  use `printf %q`: Crush runs plugins with its embedded shell interpreter, where
  `printf %q` outputs nothing, leaving `--command` empty and failing config load
  with `Invalid hook configuration: hook ...: command is required`. This also
  applies when the plugin script is installed via `crush plugin install`.

## Bash Blacklist

`BASH_BLACKLIST` is a bash array of extended regular expressions (ERE) stored in
`semisecure.sh`. A command is considered dangerous if `CRUSH_TOOL_INPUT_COMMAND`
matches at least one pattern (`[[ "$command" =~ $pattern ]]`).

Matching rules:
- the whole command string is matched, including compound commands (`&&`, `;`,
  `|`, newlines);
- the token boundary is `(^|[[:space:];&|()])` to avoid substring matches;
- env prefixes (`FOO=1 sudo`) and binary paths (`/usr/bin/sudo`) are taken into
  account;
- a blacklist match is **Ask** (`{}`), delegating the decision to the user;
  **Deny is not used for the blacklist**;
- hook errors (missing env, etc.) still return `2` with `--on-error deny`.

What is dangerous and what is allowed:
- **Permissions:** only recursive `chmod -R`/`chown -R`/`--recursive` are
  dangerous; non-recursive `chmod`/`chown` are allowed.
- **Git:** fully allowed except irreversible history-rewriting operations:
  force push (`--force`, `-f`, `--force-with-lease`, `+refspec`),
  `reset --hard`, `rebase`, `commit --amend`, `filter-branch`, `filter-repo`,
  `reflog expire`, `gc --prune`, `update-ref -d`. Normal `push`, `commit`,
  `add`, `checkout`, `branch`, `clean`, `reset --soft/--mixed` are allowed.
- **Processes:** `kill`, `pkill`, `killall` are allowed.
- **Power:** `shutdown`, `reboot`, `halt`, `poweroff`, `init 0/6`,
  `systemctl poweroff/reboot/halt/suspend/hibernate` are always dangerous
  (Ask).
- **Secrets:** access to `~/.ssh`, `~/.aws`, `~/.kube`, `.env`, etc. is
  allowed and not detected.
- **Indirect execution:** `eval`, `source`, `bash -c`, `sh -c` are allowed and
  not detected.
- **Filesystem/disks:** recursive/forced `rm`, `find -delete`, `shred`,
  `truncate`, `dd if=`, `mkfs*`, `wipefs`, `fdisk`, `parted`,
  `diskutil erase*`, writes to `/dev/sd*`, `/dev/disk*`, `/dev/nvme*`, and fork
  bombs are dangerous. **Exception for `rm`:** a simple single `rm` command is
  allowed when every target is strictly inside a temporary directory (`/tmp`,
  `/private/tmp`, and `$TMPDIR` if set; both logical and physical paths are
  checked). Deleting the temporary directory itself, anything outside it,
  relative paths, or compound/quoted/unsupported forms still trigger Ask.
- **Network:** `nc`/`ncat`/`netcat`, `ssh`, `scp`, `rsync`, `telnet`, and
  download-and-execute (`curl ... | sh`, `wget ... | bash`) are dangerous.
  `curl` and `wget` on their own are allowed.
- **Packages/services:** `apt`/`apt-get`/`dnf`/`yum`/`pacman`/`apk`/`brew`
  with install/remove/upgrade/update, `pip`/`npm`/`cargo install`,
  `systemctl`, `launchctl`, `service`, `crontab` are dangerous.
- **Privileges:** `sudo`, `su`, `doas`, `pkexec` are dangerous.

Patterns implemented in `semisecure.sh`:

```bash
# Example: rm -rf /tmp/build
RM_RECURSIVE_PATTERN='(^|[[:space:];&|()])(/[^[:space:]]*/)?rm[[:space:]]+(-[[:alnum:]]*[rRfF][[:alnum:]]*|--recursive|--force)([[:space:]]|$)'

BASH_BLACKLIST=(
    # Example: sudo ls
    '(^|[[:space:];&|()])([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*(/[^[:space:]]*/)?(sudo|su|doas|pkexec)([[:space:]]|$)'
    # Example: rm -rf /tmp/build (allowed inside temp dirs via exception)
    "$RM_RECURSIVE_PATTERN"
    # Example: find . -name "*.log" -delete
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?find[[:space:]].*[[:space:]]-delete([[:space:]]|$)'
    # Example: shred secret.txt
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(shred|truncate)([[:space:]]|$)'
    # Example: dd if=/dev/zero of=/dev/sda
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?dd[[:space:]]+.*if='
    # Example: mkfs.ext4 /dev/sda
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(mkfs(\.[[:alnum:]]+)?|wipefs|fdisk|parted|diskutil[[:space:]]+erase[A-Za-z]*)([[:space:]]|$)'
    # Example: echo x > /dev/sda
    '>[[:space:]]*/dev/(sd|disk|nvme)'
    # Example: chmod -R 777 dir
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(chmod|chown)[[:space:]]+(-[[:alnum:]]*R[[:alnum:]]*|--recursive)([[:space:]]|$)'
    # Example: :(){ :|:& };:
    ':[[:space:]]*\(\)[[:space:]]*\{[[:space:]]*:[[:space:]]*\|[[:space:]]*:[[:space:]]*&[[:space:]]*\}[[:space:]]*;?[[:space:]]*:'
    # Example: ssh user@host
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(nc|ncat|netcat|ssh|scp|rsync|telnet)([[:space:]]|$)'
    # Example: curl https://example.com | sh
    '(^|[[:space:];&|()])(curl|wget)[^|;&]*(;|\|)[[:space:]]*(sudo[[:space:]]+)?(sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)([[:space:]]|$)'
    # Example: apt-get install nginx
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(apt|apt-get|dnf|yum|pacman|apk|brew)[[:space:]]+(install|remove|purge|upgrade|update|autoremove|uninstall)([[:space:]]|$)'
    # Example: pip install requests
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(pip3?|npm|cargo)[[:space:]]+install([[:space:]]|$)'
    # Example: systemctl restart nginx
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(systemctl|launchctl|service|crontab)([[:space:]]|$)'
    # Example: git push --force origin main
    '(^|[[:space:];&|()])git[[:space:]]+push[[:space:]]+(.*[[:space:]])?(-f|--force|--force-with-lease)([[:space:]]|$)'
    '(^|[[:space:];&|()])git[[:space:]]+push[[:space:]]+[^;|&]*[[:space:]]\+[^[:space:];|&]+'
    '(^|[[:space:];&|()])git[[:space:]]+reset([[:space:]]|$).*--hard'
    '(^|[[:space:];&|()])git[[:space:]]+rebase([[:space:]]|$)'
    '(^|[[:space:];&|()])git[[:space:]]+commit([[:space:]]|$).*--amend'
    '(^|[[:space:];&|()])git[[:space:]]+(filter-branch|filter-repo)([[:space:]]|$)'
    '(^|[[:space:];&|()])git[[:space:]]+reflog[[:space:]]+expire([[:space:]]|$)'
    '(^|[[:space:];&|()])git[[:space:]]+gc([[:space:]]|$).*--prune(=now)?([[:space:]]|$)'
    '(^|[[:space:];&|()])git[[:space:]]+update-ref[[:space:]]+-d([[:space:]]|$)'
    # Example: shutdown -h now
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(shutdown|reboot|halt|poweroff)([[:space:]]|$)'
    # Example: init 0
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(init|telinit)[[:space:]]+[06]([[:space:]]|$)'
    # Example: systemctl reboot
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?systemctl[[:space:]]+(poweroff|reboot|halt|suspend|hibernate)([[:space:]]|$)'
)
```

The `rm` pattern has an exception: if the command is a simple single `rm`
invocation and every target path resolves strictly inside a temporary directory
root (`/tmp`, `/private/tmp`, `$TMPDIR`), it is safe (Allow). Deleting a temp
root itself, any path outside temp roots, relative paths, or commands with
shell metacharacters/quotes/multiline syntax remain dangerous (Ask).

## Persisted Bash Allowlist (`allowed.txt`)

The plugin registers a second hook for the `PermissionResult` event (fired after
a permission prompt is resolved: `granted`, `denied`, or `cancelled`):

```bash
hook add PermissionResult \
    --name "semisecure-allowed" \
    --matcher '^bash$' \
    --command "/bin/bash $(shell_quote "$script") --permission-result"
```

`shell_quote` wraps the value in single quotes and replaces each embedded `'`
with `'\''` (portable in Bash and in Crush's embedded shell interpreter).

`--permission-result` handler behavior:
- reads the JSON payload from stdin and takes `decision` (`granted` / `denied` /
  `cancelled`), plus `CRUSH_TOOL_NAME` and `CRUSH_TOOL_INPUT_COMMAND` from the
  environment;
- only for `bash` (`CRUSH_TOOL_NAME=bash`) with `decision == "granted"`:
  append the full `CRUSH_TOOL_INPUT_COMMAND` string as a single line to
  `allowed.txt`; if the exact line is already present, do not duplicate it;
- `denied`, `cancelled`, non-`bash` tools, empty commands, and commands
  containing newlines are not written;
- always exits `0`; recording errors must not affect the tool call.

`allowed.txt` location:
- default: next to `semisecure.sh` (`<script_dir>/allowed.txt`);
- override: `SEMISECURE_ALLOWED_FILE` environment variable (used by tests).

`PreToolUse` bash check order:
1. if the command is a single line and exactly matches a line in `allowed.txt`
   (fixed whole-line match, no substrings/prefixes) → `{"decision":"allow"}`
   immediately, even if the command matches `BASH_BLACKLIST`;
2. otherwise, if it matches `BASH_BLACKLIST` → `{}` (Ask), except the
   `rm`-inside-temp rule which stays Allow;
3. otherwise → `{"decision":"allow"}`.

## Remaining Work

1. **Remove `edit write multiedit download` from `permissions allow` in the
   global `crushrc`.** The script can only append entries to `allowed_tools`
   (`permissions allow`), not remove them; while those tools are present there,
   a global `{}` from the hook becomes Allow instead of Ask.
2. Decide on `lsp_rename` / `lsp_replace_symbol`: they modify files but are
   allowed globally. Either add them to the hook matcher and set Allow/Ask by
   path, or explicitly document that they remain Allow.
3. The script does not use `permissions deny`: Deny for filesystem tools is
   implemented only via the hook (it is important that local calls keep working;
   `permissions deny edit` would hide the tool entirely).

## Tests

`tests/semisecure_test.sh` (outside plugin discovery directories) verifies:
- local/global and `CRUSH_CWD` boundaries (including logical and physical paths,
  symlink escapes, `..`, sibling directory with a shared prefix);
- errors (empty/missing env, nonexistent `CRUSH_CWD`, symlink loop) → `rc=2`;
- `register()`: exact `permissions allow` list (without `bash`), PreToolUse hook
  parameters (`PreToolUse`, matcher
  `^(edit|write|multiedit|download|bash)$`, `on-error deny`), the
  PermissionResult hook (`PermissionResult`, matcher `^bash$`, name
  `semisecure-allowed`, command `--permission-result`), and shell quoting of
  paths containing spaces and single quotes;
- `bash`: safe commands → `{"decision":"allow"}`, commands matching
  `BASH_BLACKLIST` → `{}` (Ask), empty/missing command → `rc=2` (Deny);
  `rm -rf /tmp/build`, `/private/tmp/build`, `$TMPDIR/build` → Allow;
  `rm -rf /tmp`, `/tmp/`, `/tmp/..`, `/tmp/../etc`, `/etc`, `./build`,
  quoted temp paths, mixed/compound commands → Ask;
  `curl https://example.com` → Allow, `curl ... | sh` → Ask;
- `allowed.txt`: `PermissionResult` with `granted` appends the exact command
  line (deduplicated, single-line only), `denied`/`cancelled`/non-bash/empty/
  multiline do not append; a PreToolUse command exactly present in `allowed.txt`
  is allowed immediately even if it matches `BASH_BLACKLIST`, and similar but
  non-identical commands are not.
