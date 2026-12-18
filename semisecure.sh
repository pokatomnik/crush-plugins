#!/usr/bin/env bash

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
    # Example: git push origin +main
    '(^|[[:space:];&|()])git[[:space:]]+push[[:space:]]+[^;|&]*[[:space:]]\+[^[:space:];|&]+'
    # Example: git reset --hard HEAD~1
    '(^|[[:space:];&|()])git[[:space:]]+reset([[:space:]]|$).*--hard'
    # Example: git rebase -i HEAD~3
    '(^|[[:space:];&|()])git[[:space:]]+rebase([[:space:]]|$)'
    # Example: git commit --amend
    '(^|[[:space:];&|()])git[[:space:]]+commit([[:space:]]|$).*--amend'
    # Example: git filter-branch --all
    '(^|[[:space:];&|()])git[[:space:]]+(filter-branch|filter-repo)([[:space:]]|$)'
    # Example: git reflog expire --expire=now --all
    '(^|[[:space:];&|()])git[[:space:]]+reflog[[:space:]]+expire([[:space:]]|$)'
    # Example: git gc --prune=now
    '(^|[[:space:];&|()])git[[:space:]]+gc([[:space:]]|$).*--prune(=now)?([[:space:]]|$)'
    # Example: git update-ref -d refs/heads/main
    '(^|[[:space:];&|()])git[[:space:]]+update-ref[[:space:]]+-d([[:space:]]|$)'
    # Example: shutdown -h now
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(shutdown|reboot|halt|poweroff)([[:space:]]|$)'
    # Example: init 0
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?(init|telinit)[[:space:]]+[06]([[:space:]]|$)'
    # Example: systemctl reboot
    '(^|[[:space:];&|()])(/[^[:space:]]*/)?systemctl[[:space:]]+(poweroff|reboot|halt|suspend|hibernate)([[:space:]]|$)'
)

shell_quote() {
    local rest="$1" out=""

    while [[ -n "$rest" ]]; do
        if [[ "$rest" == *"'"* ]]; then
            out+="${rest%%\'*}'\\''"
            rest="${rest#*\'}"
        else
            out+="$rest"
            rest=""
        fi
    done

    printf "'%s'" "$out"
}

register() {
    local script="$(pwd -P)/semisecure.sh"
    local quoted_script

    quoted_script="$(shell_quote "$script")"

    permissions allow \
        view ls grep glob \
        todos question terminal \
        job_output job_kill job_list \
        lsp_diagnostics lsp_references \
        lsp_symbols lsp_definition \
        lsp_call_hierarchy lsp_restart \
        lsp_rename lsp_replace_symbol \
        agent agent_dispatch agent_send \
        agent_status agent_stop \
        crush_info crush_logs \
        fetch agentic_fetch sourcegraph \
        list_mcp_resources read_mcp_resource

    hook add PreToolUse \
        --name "semisecure" \
        --matcher '^(edit|write|multiedit|download|bash)$' \
        --on-error deny \
        --command "/bin/bash $quoted_script --check"

    hook add PermissionResult \
        --name "semisecure-allowed" \
        --matcher '^bash$' \
        --command "/bin/bash $quoted_script --permission-result"
}

normalize_logical() {
    local path="$1" comp out=""
    local -a parts=() stack=()

    IFS='/' read -r -a parts <<< "$path"
    for comp in "${parts[@]}"; do
        case "$comp" in
            ''|.) ;;
            ..)
                if (( ${#stack[@]} > 0 )); then
                    stack=("${stack[@]:0:${#stack[@]}-1}")
                fi
                ;;
            *) stack+=("$comp") ;;
        esac
    done

    for comp in "${stack[@]}"; do
        out+="/$comp"
    done

    printf '%s\n' "${out:-/}"
}

join_path() {
    local dir="$1" name="$2"

    if [[ "$dir" == "/" ]]; then
        printf '/%s\n' "$name"
    else
        printf '%s/%s\n' "$dir" "$name"
    fi
}

parent_path() {
    local path="$1"

    if [[ "$path" == "/" ]]; then
        printf '/\n'
        return
    fi

    path="${path%/*}"
    printf '%s\n' "${path:-/}"
}

read_symlink() {
    local link="$1" target

    target="$(readlink "$link")" || return 1
    [[ -n "$target" ]] || return 1
    printf '%s\n' "$target"
}

symlink_chain() {
    local target="$1" rest="$2"

    if [[ -n "$rest" ]]; then
        printf '%s/%s\n' "$target" "$rest"
    else
        printf '%s\n' "$target"
    fi
}

resolve_physical() {
    local pending="$1" cur="/" comp candidate target hops=0

    while [[ -n "$pending" ]]; do
        comp="${pending%%/*}"
        if [[ "$pending" == */* ]]; then
            pending="${pending#*/}"
        else
            pending=""
        fi

        case "$comp" in
            ''|.) ;;
            ..)
                cur="$(parent_path "$cur")"
                ;;
            *)
                candidate="$(join_path "$cur" "$comp")"
                if [[ ! -L "$candidate" ]]; then
                    cur="$candidate"
                    continue
                fi

                target="$(read_symlink "$candidate")" || return 1
                hops=$((hops + 1))
                (( hops <= 40 )) || return 1

                if [[ "$target" == /* ]]; then
                    cur="/"
                fi
                pending="$(symlink_chain "$target" "$pending")"
                ;;
        esac
    done

    printf '%s\n' "$cur"
}

is_under() {
    local path="$1" root="$2"

    if [[ "$root" == "/" ]]; then
        [[ "$path" == /* ]]
    else
        [[ "$path" == "$root/"* ]]
    fi
}

check_file() {
    local cwd logical_root physical_root target logical_target physical_target logical physical

    target="${CRUSH_TOOL_INPUT_FILE_PATH:-}"
    [[ -n "$target" ]] || return 2
    [[ -n "${CRUSH_CWD:-}" ]] || return 2

    cwd="$CRUSH_CWD"
    if [[ "$cwd" != /* ]]; then
        cwd="$PWD/$cwd"
    fi
    logical_root="$(normalize_logical "$cwd")" || return 2

    cd -P -- "$CRUSH_CWD" 2>/dev/null || return 2
    physical_root="${PWD%/}"
    [[ -n "$physical_root" ]] || physical_root="/"

    if [[ "$target" == /* ]]; then
        logical_target="$target"
        physical_target="$target"
    else
        logical_target="$logical_root/$target"
        physical_target="$physical_root/$target"
    fi

    logical="$(normalize_logical "$logical_target")" || return 2
    physical="$(resolve_physical "$physical_target")" || return 2

    if is_under "$logical" "$logical_root" &&
       is_under "$physical" "$physical_root"; then
        echo '{"decision":"allow"}'
    else
        echo '{}'
    fi
}

allowed_file() {
    local dir

    if [[ -n "${SEMISECURE_ALLOWED_FILE:-}" ]]; then
        printf '%s\n' "$SEMISECURE_ALLOWED_FILE"
        return
    fi

    dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    printf '%s/allowed.txt\n' "$dir"
}

is_multiline() {
    [[ "$1" == *$'\n'* ]]
}

command_in_allowed() {
    local command="$1" file

    file="$(allowed_file)"
    [[ -f "$file" ]] || return 1
    grep -Fxq -e "$command" "$file" 2>/dev/null
}

temp_roots() {
    local root

    for root in /tmp /private/tmp "${TMPDIR:-}"; do
        [[ -n "$root" ]] || continue
        printf '%s\n' "$root"
    done
}

rm_targets_are_temp_only() {
    local command="$1" cwd logical_cwd physical_cwd
    local word target logical_target physical_target logical physical
    local logical_root physical_root root found
    local -a words=() targets=()

    case "$command" in
        *';'*|*'&'*|*'|'*|*'<'*|*'>'*|*'`'*|*'$'*|*'"'*|*"'"*|*'\\'*|*'('*|*')'*|*'{'*|*'}'*) return 1 ;;
    esac
    if is_multiline "$command"; then
        return 1
    fi

    read -r -a words <<< "$command"
    (( ${#words[@]} > 0 )) || return 1

    word="${words[0]}"
    if [[ "$word" != "rm" && "$word" != */rm ]]; then
        return 1
    fi

    for word in "${words[@]:1}"; do
        [[ "$word" == -* ]] && continue
        targets+=("$word")
    done
    (( ${#targets[@]} > 0 )) || return 1

    cwd="${CRUSH_CWD:-$PWD}"
    if [[ "$cwd" != /* ]]; then
        cwd="$PWD/$cwd"
    fi
    logical_cwd="$(normalize_logical "$cwd")" || return 1
    physical_cwd="$(resolve_physical "$cwd")" || return 1

    for target in "${targets[@]}"; do
        if [[ "$target" == /* ]]; then
            logical_target="$target"
            physical_target="$target"
        else
            logical_target="$logical_cwd/$target"
            physical_target="$physical_cwd/$target"
        fi
        logical="$(normalize_logical "$logical_target")" || return 1
        physical="$(resolve_physical "$physical_target")" || return 1

        found=0
        while IFS= read -r root; do
            logical_root="$(normalize_logical "$root")" || continue
            physical_root="$(resolve_physical "$root")" || continue
            if is_under "$logical" "$logical_root" &&
               is_under "$physical" "$physical_root"; then
                found=1
                break
            fi
        done < <(temp_roots)
        (( found )) || return 1
    done

    return 0
}

check_bash() {
    local command="${CRUSH_TOOL_INPUT_COMMAND:-}" pattern

    [[ -n "$command" ]] || return 2

    if ! is_multiline "$command" && command_in_allowed "$command"; then
        echo '{"decision":"allow"}'
        return 0
    fi

    for pattern in "${BASH_BLACKLIST[@]}"; do
        if [[ "$command" =~ $pattern ]]; then
            if [[ "$pattern" == "$RM_RECURSIVE_PATTERN" ]] &&
               rm_targets_are_temp_only "$command"; then
                continue
            fi
            echo '{}'
            return 0
        fi
    done

    echo '{"decision":"allow"}'
}

check() {
    if [[ "${CRUSH_TOOL_NAME:-}" == "bash" ]]; then
        check_bash
    else
        check_file
    fi
}

permission_result() {
    local payload decision tool command file

    payload="$(cat)"
    decision="$(printf '%s' "$payload" | sed -n 's/.*"decision"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
    tool="${CRUSH_TOOL_NAME:-}"
    command="${CRUSH_TOOL_INPUT_COMMAND:-}"

    [[ "$tool" == "bash" ]] || return 0
    [[ "$decision" == "granted" ]] || return 0
    [[ -n "$command" ]] || return 0
    if is_multiline "$command"; then
        return 0
    fi

    file="$(allowed_file)"
    if command_in_allowed "$command"; then
        return 0
    fi

    printf '%s\n' "$command" >> "$file" 2>/dev/null || true
    return 0
}

case "${1:-}" in
    --check) check ;;
    --permission-result) permission_result ;;
    *) register ;;
esac
