#!/bin/bash
# Invoked by the nix-darwin activation shell with an immutable candidate directory.

fail() {
    printf 'Roger sudo activation: %s\n' "$*" >&2
    exit 1
}

present() { [[ -e "$1" || -L "$1" ]]; }

metadata() {
    local path=$1 user=$2 mode acl
    [[ $(stat -f %u "$path") == "$user" ]] || fail "unexpected owner of $path"
    # macOS ls exposes the ACL marker in the permission field.
    # shellcheck disable=SC2012
    acl=$(ls -lde "$path" | awk 'NR == 1 { print $1 }')
    [[ -n "$acl" && "$acl" != *+* ]] || fail "extended ACL on $path"
    if [[ ! -L "$path" ]]; then
        mode=$(stat -f %Lp "$path")
        (( (8#$mode & 8#022) == 0 )) || fail "writable protected path $path"
    fi
}

directory() {
    [[ -d "$1" && ! -L "$1" ]] || fail "expected a directory at $1"
    metadata "$1" "${2:-0}"
}

ensure_directory() {
    local path=$1 mode=$2
    if ! present "$path"; then
        mkdir -m "$mode" "$path"
    fi
    directory "$path"
}

regular() {
    [[ -f "$1" && ! -L "$1" ]] || fail "expected a regular file at $1"
    metadata "$1" "${2:-0}"
}

# Check both the named route and the target route of every symlink. The
# protection above keeps a checked directory entry stable during traversal.
protected_executable() {
    [[ -f "$1" && -x "$1" ]] || fail "expected an executable at $1"
    local incoming=$1 resolved='' component target parent hops=0
    incoming=${incoming#/}
    while [[ -n "$incoming" ]]; do
        if [[ "$incoming" == */* ]]; then
            component=${incoming%%/*}
            incoming=${incoming#*/}
        else
            component=$incoming
            incoming=
        fi
        case "$component" in
            ''|.) continue ;;
            ..) resolved=${resolved%/*}; continue ;;
        esac
        parent=$resolved
        resolved=$resolved/$component
        if [[ -L "$resolved" ]]; then
            metadata "$resolved" 0
            hops=$((hops + 1))
            (( hops <= 40 )) || fail "too many symlinks in executable path"
            target=$(readlink "$resolved")
            case "$target" in
                /*) resolved=; target=${target#/} ;;
                *) resolved=$parent ;;
            esac
            incoming=$target${incoming:+/$incoming}
        elif [[ -n "$incoming" ]]; then
            directory "$resolved"
        fi
    done
    regular "$resolved"
    [[ -x "$resolved" ]] || fail "expected an executable at $resolved"
}

# All output destinations have already-checked root-owned parents.
publish() {
    local source=$1 target=$2 mode=$3 temp
    if present "$target"; then regular "$target"; fi
    temp=$(mktemp "${target%/*}/.roger-sudo.XXXXXX")
    install -m "$mode" -o root -g wheel "$source" "$temp"
    regular "$temp"
    mv -fh "$temp" "$target"
}

publish_pam() {
    # macOS can ask for consent to modify PAM even when the content is
    # unchanged. Validate the installed file before skipping that write.
    if present "$pam"; then
        regular "$pam"
        if [[ $(stat -f '%g %Lp' "$pam") == "0 644" ]] &&
           cmp -s "$candidate/pam" "$pam"; then
            return 0
        fi
    fi
    publish "$candidate/pam" "$pam" 644
}

remove_file() {
    if present "$1"; then
        regular "$1"
        rm "$1"
    fi
}

preflight_paths() {
    local path
    for path in / /Library /Library/LaunchDaemons /private /private/etc \
        /private/etc/pam.d /private/etc/sudoers.d /private/etc/ssh \
        /private/var /private/var/db; do
        directory "$path"
    done
    regular "$sudoers"
    for path in "$state" "$runtime" "$settings"; do
        if present "$path"; then directory "$path"; fi
    done
}

# Refuse to take over an unrelated directory service user or group.
check_record() {
    local kind=$1 name=$2 id=$3 property=$4 matches record comment
    record=/$kind/$name
    matches=$(dscl . -list "/$kind" "$property" | awk -v id="$id" '$NF == id {sub(/[[:space:]]+[^[:space:]]+$/, ""); print}')
    if [[ -n "$matches" ]]; then
        [[ $(printf '%s\n' "$matches" | awk '{print $1}') == "$name" ]] ||
            fail "$kind ID $id is already in use"
    fi
    if dscl . -read "$record" "$property" >/dev/null 2>&1; then
        [[ $(dscl . -read "$record" "$property") == "$property: $id" ]] ||
            fail "different ID for existing $kind record $name"
        # Directory Service's human-readable output wraps multiword values.
        # Compare the complete attribute array to require exactly one marker.
        comment=$(dscl -plist . -read "$record" Comment |
            /usr/bin/plutil -extract 'dsAttrTypeStandard:Comment' json -o - -) ||
            fail "cannot read the ownership marker on $kind record $name"
        [[ "$comment" == "[\"$marker\"]" ]] ||
            fail "existing $kind record $name is not owned by this installer"
    else
        [[ -z "$matches" ]] || fail "cannot verify existing $kind record $name"
        if [[ "$kind" == Users ]]; then
            if id "$name" >/dev/null 2>&1 || id "$id" >/dev/null 2>&1; then
                fail "user name or ID already resolves outside the local record"
            fi
        elif dscacheutil -q group -a name "$name" | grep '^name:' >/dev/null ||
             dscacheutil -q group -a gid "$id" | grep '^gid:' >/dev/null; then
            fail "group name or ID already resolves outside the local record"
        fi
    fi
}

directory_attribute() {
    local record=$1 attribute=$2 type=${3:-Standard} plist value
    plist=$(dscl -plist . -read "$record" "$attribute") || return 1
    if value=$(printf '%s\n' "$plist" |
        /usr/bin/plutil -extract "dsAttrType$type:$attribute" json -o - - 2>/dev/null); then
        printf '%s\n' "$value"
    elif [[ $(printf '%s\n' "$plist" | /usr/bin/plutil -convert json -o - -) == '{}' ]]; then
        printf '%s\n' '[]'
    else
        return 1
    fi
}

directory_attribute_matches() {
    local record=$1 attribute=$2 expected=$3 type=${4:-Standard} actual
    actual=$(directory_attribute "$record" "$attribute" "$type") ||
        fail "cannot read $attribute on $record"
    expected=$(printf '["%s"]\n' "$expected" | /usr/bin/plutil -convert json -o - -) ||
        fail "cannot encode $attribute on $record"
    [[ "$actual" == "$expected" ]]
}

set_directory_attribute() {
    if ! directory_attribute_matches "$@"; then
        dscl . -create "$1" "$2" "$3"
    fi
}

create_account() {
    local name=$1 uid=$2 gid=$3 shell=$4 group record authority
    check_record Groups "$name" "$gid" PrimaryGroupID
    check_record Users "$name" "$uid" UniqueID
    group=/Groups/$name
    record=/Users/$name
    # IDs and the ownership marker were checked above on retained records.
    # Writing a UniqueID again can require macOS desktop consent.
    if ! dscl . -read "$group" PrimaryGroupID >/dev/null 2>&1; then
        dscl . -create "$group" Comment "$marker"
        dscl . -create "$group" PrimaryGroupID "$gid"
    fi
    if ! dscl . -read "$record" UniqueID >/dev/null 2>&1; then
        dscl . -create "$record" Comment "$marker"
        dscl . -create "$record" UniqueID "$uid"
    fi
    set_directory_attribute "$group" RealName "$name"
    set_directory_attribute "$record" RealName "$name"
    set_directory_attribute "$record" PrimaryGroupID "$gid"
    set_directory_attribute "$record" NFSHomeDirectory /var/empty
    set_directory_attribute "$record" IsHidden 1 Native
    authority=$(directory_attribute "$record" AuthenticationAuthority) ||
        fail "cannot read authentication authority on $record"
    if [[ "$authority" != '[]' ]]; then
        dscl . -delete "$record" AuthenticationAuthority
    fi
    set_directory_attribute "$record" Password '*'
    set_directory_attribute "$record" UserShell "$shell"
    [[ $(id -u "$name") == "$uid" && $(id -g "$name") == "$gid" ]] ||
        fail "cannot verify service account $name"
}

as_user() { /usr/bin/sudo -n -u "$1" -- /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C "${@:2}"; }

invalidate() {
    local name=$1 uid=$2 deadline=$((SECONDS + 305)) rc
    [[ $(id -u "$name") == "$uid" ]] || fail "agent identity changed before timestamp invalidation"
    while :; do
        rc=0
        pgrep -x -U "$uid" sudo >/dev/null || rc=$?
        [[ "$rc" == 1 ]] && break
        [[ "$rc" == 0 && "$SECONDS" -lt "$deadline" ]] ||
            fail "could not confirm that $name sudo invocations drained"
        sleep 1
    done
    as_user "$name" /usr/bin/sudo -K || fail "could not invalidate all timestamps for $name"
}

quiesce() {
    local old_agent old_uid old_epoch
    if present "$grant"; then
        regular "$state/active"
    fi
    remove_file "$grant"
    if present "$state/active"; then
        regular "$state/active"
        read -r old_agent old_uid old_epoch < "$state/active"
        [[ "$old_agent" =~ ^[a-z_][a-z0-9_-]{0,31}$ && "$old_uid" =~ ^[1-9][0-9]*$ &&
           "$old_epoch" =~ ^[a-zA-Z0-9]{6}$ ]] || fail "invalid previous activation record"
        invalidate "$old_agent" "$old_uid"
        if present "$state/stamps.$old_epoch"; then
            directory "$state/stamps.$old_epoch"
            remove_file "$state/stamps.$old_epoch/$old_agent"
            remove_file "$state/stamps.$old_epoch/$old_uid"
            rmdir "$state/stamps.$old_epoch"
        fi
        remove_file "$state/active"
    fi
}

stop_listener() {
    if launchctl print "system/$job" >/dev/null 2>&1; then
        launchctl bootout "system/$job"
    fi
}

lock_activation() {
    local previous
    if ! mkdir "$state/activation.lock" 2>/dev/null; then
        directory "$state/activation.lock"
        regular "$state/activation.lock/pid"
        read -r previous < "$state/activation.lock/pid"
        [[ "$previous" =~ ^[1-9][0-9]*$ ]] || fail "invalid activation lock"
        if kill -0 "$previous" 2>/dev/null; then fail "another activation holds the lock"; fi
        rm "$state/activation.lock/pid"
        rmdir "$state/activation.lock"
        mkdir "$state/activation.lock"
    fi
    printf '%s\n' "$owner" > "$state/activation.lock/pid"
}

unlock_activation() {
    remove_file "$state/activation.lock/pid"
    rmdir "$state/activation.lock"
}

validate_allowlist() {
    local path
    while IFS= read -r path; do
        [[ -z "$path" ]] || protected_executable "$path"
    done < "$candidate/commands"
}

preflight_candidate() {
    local pinned actual recorded
    if present "$state/accounts"; then
        regular "$state/accounts"
        recorded=$(cat "$state/accounts")
        [[ "$recorded" == "$requester $requester_uid $requester_gid $callback $callback_uid $callback_gid" ]] ||
            fail "changing retained service accounts requires an explicit enrollment reset"
    fi
    "$candidate/validate-settings" --check-settings "$candidate/config.json" ||
        fail "invalid public Roger PAM configuration"
    [[ ! -e /private/etc/sudo.conf ]] || {
        regular /private/etc/sudo.conf
        if grep -Eq '^[[:space:]]*[^[:space:]#]' /private/etc/sudo.conf; then
            fail "cannot establish authority with custom sudo plug-in configuration"
        fi
    }
    if [[ -e /private/etc/nsswitch.conf ]] &&
       grep -Eq '^[[:space:]]*sudoers[[:space:]]*:' /private/etc/nsswitch.conf; then
        grep -Eq '^[[:space:]]*sudoers[[:space:]]*:[[:space:]]*files[[:space:]]*(#.*)?$' \
            /private/etc/nsswitch.conf || fail "cannot establish authority with external sudoers sources"
    fi
    regular /private/etc/ssh/ssh_host_ed25519_key
    pinned=$(awk 'NR == 1 {print $1, $2}' "$candidate/host-key.pub")
    actual=$(ssh-keygen -y -P '' -f /private/etc/ssh/ssh_host_ed25519_key | awk 'NR == 1 {print $1, $2}')
    [[ "$actual" == "$pinned" ]] || fail "callback host key differs from the configured pin"
    validate_allowlist
    check_record Groups "$requester" "$requester_gid" PrimaryGroupID
    check_record Users "$requester" "$requester_uid" UniqueID
    check_record Groups "$callback" "$callback_gid" PrimaryGroupID
    check_record Users "$callback" "$callback_uid" UniqueID
    agent_uid=$(id -u "$agent")
    [[ "$agent_uid" != 0 && "$agent_uid" != "$requester_uid" && "$agent_uid" != "$callback_uid" ]] ||
        fail "selected agent must have its own non-root UID"
    visudo -c -q -f "$candidate/callback-sudoers"
    if [[ -s "$candidate/agent-sudoers" ]]; then visudo -c -q -f "$candidate/agent-sudoers"; fi
    sshd -t -f "$candidate/sshd_config"
}

no_external_grant() {
    local name=$1 status=0 output
    output=$(/usr/bin/sudo -n -ll -U "$name" 2>&1) || status=$?
    if [[ "$status" != 0 && "$status" != 1 ]] ||
       [[ ! "$output" =~ ^User\ $name\ is\ not\ allowed\ to\ run\ sudo\ on\ [^[:space:]]+\.$ ]]; then
        fail "a conflicting rule or unknown sudo authority applies to $name"
    fi
}

check_sudo_defaults() {
    local name
    # Sudo may omit Defaults from its listing when there is no matching entry.
    # A temporary explicit denial makes it report them without granting access.
    : > "$stage/inspection"
    for name in "$@"; do printf '%s ALL=(ALL:ALL) !ALL\n' "$name" >> "$stage/inspection"; done
    visudo -c -q -f "$stage/inspection"
    publish "$stage/inspection" "$inspection" 440
    for name in "$@"; do
        if ! /usr/bin/sudo -n -ll -U "$name" | /usr/bin/awk -f "$candidate/sudo-defaults.awk"; then
            fail "cannot establish safe effective sudo Defaults for $name"
        fi
    done
    remove_file "$inspection"
}

provision_identity() {
    local identity=$settings/requester/identity key
    ensure_directory "$settings/requester" 755
    if ! present "$registration"; then
        mkdir -m 700 "$registration"
        chown "$requester_uid:$requester_gid" "$registration"
    fi
    directory "$registration" "$requester_uid"
    [[ $(stat -f %Lp "$registration") == 700 ]] || fail "registration directory must have mode 0700"
    if ! present "$identity"; then
        # Only the unprivileged process opens the generated file by name.
        # Root receives at most 8193 bytes into a private staging file.
        "$timeout_command" 30 /usr/bin/sudo -n -u "$requester" -- /usr/bin/env -i \
            PATH=/usr/bin:/bin LC_ALL=C /bin/bash "$candidate/requester.sh" key "$registration" |
            head -c 8193 > "$stage/identity"
        [[ $(stat -f %z "$stage/identity") -le 8192 ]] || fail "requester identity exceeds size limit"
        key=$(ssh-keygen -y -P '' -f "$stage/identity")
        [[ "$key" == ssh-ed25519\ * ]] || fail "expected an Ed25519 requester identity"
        chown "$requester_uid:$requester_gid" "$stage/identity"
        ln "$stage/identity" "$identity"
        rm "$stage/identity"
    fi
    regular "$identity" "$requester_uid"
    [[ $(stat -f %Lp "$identity") == 600 && $(stat -f %z "$identity") -le 8192 ]] ||
        fail "unsafe installed requester identity"
    key=$(ssh-keygen -y -P '' -f "$identity")
    [[ "$key" == ssh-ed25519\ * ]] || fail "expected an Ed25519 requester identity"
    "$timeout_command" 30 /usr/bin/sudo -n -u "$requester" -- /usr/bin/env -i \
        PATH=/usr/bin:/bin LC_ALL=C /bin/bash "$candidate/requester.sh" profile "$registration" < "$candidate/registration.json"
}

stage_bundle() {
    local target=$bundle_root/libexec/roger source=$bundle_source file temp
    ensure_directory /Library/Roger 755
    if ! present "$bundle_root"; then
        temp=$(mktemp -d /Library/Roger/.bundle.XXXXXX)
        mkdir -m 755 "$temp/libexec" "$temp/libexec/roger"
        for file in pam_roger.so roger-pam roger-callback-shell; do
            install -m 755 -o root -g wheel "$source/$file" "$temp/libexec/roger/$file"
            regular "$temp/libexec/roger/$file"
        done
        chmod 755 "$temp"
        mv -fh "$temp" "$bundle_root"
    fi
    directory "$bundle_root"
    directory "$bundle_root/libexec"
    directory "$target"
    for file in pam_roger.so roger-pam roger-callback-shell; do
        regular "$target/$file"
        if [[ $(stat -f %Lp "$target/$file") != 755 ]] || ! cmp -s "$source/$file" "$target/$file"; then
            fail "installed bundle differs from its verified package at $target/$file"
        fi
    done
}

# Some OpenSSH builds print the server banner as a comment on stdout.
check_callback_key_record() {
    awk -v port="$1" '
        /^[[:space:]]*(#|$)/ { next }
        {
            records++
            if (NF == 3 && $2 == "ssh-ed25519" &&
                ($1 == "[127.0.0.1]:" port || (port == 22 && $1 == "127.0.0.1"))) {
                key = $2 " " $3
            }
        }
        END {
            if (records != 1 || key == "") exit 1
            print key
        }
    '
}

verify_listener() {
    local line expected pid retries=30
    expected=$(awk 'NR == 1 {print $1, $2}' "$candidate/host-key.pub")
    while (( retries > 0 )); do
        if pid=$(launchctl print "system/$job" | awk '$1 == "pid" && $2 == "=" && !found++ {print $3}') &&
           [[ "$pid" =~ ^[1-9][0-9]*$ ]] &&
           lsof -nP -a -p "$pid" -iTCP -sTCP:LISTEN -Fn | grep -Fx "n127.0.0.1:$port" >/dev/null &&
           line=$(ssh-keyscan -T 1 -p "$port" -t ed25519 127.0.0.1 2>/dev/null |
               check_callback_key_record "$port") && [[ "$line" == "$expected" ]]; then
            return
        fi
        retries=$((retries - 1))
        sleep 1
    done
    fail "the loopback listener did not present the pinned host key"
}

cleanup_switch() {
    local status=$1
    if (( status != 0 )) && "$publishing_agent"; then remove_file "$grant"; fi
    remove_file "$inspection"
    if [[ -n "$stage" ]]; then rm -rf "$stage"; fi
}

# nix-darwin installs this include as a root-owned, read-only store file.
# Accept its expected mode while keeping every other visudo check strict.
check_nix_sudoers_include() {
    local include=$1 target
    [[ -L "$include" &&
        $(readlink "$include") == /etc/static/sudoers.d/10-nix-darwin-extra-config &&
        $(stat -f %u "$include") == 0 ]] || return 1
    target=$(readlink -f "$include") || return 1
    [[ "$target" =~ ^/nix/store/[a-z0-9]{32}-etc-10-nix-darwin-extra-config$ &&
        -f "$target" && ! -L "$target" &&
        $(stat -f '%u %g %Lp' "$target") == "0 0 444" ]] || return 1
    metadata "$target" 0
}

validate_system_sudoers() {
    local report line include='' status=0
    local mode_warning="bad permissions, should be mode 0440"
    report=$(visudo -c 2>&1) || status=$?
    if (( status == 0 )); then
        printf '%s\n' "$report"
        return 0
    fi

    if (( status == 1 )); then
        while IFS= read -r line; do
            case "$line" in
                "/etc/sudoers.d/10-nix-darwin-extra-config: $mode_warning"|\
                "/private/etc/sudoers.d/10-nix-darwin-extra-config: $mode_warning")
                    if [[ -n "$include" ]]; then
                        printf '%s\n' "$report" >&2
                        return 1
                    fi
                    include=${line%": $mode_warning"}
                    ;;
                /*": parsed OK") ;;
                *) printf '%s\n' "$report" >&2; return 1 ;;
            esac
        done <<< "$report"
    fi

    if [[ -n "$include" ]] && check_nix_sudoers_include "$include"; then
        # An explicit path runs a syntax check after the strict check above
        # has rejected every other owner, mode, and parse diagnostic.
        visudo -c -f "$sudoers"
    else
        printf '%s\n' "$report" >&2
        return 1
    fi
}

# OpenSSH versions differ in the capitalization of effective config keywords.
check_callback_address() {
    awk -v target="127.0.0.1:$1" '
        tolower($1) == "listenaddress" {
            listeners++
            if (NF != 2 || $2 != target) unexpected = 1
        }
        END { exit (listeners != 1 || unexpected) }
    '
}

check_service_account_denial() {
    awk -v requester="$1" -v callback="$2" '
        tolower($1) == "denyusers" {
            for (i = 2; i <= NF; i++) {
                if ($i == requester) requester_denied = 1
                if ($i == callback) callback_denied = 1
            }
        }
        END { exit (!requester_denied || !callback_denied) }
    '
}

quiesce_callback_account() {
    local saved_requester _saved_uid _saved_gid saved_callback saved_callback_uid _saved_callback_gid
    local record shell effective
    if ! present "$state/accounts"; then return 0; fi
    regular "$state/accounts"
    read -r saved_requester _saved_uid _saved_gid saved_callback saved_callback_uid _saved_callback_gid < "$state/accounts"
    [[ "$saved_callback" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || fail "invalid retained callback account"
    check_record Users "$saved_callback" "$saved_callback_uid" UniqueID
    if ! id "$saved_callback" >/dev/null 2>&1; then return 0; fi
    record=/Users/$saved_callback
    if [[ -n "$candidate" ]]; then
        shell=$bundle_root/libexec/roger/roger-callback-shell
        if directory_attribute_matches "$record" UserShell "$shell" &&
            effective=$(sshd -T) &&
            check_service_account_denial "$saved_requester" "$saved_callback" <<< "$effective"; then
            # The loopback listener and proof grant are already withdrawn.
            # Keep the same protected shell only with ordinary SSH denied.
            protected_executable "$shell"
            return 0
        fi
    fi
    set_directory_attribute "$record" UserShell /usr/bin/false
}

install_policy() {
    local epoch epoch_dir effective callback_shell initial_shell=/usr/bin/false
    stage=$(mktemp -d "$settings/.stage.XXXXXX")
    trap 'cleanup_switch "$?"' EXIT
    trap 'exit 1' HUP INT TERM
    preflight_candidate
    # There is no managed grant at this point. Check the host's own engine for
    # effective user and group grants before publishing either Roger rule.
    validate_system_sudoers >/dev/null
    if ! present "$state/accounts"; then
        printf '%s %s %s %s %s %s\n' "$requester" "$requester_uid" "$requester_gid" \
            "$callback" "$callback_uid" "$callback_gid" > "$stage/accounts"
        publish "$stage/accounts" "$state/accounts" 600
    fi
    create_account "$requester" "$requester_uid" "$requester_gid" /usr/bin/false
    callback_shell=$bundle_root/libexec/roger/roger-callback-shell
    if id "$callback" >/dev/null 2>&1 &&
        directory_attribute_matches "/Users/$callback" UserShell "$callback_shell"; then
        initial_shell=$callback_shell
    fi
    create_account "$callback" "$callback_uid" "$callback_gid" "$initial_shell"
    no_external_grant "$requester"
    no_external_grant "$callback"
    if [[ -s "$candidate/agent-sudoers" ]]; then
        no_external_grant "$agent"
        check_sudo_defaults "$requester" "$callback" "$agent"
    else
        check_sudo_defaults "$requester" "$callback"
    fi
    stage_bundle
    provision_identity
    ensure_directory "$runtime" 700
    ensure_directory "$runtime/run" 700
    [[ $(stat -f %Lp "$runtime/run") == 700 ]] || fail "runtime directory must have mode 0700"
    ensure_directory "$settings/principals" 755
    publish "$candidate/config.json" "$settings/config.json" 644
    publish "$candidate/phone-ca.pub" "$settings/phone-ca.pub" 644
    publish "$candidate/principals" "$settings/principals/$callback" 644
    publish "$candidate/sshd_config" "$settings/sshd_config" 644
    publish_pam
    publish "$candidate/launchd.plist" "$plist" 644

    effective=$(sshd -T -f "$settings/sshd_config" -C "user=$callback,host=localhost,addr=127.0.0.1")
    check_callback_address "$port" <<< "$effective" || fail "unexpected callback listen address"
    effective=$(sshd -T)
    check_service_account_denial "$requester" "$callback" <<< "$effective" ||
        fail "Roger service accounts are not denied by ordinary SSH"
    set_directory_attribute "/Users/$callback" UserShell "$callback_shell"
    launchctl enable "system/$job"
    launchctl bootstrap system "$plist"
    verify_listener

    publish "$candidate/callback-sudoers" "$proof" 440
    if ! validate_system_sudoers | grep -E "^(/private)?/etc/sudoers.d/40-roger-sudo-callback: parsed OK$" >/dev/null ||
       ! /usr/bin/sudo -n -l -U "$callback" -u root -- "$bundle_root/libexec/roger/roger-pam" >/dev/null ||
       /usr/bin/sudo -n -l -U "$callback" -u root -- "$bundle_root/libexec/roger/roger-pam" callback >/dev/null 2>&1; then
        remove_file "$proof"
        fail "the callback proof grant is not active"
    fi
    if [[ ! -s "$candidate/agent-sudoers" ]]; then return; fi

    no_external_grant "$agent"
    invalidate "$agent" "$agent_uid"
    # Each publication uses a fresh timestamp directory, including rollbacks.
    # An old sudo process can never populate the new directory.
    epoch_dir=$(mktemp -d "$state/stamps.XXXXXX")
    epoch=${epoch_dir##*.}
    printf 'Defaults:%s timestampdir=%s\n' "$agent" "$epoch_dir" > "$stage/agent"
    cat "$candidate/agent-sudoers" >> "$stage/agent"
    visudo -c -q -f "$stage/agent"
    printf '%s %s %s\n' "$agent" "$agent_uid" "$epoch" > "$stage/active"
    publish "$stage/active" "$state/active" 600
    publish "$stage/agent" "$state/pending-agent" 600
}

check_activation_lock() {
    regular "$state/activation.lock/pid"
    [[ $(cat "$state/activation.lock/pid") == "$owner" ]] || fail "activation lock belongs to another switch"
}

publish_agent_grant() {
    validate_allowlist
    publishing_agent=true
    publish "$state/pending-agent" "$grant" 440
    remove_file "$state/pending-agent"
}

# A fixture sources the activation helpers without touching host state.
[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0

set -euo pipefail
export LC_ALL=C
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
cd /

action=$1
owner=$2
candidate=${3:-}
state=/private/var/db/roger-sudo-install
runtime=/private/var/db/roger-pam
settings=/private/etc/roger-pam
registration=/private/var/db/roger-pam-requester
sudoers=/private/etc/sudoers
grant=/private/etc/sudoers.d/41-roger-sudo-agent
proof=/private/etc/sudoers.d/40-roger-sudo-callback
inspection=/private/etc/sudoers.d/39-roger-sudo-inspect
pam=/private/etc/pam.d/roger-sudo
job=com.pearcenc.roger-sudo-sshd
plist=/Library/LaunchDaemons/$job.plist
marker="Roger sudo service account"
stage=
publishing_agent=false

[[ $EUID == 0 && "$owner" =~ ^[1-9][0-9]*$ ]] || fail "requires root activation"
if [[ -z "$candidate" ]] && ! present "$state"; then exit 0; fi
preflight_paths

if [[ -n "$candidate" ]]; then
    # Generated from strongly typed module inputs and shell-escaped by Nix.
    declare requester requester_uid requester_gid callback callback_uid callback_gid
    declare agent timeout_command bundle_root bundle_source port
    # shellcheck source=/dev/null
    source "$candidate/inputs"
fi

case "$action" in
    prepare)
        if ! present "$state"; then
            for path in "$settings" "$runtime" "$pam" "$plist" "$grant" "$proof" "$inspection"; do
                if present "$path"; then fail "existing manual or downstream deployment at $path"; fi
            done
        fi
        if [[ -n "$candidate" ]]; then preflight_candidate; fi
        ensure_directory "$state" 755
        lock_activation
        quiesce
        remove_file "$state/pending-agent"
        remove_file "$inspection"
        stop_listener
        remove_file "$proof"
        quiesce_callback_account
        ;;
    finish)
        check_activation_lock
        if [[ -n "$candidate" ]]; then
            ensure_directory "$settings" 755
            install_policy
        else
            remove_file "$pam"
            remove_file "$plist"
        fi
        ;;
    publish-agent)
        check_activation_lock
        if present "$state/pending-agent"; then
            regular "$state/pending-agent"
            regular "$state/active"
            read -r staged_agent staged_uid _staged_epoch < "$state/active"
            [[ "$staged_agent" == "$agent" && $(id -u "$agent") == "$staged_uid" ]] ||
                fail "agent identity changed before grant publication"
            # Recheck the listener and the agent's effective policy after the
            # remaining nix-darwin activation steps and before publishing.
            verify_listener
            no_external_grant "$agent"
            stage=$(mktemp -d "$settings/.stage.XXXXXX")
            trap 'cleanup_switch "$?"' EXIT
            trap 'exit 1' HUP INT TERM
            check_sudo_defaults "$agent"
            rm -rf "$stage"
            stage=
            publish_agent_grant
        fi
        unlock_activation
        ;;
    *) fail "unknown activation phase" ;;
esac
