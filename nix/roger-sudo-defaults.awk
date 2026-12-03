# Inspect the C-locale long listing from Apple's sudo. The only sudoers
# entry should be the temporary deny-all rule. Unknown listing forms fail.
function safe_default(option) {
    return option ~ /^!?(always_set_home|set_home|env_reset|mail_badpass|use_pty|insults|ignore_dot|log_allowed)$/ ||
           option ~ /^(env_keep|env_delete|env_check)[+-]?=("[A-Za-z0-9_ *?.\/%+-]+"|[A-Za-z0-9_*?.\/%+-]+)$/ ||
           option ~ /^secure_path=("[A-Za-z0-9_.\/:+-]+"|[A-Za-z0-9_.\/:+-]+)$/ ||
           option ~ /^lecture=(always|once|never)$/ ||
           option ~ /^lecture_file=("[A-Za-z0-9_.\/+-]+"|[A-Za-z0-9_.\/+-]+)$/ ||
           option ~ /^loglinelen=[0-9]+$/
}

/^Matching Defaults entries for [a-z_][a-z0-9_-]* on [^[:space:]]+:$/ {
    if (defaults || entries || commands) exit 1
    defaults = 1
    next
}

/^User [a-z_][a-z0-9_-]* may run the following commands on [^[:space:]]+:$/ {
    if (listing) exit 1
    defaults = 0
    listing = 1
    next
}

/^[[:space:]]*$/ { next }

defaults && /^    / {
    sub(/^    /, "")
    count = split($0, options, /, /)
    for (i = 1; i <= count; i++) {
        if (!safe_default(options[i])) exit 1
    }
    next
}

listing && /^Sudoers entry:( (\/private)?\/etc\/sudoers[.]d\/39-roger-sudo-inspect)?$/ { entries++; next }
listing && entries == 1 && /^    RunAs(Users|Groups): ALL$/ { next }
listing && entries == 1 && /^    Commands:$/ { command_section++; next }
listing && entries == 1 && command_section == 1 && /^[[:space:]]+!ALL$/ { commands++; next }

{ invalid = 1; exit 1 }
END { if (invalid || entries != 1 || command_section != 1 || commands != 1) exit 1 }
