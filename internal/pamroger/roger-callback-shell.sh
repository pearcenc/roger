#!/bin/sh
# OpenSSH uses this login shell to run a forced command. Ignore that command and
# all other arguments. Only the sibling helper can process SSH_USER_AUTH.
case "$0" in
  /*) shell_path="$0" ;;
  *) shell_directory="$(/bin/pwd -P)" || exit 1
     shell_path="$shell_directory/$0" ;;
esac
exec "${shell_path%/*}/roger-pam" callback
