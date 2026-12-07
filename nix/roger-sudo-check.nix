{
  lib,
  pkgs,
  rogerPackages,
}:
let
  evaluate =
    system: overrides:
    (lib.evalModules {
      specialArgs.pkgs.stdenv.hostPlatform.system = system;
      modules = [
        (import ./roger-sudo.nix { inherit rogerPackages; })
        {
          options.system.activationScripts = lib.mkOption { type = lib.types.attrs; };
          options.environment.systemPackages = lib.mkOption { type = lib.types.listOf lib.types.package; };
          options.services.openssh.extraConfig = lib.mkOption { type = lib.types.lines; };
          config.services.rogerSudo = overrides;
        }
      ];
    }).config.services.rogerSudo.candidate;
  provision = {
    enable = true;
    agentUser = "agent";
    brokerOrigin = "https://broker.example:443";
    hostId = "test-mac";
    requesterId = "test-mac-sudo";
    phoneCA = lib.removeSuffix "\n" (builtins.readFile ../fixtures/ca.pub);
    hostKey = lib.removeSuffix "\n" (builtins.readFile ../fixtures/leaf.pub);
    requester = {
      uid = 601;
      gid = 601;
    };
    callback = {
      uid = 602;
      gid = 602;
    };
  };
  darwin = evaluate "aarch64-darwin";
  candidate = overrides: darwin (lib.recursiveUpdate provision overrides);
  rejects =
    overrides:
    let
      result = candidate overrides;
    in
    !(builtins.tryEval (builtins.deepSeq [ result.publicConfig result.agentSudoers ] true)).success;
  disabled = evaluate "x86_64-linux" { };
  provisioning = candidate { };
  portChange = candidate { sshPort = 2225; };
  caChange = candidate { phoneCA = provision.phoneCA + " fixture"; };
  allowlist = {
    agentAccess = {
      mode = "allowlist";
      commands = [
        { path = "/usr/bin/true"; }
        {
          path = "/usr/bin/printf";
          arguments = "-- name=value,role:agent";
        }
      ];
    };
  };
  limited = candidate allowlist;
  unlimited = candidate { agentAccess.mode = "unrestricted"; };
  json = builtins.fromJSON provisioning.publicConfig;
  switchFixture =
    (lib.evalModules {
      specialArgs.pkgs.stdenv.hostPlatform.system = "aarch64-darwin";
      modules = [
        (import ./roger-sudo.nix { inherit rogerPackages; })
        {
          options.system.activationScripts = lib.mkOption {
            type = lib.types.attrsOf (
              lib.types.submodule {
                options.text = lib.mkOption { type = lib.types.lines; };
              }
            );
          };
          options.environment.systemPackages = lib.mkOption { type = lib.types.listOf lib.types.package; };
          options.services.openssh.extraConfig = lib.mkOption { type = lib.types.lines; };
          config.system.activationScripts.script.text = ''
            set -e
            test "$1" != current-system
            touch current-system
            test "$1" != gcroot
            touch gcroot
          '';
        }
      ];
    }).config.system.activationScripts.script.text;
  # Replace the real installer with a publication marker. The fixture only
  # exercises when nix-darwin calls the publication phase.
  publishHook = builtins.unsafeDiscardStringContext ''/bin/bash ${./roger-sudo-activate.sh} publish-agent "$$"'';
  syntheticSwitch =
    lib.replaceStrings
      [ publishHook ]
      [
        "test -f current-system && test -f gcroot && touch agent-grant"
      ]
      switchFixture;
  revision = policy: policy.launchd.EnvironmentVariables.ROGER_SUDO_POLICY_REVISION;
in
assert lib.hasInfix publishHook (builtins.unsafeDiscardStringContext switchFixture);
assert disabled == null;
assert !(builtins.tryEval (evaluate "x86_64-linux" provision)).success;
assert provisioning.agentSudoers == "";
assert json.sshPort == 2224 && json.timeoutSeconds == 120;
assert provisioning.principals == "test-mac:sudo-auth:_roger_callback\n";
assert provisioning.ordinarySSH == "DenyUsers _roger_request _roger_callback\n";
assert lib.hasInfix "ListenAddress 127.0.0.1\n" provisioning.sshd;
assert lib.hasInfix "AuthorizedKeysFile none\n" provisioning.sshd;
assert lib.hasInfix "ExposeAuthInfo yes\n" provisioning.sshd;
assert lib.hasInfix "auth      required ${provisioning.bundleRoot}/libexec/roger/pam_roger.so\n"
  provisioning.pam;
assert
  provisioning.callbackSudoers
  == ''_roger_callback ALL=(root) NOPASSWD: ${provisioning.bundleRoot}/libexec/roger/roger-pam ""''
  + "\n";
assert revision provisioning != revision portChange && revision provisioning != revision caChange;
assert lib.hasInfix
  "pam_service=roger-sudo, pam_login_service=roger-sudo, pam_askpass_service=roger-sudo\n"
  limited.agentSudoers;
assert lib.hasInfix
  "pam_ruser, noninteractive_auth, timestamp_type=tty, timestamp_timeout=5, passwd_tries=1\n"
  limited.agentSudoers;
assert lib.hasSuffix
  ''agent ALL=(root) PASSWD: /usr/bin/true "", /usr/bin/printf -- name\=value\,role\:agent''
  (lib.removeSuffix "\n" limited.agentSudoers);
assert lib.hasSuffix "agent ALL=(ALL:ALL) PASSWD: ALL\n" unlimited.agentSudoers;
assert lib.hasInfix "timestamp_timeout=0"
  (candidate (allowlist // { sudoTimestampMinutes = 0; })).agentSudoers;
assert
  (builtins.fromJSON (candidate { approvalTimeoutSeconds = 30; }).publicConfig).timeoutSeconds == 30;
assert
  (builtins.fromJSON (candidate { approvalTimeoutSeconds = 300; }).publicConfig).timeoutSeconds
  == 300;
assert lib.all rejects [
  { approvalTimeoutSeconds = 29; }
  { approvalTimeoutSeconds = 301; }
  { sudoTimestampMinutes = -1; }
  { sshPort = 0; }
  { sshPort = 65536; }
  { brokerOrigin = "https://broker.example/path"; }
  { brokerOrigin = "https://user@broker.example"; }
  { brokerOrigin = "https://broker.example?"; }
  { hostKey = null; }
  { agentUser = "root"; }
  { agentUser = "_roger_callback"; }
  { callback.uid = 601; }
  { requester.gid = 602; }
  { requester.uid = null; }
  { agentAccess.mode = "allowlist"; }
  { agentAccess.commands = [ { path = "/usr/bin/true"; } ]; }
  {
    agentAccess = {
      mode = "allowlist";
      commands = [ { path = "/usr/bin/"; } ];
    };
  }
  {
    agentAccess = {
      mode = "allowlist";
      commands = [ { path = "/usr/bin/../bin/true"; } ];
    };
  }
  {
    agentAccess = {
      mode = "allowlist";
      commands = [
        {
          path = "/usr/bin/true";
          arguments = "*";
        }
      ];
    };
  }
  {
    agentAccess = {
      mode = "allowlist";
      commands = [
        {
          path = "/usr/bin/true";
          arguments = ''""'';
        }
      ];
    };
  }
];
pkgs.runCommand "roger-sudo-policy-check" { } ''
  policy_awk=${if pkgs.stdenv.hostPlatform.isDarwin then "/usr/bin/awk" else "awk"}
  cat > listing <<'EOF'
  Matching Defaults entries for agent on test-mac:
      env_reset, !log_allowed, env_keep+="SSH_AUTH_SOCK LC_* /fixture", secure_path=/usr/bin:/bin, lecture_file=/etc/sudo-lecture

  User agent may run the following commands on test-mac:

  Sudoers entry: /private/etc/sudoers.d/39-roger-sudo-inspect
      RunAsUsers: ALL
      RunAsGroups: ALL
      Commands:
      !ALL
  EOF

  "$policy_awk" -f ${./roger-sudo-defaults.awk} listing
  sed 's/env_reset, /!authenticate, /' listing > rejected
  if "$policy_awk" -f ${./roger-sudo-defaults.awk} rejected; then exit 1; fi
  sed 's/User agent/Runas and Command-specific defaults for agent:\n    Defaults!\/usr\/bin\/true !authenticate\n\nUser agent/' listing > rejected
  if "$policy_awk" -f ${./roger-sudo-defaults.awk} rejected; then exit 1; fi
  sed 's/!ALL/ALL/' listing > rejected
  if "$policy_awk" -f ${./roger-sudo-defaults.awk} rejected; then exit 1; fi
  sed '/!ALL/p' listing > rejected
  if "$policy_awk" -f ${./roger-sudo-defaults.awk} rejected; then exit 1; fi
  for phase in current-system gcroot success; do
    mkdir "$phase-case"
    (
      cd "$phase-case"
      if bash ${pkgs.writeText "roger-sudo-switch-fixture" syntheticSwitch} "$phase"; then
        test "$phase" = success
        test -f agent-grant
      else
        test "$phase" != success
        test ! -e agent-grant
      fi
    )
  done
  (
    source ${./roger-sudo-activate.sh}
    fixture=$(pwd -P)/generation-fixture
    state=$fixture/state
    candidate=$fixture/candidate
    grant=$fixture/agent-grant
    mkdir -p "$state" "$candidate" "$fixture/old/bin" "$fixture/new/bin/tool"
    touch "$fixture/old/bin/tool"
    chmod 755 "$fixture/old/bin/tool"
    ln -s old "$fixture/current-system"
    printf '%s\n' "$fixture/current-system/bin/tool" > "$candidate/commands"
    touch "$state/pending-agent"

    # The sandbox owns the fixture and can't install a root-owned grant.
    # Keep the real link traversal and file-type checks.
    metadata() { :; }
    publish() { cp "$1" "$2"; }
    validate_allowlist
    rm "$fixture/current-system"
    ln -s new "$fixture/current-system"
    if (publish_agent_grant) > rejected 2>&1; then exit 1; fi
    grep -F "expected an executable at $fixture/current-system/bin/tool" rejected
    test ! -e "$grant"
    test -f "$state/pending-agent"

    rm "$fixture/current-system"
    ln -s old "$fixture/current-system"
    publish_agent_grant
    test -f "$grant"
    test ! -e "$state/pending-agent"
  )
  (
    source ${./roger-sudo-activate.sh}
    sudoers=/private/etc/sudoers
    visudo() {
      case "$*" in
        "-c") printf '%s\n' "$strict_report"; return "$strict_status" ;;
        "-c -f /private/etc/sudoers") printf '%s\n' 'verified syntax' ;;
        *) return 2 ;;
      esac
    }
    check_nix_sudoers_include() {
      [[ "$1" == /private/etc/sudoers.d/10-nix-darwin-extra-config &&
         "$managed_include_is_readonly" == yes ]]
    }
    mode_diagnostic='/private/etc/sudoers.d/10-nix-darwin-extra-config: bad permissions, should be mode 0440'
    managed_include_is_readonly=yes
    strict_status=0
    strict_report='/private/etc/sudoers: parsed OK'
    validate_system_sudoers | grep -Fx '/private/etc/sudoers: parsed OK'
    strict_status=1
    strict_report=$(printf '%s\n' "$mode_diagnostic" '/private/etc/sudoers: parsed OK')
    validate_system_sudoers | grep -Fx 'verified syntax'
    managed_include_is_readonly=no
    if validate_system_sudoers; then exit 1; fi
    managed_include_is_readonly=yes
    strict_report=$(printf '%s\n' "$mode_diagnostic" 'sudoers: syntax error')
    if validate_system_sudoers; then exit 1; fi
    strict_report='/private/etc/sudoers.d/unmanaged: bad permissions, should be mode 0440'
    if validate_system_sudoers; then exit 1; fi
  )
  ${lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
        (
          source ${./roger-sudo-activate.sh}
          marker="Roger sudo service account"
          dscl() {
            case "$*" in
              ". -list /Groups PrimaryGroupID") printf '%s\n' '_roger_request 353' ;;
              ". -read /Groups/_roger_request PrimaryGroupID") printf '%s\n' 'PrimaryGroupID: 353' ;;
              "-plist . -read /Groups/_roger_request Comment")
                cat <<EOF
    <?xml version="1.0" encoding="UTF-8"?>
    <plist version="1.0"><dict><key>dsAttrTypeStandard:Comment</key><array>$comment_xml</array></dict></plist>
    EOF
                ;;
              *) return 1 ;;
            esac
          }
          comment_xml='<string>Roger sudo service account</string>'
          check_record Groups _roger_request 353 PrimaryGroupID
          comment_xml='<string>an unrelated account</string>'
          if (check_record Groups _roger_request 353 PrimaryGroupID); then exit 1; fi
          comment_xml='<string>Roger sudo service account</string><string>additional value</string>'
          if (check_record Groups _roger_request 353 PrimaryGroupID); then exit 1; fi
        )
  ''}
  (
    source ${./roger-sudo-activate.sh}
    printf '%s\n' '# 127.0.0.1:2224 SSH-2.0-OpenSSH' '[127.0.0.1]:2224 ssh-ed25519 fixture-key' |
      check_callback_key_record 2224 | grep -Fx 'ssh-ed25519 fixture-key'
    printf '%s\n' '127.0.0.1 ssh-ed25519 fixture-key' |
      check_callback_key_record 22 | grep -Fx 'ssh-ed25519 fixture-key'
    if printf '%s\n' '[127.0.0.1]:2224 ssh-ed25519 fixture-key' '[127.0.0.1]:2224 ssh-ed25519 extra-key' |
      check_callback_key_record 2224; then exit 1; fi
    if printf '%s\n' '[127.0.0.1]:2225 ssh-ed25519 fixture-key' |
      check_callback_key_record 2224; then exit 1; fi
    printf '%s\n' 'ListenAddress 127.0.0.1:2224' | check_callback_address 2224
    printf '%s\n' 'listenaddress 127.0.0.1:2224' | check_callback_address 2224
    if printf '%s\n' 'ListenAddress 127.0.0.1:2224' 'ListenAddress 0.0.0.0:2224' | check_callback_address 2224; then exit 1; fi
    if printf '%s\n' 'ListenAddress 127.0.0.1:22' | check_callback_address 2224; then exit 1; fi
    printf '%s\n' 'DenyUsers _roger_request _roger_callback' |
      check_service_account_denial _roger_request _roger_callback
    printf '%s\n' 'denyusers _roger_request' 'denyusers _roger_callback' |
      check_service_account_denial _roger_request _roger_callback
    if printf '%s\n' 'DenyUsers _roger_request _roger_callback2' |
      check_service_account_denial _roger_request _roger_callback; then exit 1; fi
  )
  (
    source ${./roger-sudo-activate.sh}
    candidate="$(pwd -P)/pam-candidate"
    pam="$(pwd -P)/pam-policy"
    mkdir "$candidate"
    printf '%s\n' 'fixture PAM policy' > "$candidate/pam"
    metadata() { :; }
    stat() { printf '%s\n' "$fixture_metadata"; }
    publish() { cp "$1" "$2"; touch pam-was-written; }

    fixture_metadata='0 644'
    publish_pam
    test -f pam-was-written
    rm pam-was-written
    publish_pam
    test ! -e pam-was-written
    fixture_metadata='0 600'
    publish_pam
    test -f pam-was-written
    rm pam-was-written
    fixture_metadata='0 644'
    printf '%s\n' 'different PAM policy' > "$candidate/pam"
    publish_pam
    test -f pam-was-written
    rm pam-was-written "$pam"
    ln -s "$candidate/pam" "$pam"
    if (publish_pam); then exit 1; fi
    test ! -e pam-was-written
  )
  ${lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
    (
      source ${./roger-sudo-activate.sh}
      state="$(pwd -P)/service-account-state"
      candidate=/fixture/candidate
      bundle_root=/fixture/bundle
      callback_shell="$bundle_root/libexec/roger/roger-callback-shell"
      mkdir "$state"
      printf '%s\n' '_roger_request 503 353 _roger_callback 504 354' > "$state/accounts"
      check_record() { :; }
      regular() { test -f "$1"; }
      protected_executable() { test "$1" = "$callback_shell"; }
      id() {
        case "$1" in
          -u) printf '%s\n' 504 ;;
          -g) printf '%s\n' 354 ;;
          *) return 0 ;;
        esac
      }
      sshd() { printf '%s\n' "$ordinary_policy"; }
      dscl() {
        if [[ "$1" != -plist ]]; then
          case "$2" in
            -read) return 0 ;;
            -create|-delete) printf '%s\n' "$*" >> directory-writes ;;
            *) return 1 ;;
          esac
          return
        fi

        attribute=$5
        type=Standard
        case "$attribute" in
          RealName) value=_roger_callback ;;
          PrimaryGroupID) value=354 ;;
          NFSHomeDirectory) value=/var/empty ;;
          IsHidden) type=Native; value=1 ;;
          AuthenticationAuthority) value=$fixture_authority ;;
          Password) value='*' ;;
          UserShell) value=$installed_shell ;;
          *) return 1 ;;
        esac
        printf '%s' '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
        if [[ -n "$value" ]]; then
          printf '<key>dsAttrType%s:%s</key><array><string>%s</string></array>' "$type" "$attribute" "$value"
        fi
        printf '%s\n' '</dict></plist>'
      }

      fixture_authority=
      installed_shell=$callback_shell
      ordinary_policy='DenyUsers _roger_request _roger_callback'
      create_account _roger_callback 504 354 "$callback_shell"
      quiesce_callback_account
      test ! -e directory-writes

      fixture_authority=fixture-authority
      create_account _roger_callback 504 354 "$callback_shell"
      grep -Fx '. -delete /Users/_roger_callback AuthenticationAuthority' directory-writes
      test "$(wc -l < directory-writes)" -eq 1
      rm directory-writes
      fixture_authority=

      ordinary_policy='DenyUsers _roger_request'
      quiesce_callback_account
      grep -Fx '. -create /Users/_roger_callback UserShell /usr/bin/false' directory-writes
      test "$(wc -l < directory-writes)" -eq 1
      rm directory-writes

      ordinary_policy='DenyUsers _roger_request _roger_callback'
      candidate=
      quiesce_callback_account
      grep -Fx '. -create /Users/_roger_callback UserShell /usr/bin/false' directory-writes
      test "$(wc -l < directory-writes)" -eq 1
      rm directory-writes

      installed_shell=/usr/bin/false
      quiesce_callback_account
      test ! -e directory-writes
    )
  ''}
  touch "$out"
''
