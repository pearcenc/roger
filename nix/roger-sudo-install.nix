{
  cfg,
  lib,
  pkgs,
  policy,
}:
let
  inputs = {
    agent = cfg.agentUser;
    requester = cfg.requester.name;
    requester_uid = cfg.requester.uid;
    requester_gid = cfg.requester.gid;
    callback = cfg.callback.name;
    callback_uid = cfg.callback.uid;
    callback_gid = cfg.callback.gid;
    port = cfg.sshPort;
    bundle_root = policy.bundleRoot;
    bundle_source = policy.bundleSource;
    timeout_command = lib.getExe' pkgs.coreutils "timeout";
  };
  files = {
    "config.json" = policy.publicConfig;
    "registration.json" = builtins.toJSON {
      label = "${cfg.hostId} sudo";
      brokerUrl = cfg.brokerOrigin;
      requesterId = cfg.requesterId;
      identityFile = "/private/etc/roger-pam/requester/identity";
      knownHostsFile = "/private/var/db/roger-pam-requester/known_hosts";
      sourceAddresses = { };
    };
    "phone-ca.pub" = policy.phoneCA;
    "host-key.pub" = cfg.hostKey + "\n";
    "principals" = policy.principals;
    "sshd_config" = policy.sshd;
    "pam" = policy.pam;
    "agent-sudoers" = policy.agentSudoers;
    "callback-sudoers" = policy.callbackSudoers;
    "commands" = lib.concatMapStrings (command: command.path + "\n") cfg.agentAccess.commands;
    "launchd.plist" = lib.generators.toPlist { escape = true; } policy.launchd;
    "inputs" =
      lib.concatStringsSep "\n" (
        lib.mapAttrsToList (name: value: "${name}=${lib.escapeShellArg (toString value)}") inputs
      )
      + "\n";
  };
in
pkgs.linkFarm "roger-sudo-candidate" (
  lib.mapAttrsToList (name: contents: {
    inherit name;
    path = pkgs.writeText "roger-sudo-${name}" contents;
  }) files
  ++ [
    {
      name = "requester.sh";
      path = ./roger-sudo-requester.sh;
    }
    {
      name = "sudo-defaults.awk";
      path = ./roger-sudo-defaults.awk;
    }
    {
      name = "validate-settings";
      path = "${policy.bundleSource}/roger-pam";
    }
  ]
)
