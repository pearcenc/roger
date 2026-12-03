{
  cfg,
  lib,
  packages,
}:
let
  bundleSource = "${packages.roger-pam}/libexec/roger";
  # This path names the protected installed copy. Only bundleSource needs
  # to keep the Nix store output alive.
  bundleRoot = "/Library/Roger/${baseNameOf (builtins.unsafeDiscardStringContext (toString packages.roger-pam))}";
  bundle = "${bundleRoot}/libexec/roger";
  helper = "${bundle}/roger-pam";
  privateConfig = "/private/etc/roger-pam";
  hostPrivateKey = "/private/etc/ssh/ssh_host_ed25519_key";
  principal = "${cfg.hostId}:sudo-auth:${cfg.callback.name}";
  paths = {
    phoneCA = "${privateConfig}/phone-ca.pub";
    principals = "${privateConfig}/principals/${cfg.callback.name}";
  };
  sshd = ''
    Port ${toString cfg.sshPort}
    AddressFamily inet
    ListenAddress 127.0.0.1
    HostKey ${hostPrivateKey}
    AllowUsers ${cfg.callback.name}
    UsePAM no
    PermitRootLogin no
    PubkeyAuthentication yes
    AuthenticationMethods publickey
    PubkeyAcceptedAlgorithms ssh-ed25519-cert-v01@openssh.com
    CASignatureAlgorithms ecdsa-sha2-nistp256
    TrustedUserCAKeys ${paths.phoneCA}
    AuthorizedPrincipalsFile ${paths.principals}
    AuthorizedPrincipalsCommand none
    AuthorizedKeysFile none
    AuthorizedKeysCommand none
    HostbasedAuthentication no
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitEmptyPasswords no
    StrictModes yes
    ExposeAuthInfo yes
    ForceCommand ${helper} callback
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
    PermitUserEnvironment no
  '';
  route = ''
    Defaults:${cfg.agentUser} pam_service=roger-sudo, pam_login_service=roger-sudo, pam_askpass_service=roger-sudo
    Defaults:${cfg.agentUser} pam_ruser, noninteractive_auth, timestamp_type=tty, timestamp_timeout=${toString cfg.sudoTimestampMinutes}, passwd_tries=1
  '';
  escapeArguments = lib.replaceStrings [ "," ":" "=" ] [ "\\," "\\:" "\\=" ];
  commands = lib.concatMapStringsSep ", " (
    command:
    "${command.path} ${if command.arguments == null then ''""'' else escapeArguments command.arguments}"
  ) cfg.agentAccess.commands;
  revision = builtins.hashString "sha256" (
    builtins.toJSON {
      inherit bundleRoot sshd principal;
      inherit (cfg) phoneCA hostKey;
    }
  );
in
{
  inherit
    bundleSource
    bundleRoot
    sshd
    hostPrivateKey
    ;
  requester = packages.roger;
  callbackShell = "${bundle}/roger-callback-shell";
  publicConfig = builtins.toJSON {
    v = 1;
    inherit (cfg)
      brokerOrigin
      hostId
      requesterId
      phoneCA
      hostKey
      ;
    agent = cfg.agentUser;
    requesterUser = cfg.requester.name;
    callbackAccount = cfg.callback.name;
    inherit (cfg) sshPort;
    timeoutSeconds = cfg.approvalTimeoutSeconds;
  };
  phoneCA = cfg.phoneCA + "\n";
  principals = principal + "\n";
  ordinarySSH = "DenyUsers ${cfg.requester.name} ${cfg.callback.name}\n";
  pam = ''
    auth      required ${bundle}/pam_roger.so
    account   required pam_permit.so
    password  required pam_deny.so
    session   required pam_permit.so
  '';
  callbackSudoers = ''
    ${cfg.callback.name} ALL=(root) NOPASSWD: ${helper} ""
  '';
  agentSudoers =
    if cfg.agentAccess.mode == "disabled" then
      ""
    else if cfg.agentAccess.mode == "allowlist" then
      route + "${cfg.agentUser} ALL=(root) PASSWD: ${commands}\n"
    else
      route + "${cfg.agentUser} ALL=(ALL:ALL) PASSWD: ALL\n";

  launchd = {
    Label = "com.pearcenc.roger-sudo-sshd";
    ProgramArguments = [
      "/usr/sbin/sshd"
      "-D"
      "-e"
      "-f"
      "${privateConfig}/sshd_config"
    ];
    RunAtLoad = true;
    KeepAlive = true;
    # nix-darwin reloads a daemon when its job definition changes.
    EnvironmentVariables.ROGER_SUDO_POLICY_REVISION = revision;
  };
}
