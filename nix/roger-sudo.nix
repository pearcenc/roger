# Evaluate the inputs and render candidate files. Host activation must validate
# and publish them as a matched set before an agent grant can become active.
{ rogerPackages }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.services.rogerSudo;
  system = pkgs.stdenv.hostPlatform.system;

  matches = pattern: value: builtins.match pattern value != null;
  identifier = matches "[a-z0-9][a-z0-9._-]{0,62}";
  account = value: matches "[a-z_][a-z0-9_-]{0,31}" value && value != "root";
  origin = matches "https://([A-Za-z0-9._-]+|[[][0-9A-Fa-f:.]+[]])(:[0-9]+)?";
  publicKey = algorithm: matches "${algorithm} [A-Za-z0-9+/]+={0,2}( [ -~]+)?";

  required =
    name: description: check:
    mkOption {
      type = types.nullOr (types.addCheck types.str check);
      default = null;
      inherit description;
      example = name;
    };

  # Limit the renderer to a literal subset of sudoers syntax. In particular,
  # wildcard, regex, quoting and escape syntax never comes from an operator.
  executable =
    value:
    matches "(/[A-Za-z0-9._+-]+)+" value
    && lib.all (component: component != "." && component != "..") (lib.splitString "/" value);
  literalArguments = matches "[-A-Za-z0-9_./+@%,:=]+( [-A-Za-z0-9_./+@%,:=]+)*";
  command = types.submodule {
    options = {
      path = mkOption {
        type = types.addCheck types.str executable;
        description = "Absolute executable path using sudoers-safe literal characters.";
      };
      arguments = mkOption {
        type = types.nullOr (types.addCheck types.str literalArguments);
        default = null;
        description = ''
          Literal sudoers argument string. Omit it for zero arguments. Sudo
          compares the joined string. Use a protected wrapper to enforce
          individual argument boundaries.
        '';
      };
    };
  };
  serviceAccount = defaultName: {
    name = mkOption {
      type = types.addCheck types.str account;
      default = defaultName;
      description = "Name of the locked service user and its dedicated primary group.";
    };
    uid = mkOption {
      type = types.nullOr (types.ints.between 1 2147483647);
      default = null;
      description = "Operator-selected numeric service user ID.";
    };
    gid = mkOption {
      type = types.nullOr (types.ints.between 1 2147483647);
      default = null;
      description = "Operator-selected numeric primary group ID.";
    };
  };
  distinct = values: lib.length (lib.unique values) == lib.length values;
  inputs = [
    cfg.brokerOrigin
    cfg.hostId
    cfg.requesterId
    cfg.phoneCA
    cfg.hostKey
    cfg.agentUser
  ];
  uidPair = [
    cfg.requester.uid
    cfg.callback.uid
  ];
  gidPair = [
    cfg.requester.gid
    cfg.callback.gid
  ];

  candidate = import ./roger-sudo-install.nix {
    inherit cfg lib pkgs;
    policy = cfg.candidate;
  };
  activation = phase: ''
    /bin/bash ${./roger-sudo-activate.sh} ${phase} "$$" ${lib.optionalString cfg.enable (toString candidate)}
  '';
  policy =
    if system != "aarch64-darwin" then
      throw "services.rogerSudo requires aarch64-darwin"
    else if lib.any (value: value == null) inputs then
      throw "services.rogerSudo requires brokerOrigin, hostId, requesterId, phoneCA, hostKey and agentUser"
    else if
      lib.any (value: value == null) (uidPair ++ gidPair)
      || !distinct uidPair
      || !distinct gidPair
      || !distinct [
        cfg.agentUser
        cfg.requester.name
        cfg.callback.name
      ]
    then
      throw "services.rogerSudo requires distinct accounts and distinct service UIDs and GIDs"
    else if cfg.agentAccess.mode == "allowlist" && cfg.agentAccess.commands == [ ] then
      throw "services.rogerSudo.agentAccess.commands must be set in allowlist mode"
    else if cfg.agentAccess.mode != "allowlist" && cfg.agentAccess.commands != [ ] then
      throw "services.rogerSudo.agentAccess.commands is only used in allowlist mode"
    else
      import ./roger-sudo-policy.nix {
        inherit cfg lib;
        packages = rogerPackages.${system};
      };
in
{
  options.services.rogerSudo = {
    enable = lib.mkEnableOption "Roger-backed sudo on Apple silicon macOS";
    brokerOrigin = required "https://broker.example" "Exact HTTPS origin of the Roger broker." origin;
    hostId = required "example-mac" "Roger host ID displayed in sudo requests." identifier;
    requesterId = required "example-mac-sudo" "ID of the dedicated sudo requester." identifier;
    phoneCA = required "ecdsa-sha2-nistp256 BASE64" "Verified phone CA public key." (
      publicKey "ecdsa-sha2-nistp256"
    );
    hostKey = required "ssh-ed25519 BASE64" "Pinned Ed25519 public key of the callback host." (
      publicKey "ssh-ed25519"
    );
    agentUser = required "agent" "Local user selected for Roger-backed sudo." account;
    requester = serviceAccount "_roger_request";
    callback = serviceAccount "_roger_callback";
    sshPort = mkOption {
      type = types.ints.between 1 65535;
      default = 2224;
      description = "Port of the IPv4 loopback callback listener.";
    };
    approvalTimeoutSeconds = mkOption {
      type = types.ints.between 30 300;
      default = 120;
      description = "Maximum time in seconds for a phone approval.";
    };
    sudoTimestampMinutes = mkOption {
      type = types.ints.unsigned;
      default = 5;
      description = "Per-terminal sudo credential window in minutes. Zero requires fresh authentication.";
    };
    agentAccess = {
      mode = mkOption {
        type = types.enum [
          "disabled"
          "allowlist"
          "unrestricted"
        ];
        default = "disabled";
        description = "Select provisioning only, an authenticated allowlist, or unrestricted authenticated sudo.";
      };
      commands = mkOption {
        type = types.listOf command;
        default = [ ];
        description = "Executable paths and literal sudoers argument strings for allowlist mode.";
      };
    };
    candidate = mkOption {
      type = types.nullOr types.attrs;
      internal = true;
      readOnly = true;
      description = "Rendered policy awaiting activation-time verification.";
    };
  };

  config = lib.mkMerge [
    {
      services.rogerSudo.candidate =
        if cfg.enable then builtins.seq cfg.sudoTimestampMinutes policy else null;
    }
    (lib.mkIf (system == "aarch64-darwin") {
      system.activationScripts.preActivation.text = lib.mkBefore (activation "prepare");
      system.activationScripts.postActivation.text = lib.mkAfter (activation "finish");
      # nix-darwin updates the current generation and its GC root after
      # postActivation. Publish the staged grant after those operations.
      system.activationScripts.script.text = lib.mkAfter (activation "publish-agent");
    })
    (lib.mkIf cfg.enable {
      environment.systemPackages = [ cfg.candidate.requester ];
      services.openssh.extraConfig = lib.mkBefore cfg.candidate.ordinarySSH;
    })
  ];
}
