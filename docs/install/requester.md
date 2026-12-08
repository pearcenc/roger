# Install and enroll the requester

**You need** a macOS or Linux machine where the agent runs, a [paired iPhone](iphone.md), and the broker’s exact HTTPS origin. Use the OS account that will run the agent.

1. [Build the requester](../../README.md#build-the-command-line-tools) for this machine. From the checkout, install it on the agent’s PATH. For a Nix build, use `result-roger/bin/roger` in place of `build/roger`.

   ```sh
   mkdir -p "$HOME/.local/bin"
   install -m 0755 build/roger "$HOME/.local/bin/roger"
   export PATH="$HOME/.local/bin:$PATH"
   roger --version
   ```

   Include that directory in the agent’s launch environment for later sessions.
2. Replace the example URL and name. Run the command and leave it waiting.

   ```sh
   roger register --broker https://roger-broker.example-tailnet.ts.net --name "My agent"
   ```

3. Open Roger on the paired phone to see the pending registration, then open the request. Compare the proposed fingerprint with **Key** printed by the CLI. If they match, tap **Register requester**. The CLI prints `Registered` and the requester ID. If the wait expires, rerun `roger register` to resume with the same identity.

Choose a [workflow](../../README.md#set-up-roger) to make the first access request.

Use `roger help` or `roger COMMAND --help` to explore commands. For shell completion, run `roger completion --help`.

## Requester profile lookup

Roger first looks for `$XDG_CONFIG_HOME/roger/roger.json`. When
`XDG_CONFIG_HOME` is unset, empty, or relative, it uses
`$HOME/.config/roger/roger.json` as that first path. If the first file is
missing, it checks `$HOME/.roger/roger.json`. An existing first profile takes
precedence, and errors opening or validating it stop the command. If both
files are missing, `roger register` creates the first profile.

For separate identities, put each profile in its own private directory and
pass `--config FILE` on registration and subsequent commands. The flag selects
that file directly. If you already use `~/.config/roger/roger.json` and set
`XDG_CONFIG_HOME` elsewhere, you can keep using your existing profile with
`--config "$HOME/.config/roger/roger.json"`.
