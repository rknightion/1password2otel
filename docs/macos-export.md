---
description: Export Personal vault item metadata from a signed-in Mac to the 1password2otel catalogue file, daily with launchd or once by hand.
kind: guide
reader: operator
---

# Schedule the Personal vault export on macOS

This export writes the catalogue file that the poller reads for [Personal and Employee items](configuration.md#personal-and-employee-items). Set up enrichment there first.

Use the signed-in desktop account that owns the Personal vault. The Mac sends only item IDs, titles, categories and tags. The SSH user replaces `personal.json` atomically after checking the transfer size. If the export fails before replacement, the poller keeps reading the previous file.

1. Install `jq` and GNU Coreutils (`timeout`) and sign in to the [1Password CLI](https://www.1password.dev/cli/reference) with desktop app integration. Configure an SSH alias with a trusted host key and batch authentication.
2. Create a directory on the remote host that the SSH user can write to. The SSH user must be able to set the file's group to a group that the poller belongs to. Only give trusted readers membership of that group. The script sets file permissions to `0440`. Give the poller access to the directory and mount it read-only at `/etc/1password2otel/catalog`.
3. Copy `export-personal.zsh` and `refresh.command` from the [macOS example](https://github.com/rknightion/1password2otel/tree/main/deploy/macos) into a private directory outside your checkout. Run `chmod 700 export-personal.zsh refresh.command` there. Create `settings.json` beside them with mode `0600`. Replace the example values, including the numeric group ID. Keep credentials out of this file.

    ```json
    {
      "account": "ACCOUNT_SELECTOR",
      "vault_id": "VAULT_ID",
      "ssh_alias": "SSH_ALIAS",
      "remote_dir": "/srv/1password2otel/catalog",
      "remote_group": 65532
    }
    ```

4. Run `./refresh.command` and approve the desktop prompt if requested. Check `last-export` beside the script for the UTC completion time and `success` or `failure`. If it reports failure, check your account selection and SSH permissions, then retry manually. Run `1password2otel check --config <path>` in the poller environment. The offline check reads the file and reports counts without contacting the SDK. A live check sums both sources and can count an ID twice.
5. Copy `local.1password2otel.export.plist` into `~/Library/LaunchAgents/`. Set the absolute path to `refresh.command` in your copy. The export times out after three minutes. The template opens Terminal in the background daily at noon local time while you are logged in. It does not run at login. To launch directly without Terminal, leave only the absolute script path in the `ProgramArguments` array. Desktop approval may still be required.
6. Run `launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.1password2otel.export.plist`. To stop the job or unload an existing copy before replacing it, run `launchctl bootout "gui/$(id -u)/local.1password2otel.export"`.

For a manual export using the CLI's current account, run `./export-personal.zsh VAULT_ID SSH_ALIAS`. This form ignores `settings.json` and writes `~/1password2otel/catalog/personal.json` with mode `0600` on the remote host. The directory must already exist and the poller must have read access as the same user.
