# SSH hosts, sshm and AI agents

English | [日本語](ssh.ja.md)

se-env can hold the passwords, private keys and connection details of SSH hosts in profiles, and hand them to the system's `ssh` without ever writing them to disk, to a command line or to an environment variable. On top of that:

- `se-env ssh` is a drop-in `ssh` for the registered hosts;
- `se-env sshm` runs [sshm](https://github.com/Gu1llaum-3/sshm) (a TUI SSH manager) so that every ssh it starts goes through se-env;
- `se-env ssh-mcp` is an MCP server that lets an AI agent run commands on the registered hosts.

What applies to se-env in general is in [design.md](design.md). This document adds what is specific to SSH.

## 1. Quick start

```sh
# A password shared by many hosts, and a user name that is not secret
se-env set noc ROUTER_PASS                      # hidden prompt
se-env set --public noc NOC_USER netops

# Register hosts. @KEY refers to another key of the same profile
se-env host add noc core-rt01 --host 10.0.0.1 --user @NOC_USER --pass-key ROUTER_PASS --tags noc,router
se-env host add noc bastion   --host 192.0.2.10 --user jump --ask-pass          # its own password (hidden prompt)
se-env host add noc db01      --host 10.0.1.5 --user admin --key-file ~/.ssh/id_db --jump bastion

se-env host setup          # once: helpers, ssh config, and the Include line in ~/.ssh/config (asks first)
se-env host ls             # no Touch ID

se-env ssh core-rt01                 # Touch ID, then you are logged in
se-env ssh db01 uptime               # through bastion; each host gets its own secret
se-env sshm                          # sshm, with every ssh going through se-env
```

On Windows, user presence is Windows Hello instead of Touch ID; everything else is the same (see §8).

## 2. Host definitions

A host is **one public key** of a profile, `SSHHOST_<ID>`, whose value is a line of space-separated `name=value` fields:

```
SSHHOST_CORE_RT01 = alias=core-rt01 host=10.0.0.1 user=@NOC_USER pass=@ROUTER_PASS tags=noc,router
```

| Field | Required | Value |
|---|---|---|
| `alias` | yes | the name you type (`ssh core-rt01`). Letters, digits and `. _ -`. Unique across all profiles |
| `host` | yes | address or host name, or `@KEY` |
| `user` | | user name, or `@KEY` |
| `port` | | 1-65535, or `@KEY` |
| `jump` | | ProxyJump: `[user@]host[:port]`, hops separated by commas (usually another alias), or `@KEY` |
| `pass` | | `@KEY` of a **secret** key holding the password |
| `key` | | `@KEY` of a **secret** key holding the private key (OpenSSH or PEM, unencrypted) |
| `tags` | | comma-separated, shown by sshm and `host ls` |

- `@KEY` refers to another key of the **same** profile, public or secret. Key names you already have, however irregular (`WEB_ADDRESS`, `web_user_name`, a `ROUTER_PASS` that several hosts use), can be used as they are, and a password changed once is changed for every host that refers to it.
- `<ID>` comes from the alias (upper case, other characters as `_`, a suffix when taken) only to give the key a unique name. Hosts are always looked up by `alias`.
- No key name starts with `SSH_`, so `se-env exec` never sets `SSH_AUTH_SOCK` or `SSH_ASKPASS` by accident.
- `SSHPASS_` and `SSHKEY_` are reserved for the passwords and keys `host add` stores: `se-env exec` never passes a key whose name starts with them, so they reach ssh only through the askpass broker and the agent (§4). `get`, `ls`, `list`, `set`, `rm` and sessions treat them like any other key, and the public `SSHHOST_*` definitions are passed by `exec` as before. A key a host only refers to (`--pass-key ROUTER_PASS`) is an ordinary key: `exec` passes it like any other.
- Values are checked strictly, also after a `@KEY` is resolved: no spaces, quotes, `%`, `#` or a leading `-`. They end up in ssh's command line and in an ssh config file.

### Commands

| Command | Touch ID | What it does |
|---|---|---|
| `host add <profile> <alias> --host <v> [...]` | for an existing profile (like `set`) | adds the definition, or replaces it when the alias exists in that profile. `--ask-pass` asks for a password like `set` does (hidden prompt, standard input, or a dialog; never an argument) and stores it as `SSHPASS_<ID>`. `--key-file <path>` stores a private key as `SSHKEY_<ID>`; a passphrase is asked for once, and the key is stored without it (se-env's encryption takes its place). `--pass-key`/`--key-key` refer to keys you already have. Referenced keys must exist |
| `host ls [<profile>] [--json]` | no | lists hosts from the plaintext copies, like `list`. A field that refers to a secret key is shown as `(secret)`, never its value |
| `host rm <profile> <alias>` | always, even in a session (like `rm`) | removes the definition and the `SSHPASS_<ID>`/`SSHKEY_<ID>` that `host add` created for it, unless another host refers to them. Other keys stay |
| `host sync` | no | rewrites the ssh config of the hosts (`<home>/ssh/config`). Also done by `add`, `rm`, `setup` and `sshm` |
| `host setup [--include \| --no-include]` | no | once: creates the helpers (§4), writes the ssh config, and offers to add `Include <home>/ssh/config` at the top of `~/.ssh/config` (a backup is kept as `config.se-env.bak`). Prints the MCP registration command. Running it again changes nothing |

### The generated ssh config

`<home>/ssh/config` lets ssh and sshm know the aliases. For each host it holds `# Tags: se-env, <profile>, <tags>`, `Host <alias>` and `HostName`, `User`, `Port`, `ProxyJump` when their values are public. It is written from the plaintext copies and is only a hint: `se-env ssh` takes the real values from the encrypted profile (§3). It is mode 0600, as ssh requires.

## 3. `se-env ssh`

`se-env ssh [ssh options] <destination> [command]` reads the command line the way ssh does. When the destination is a registered alias, se-env:

1. finds the profile from the plaintext copies, and decrypts it (Touch ID, or the session). A changed copy stops everything with status 3 before ssh starts, as for every command ([design.md](design.md) §3);
2. takes the definition and every value it refers to **from the decrypted profile**;
3. starts the broker (askpass) and, for a key, an agent endpoint (§4);
4. starts the system's ssh as a child:

```
ssh -o HostName=<host> [-o User=<user>] -o Port=<port, else 22> [-o ProxyJump=<jump>]
    [-o NumberOfPasswordPrompts=1] [-o IdentityAgent=$SE_ENV_SSH_AGENT -o IdentitiesOnly=no]
    <your options> -- <alias> [command]
```

ssh keeps the first value it gets for an option, so neither `~/.ssh/config` nor the generated file can change the address or the port the secret goes to. The port is always given (22 when the definition has none). A user or a jump host the definition leaves out may come from ssh's config: a jump host only carries the encrypted connection, and another user at the same verified host is not another recipient of the password. After `--`, ssh reads no more options. Host keys are checked exactly as your ssh config says; se-env never adds `StrictHostKeyChecking` or `UserKnownHostsFile`.

5. forwards TERM/HUP to ssh, leaves Ctrl-C to ssh, and exits with ssh's status.

se-env runs the system's ssh **unchanged** (no Touch ID, no secret) when:

- the destination is not a registered alias;
- you gave `-p`, `-J`, `-o HostName/Port/ProxyJump/ProxyCommand`, `ssh://…:port`, or a user (`user@`, `-l`, `-o User`) other than the host's public user: these change where ssh connects, and se-env does not mix them with the host's secrets (it says so on stderr);
- `-o BatchMode=yes` is given (sshm's reachability check): it must never cause a prompt;
- `-G`, `-V`, `-Q` or `-O` is given.

The system's ssh is found in the absolute directories of your PATH, skipping the shim directory and se-env itself. Passwords need OpenSSH 8.4 or later (`SSH_ASKPASS_REQUIRE`).

## 4. How the secret reaches ssh

```mermaid
sequenceDiagram
    actor U as You
    participant W as se-env ssh
    participant S as ssh (system)
    participant A as se-env-askpass
    participant R as remote host
    U->>W: se-env ssh core-rt01
    W->>W: decrypt the profile (Touch ID or session)
    W->>W: listen on run/<id>.ask (broker) and, for a key, an agent endpoint
    W->>S: start ssh -o HostName=... -- core-rt01<br/>SSH_ASKPASS=<home>/bin/se-env-askpass, SSH_ASKPASS_REQUIRE=force
    S->>R: connect, check the host key
    R-->>S: password, please
    S->>A: start it with the prompt "user@host's password: "
    A->>W: connect to run/<id>.ask
    Note over A,W: each checks the other<br/>broker: same user, parent is exactly the ssh it started?<br/>askpass: same user, the broker is my ancestor?
    W-->>A: the password (once; a plain password prompt only)
    A-->>S: password on stdout
    S->>R: password
    Note over W: the password is wiped after it was handed out, or after 2 minutes
```

### Passwords: the askpass helper and the broker

`SSH_ASKPASS` must be a program path, so the helper is se-env itself under another name: `<home>/bin/se-env-askpass` (a symlink on macOS, a hard link or copy on Windows). It asks the broker in the `se-env ssh` process that started this ssh; it never picks a secret from the prompt text. The broker hands the password out only if all of these hold:

- the asking process runs as you, and its **parent is exactly the ssh** this se-env started (not a ProxyJump hop, not a process started by something else);
- the prompt is a secret prompt (`SSH_ASKPASS_PROMPT` unset) and looks like a plain password prompt (`user@host's password:`, `Password:`), never a passphrase, a new password, a PIN, a one-time or verification code;
- it has not been handed out before in this run.

ssh gets `NumberOfPasswordPrompts=1`. Everything else, such as a host key question, a passphrase for one of your own keys, a one-time code or a second try, is asked by the helper itself on your terminal (`/dev/tty`; the console on Windows), as ssh would. Without a terminal (batch mode, §6) the helper fails and prints nothing.

### Keys: an agent for one ssh

For a host with `key=`, se-env serves the ssh-agent protocol with only that key: an AF_UNIX socket in `run/` on macOS, a named pipe on Windows. ssh gets `-o IdentityAgent=$SE_ENV_SSH_AGENT -o IdentitiesOnly=no` (the variable holds the path, not a secret). The agent answers only the ssh process se-env started, lists and signs, and refuses to add, remove or lock keys. It forgets the key after the first signature (the login) or after 2 minutes.

Nothing secret is written to disk, put in a command line, or put in an environment variable. These are all the variables se-env sets for ssh, and none holds a secret:

| Variable | When | Value |
|---|---|---|
| `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE` | the host has a password | the helper's path, `force` |
| `SE_ENV_SSH_BROKER` | the host has a password | the broker's socket path |
| `SE_ENV_SSH_AGENT` | the host has a key | the agent's socket or pipe path |
| `SE_ENV_SSH_BATCH` | batch mode (MCP) | `1`, so a ProxyJump hop through the shim is in batch mode too |
| `SE_ENV_SSH_NONCE` | set by the MCP server for its child | a random value; the child says "ssh has started" with it on stderr |
| `PATH` | always | your PATH with `<home>/shim` first (when it exists), so a ProxyJump hop finds the shim |

The caller's own values of these variables are never passed on to ssh or sshm: they get se-env's, or none. (A call that se-env passes through to ssh unchanged, §3, keeps the caller's environment.)

### Jump hosts

For `jump=bastion`, ssh starts a second ssh (`ssh -W host:port bastion`). OpenSSH looks that program up through `PATH` when its own `argv[0]` has no slash, so se-env starts ssh as `ssh` with `<home>/shim` first in its PATH: when `bastion` is itself a registered host, the hop goes through `se-env ssh` again and gets its own secret (and a Touch ID of its own outside a session). The hop's askpass is never answered by the outer broker: its parent is the hop's ssh.

## 5. sshm

`se-env sshm [args]` regenerates the ssh config, then runs sshm (found in your PATH) with `<home>/shim` first in PATH. `shim/ssh` is se-env again (a symlink; on Windows a small copy that starts `<home>\bin\se-env.exe ssh`), so every ssh sshm starts is `se-env ssh`:

- connecting from the TUI or `sshm <host> <command>` to a registered host asks for Touch ID (or uses the session) and logs in;
- sshm's reachability check runs `ssh -o BatchMode=yes ...` for hosts with a jump host, which se-env passes to the real ssh unchanged, so it never asks for Touch ID. OpenSSH does not pass BatchMode on to a ProxyJump hop, so the check of a host behind a jump host with a password can show ssh's own password prompt on sshm's terminal; se-env never decrypts for it. Other hosts are checked by sshm itself over TCP;
- hosts that are not registered work as before.

sshm lists the hosts it finds in `~/.ssh/config` (or the file given with `-c`/`--config`), so `host setup` offers to add the Include line. If that file does not include the generated config, `se-env sshm` says so and continues.

Editing a registered host in sshm (or in its config file) does not change where `se-env ssh` connects: HostName, and User, Port and ProxyJump when the definition has them, come from the encrypted definition (§3; the port is 22 when the definition has none). The user and the password are stored as a pair, so a different user needs a different definition. To change a registered host, replace its definition with `se-env host add <profile> <alias> ...`. When `se-env sshm` starts, it reports each of these settings in sshm's config file that differs from the definition (only that file, not the files it includes; values kept in secret keys are not compared). sshm itself never sees a secret. Install sshm from its project page (for example `brew install Gu1llaum-3/sshm/sshm`).

## 6. MCP server for AI agents

`se-env ssh-mcp [--only p1,p2]` is an MCP server over stdio (newline-delimited JSON-RPC 2.0). It speaks the stateless protocol of 2026-07-28 (`server/discover`, per-request `_meta`) and the earlier handshake-based one (`initialize`, versions 2025-11-25 and 2025-06-18; a client asking for an older version is offered 2025-11-25).

| Tool | Approval | What it does |
|---|---|---|
| `ssh_list_hosts {query?, profile?, tag?}` | none | hosts from the plaintext copies (like `host ls --json`) |
| `ssh_host_info {host}` | none | one host, shaped like `sshm info` (`se-env.ssh.info.v1`) |
| `ssh_ping {host, timeout_seconds?}` | none | TCP connection and SSH banner; no secret. Hosts behind a jump host or with a secret address are not checked |
| `ssh_exec {host, command, timeout_seconds?, stdin?}` | Touch ID per call outside a session | runs the command; returns exit code, stdout, stderr (each cut at 100 kB, with flags), whether it timed out, and the duration |

How it stays safe:

- **The server holds no secret.** For each `ssh_exec` it starts a new `se-env __ssh-batch <profile> <alias> <command>` that decrypts for that call only. Outside a session, every call shows Touch ID with the command in the dialog ("run "…" with ssh for an AI agent"). Inside `se-env session`, the session answers without asking.
- **What the dialog shows of the command.** Every run of whitespace, control and format characters, of characters known to render blank (such as the Hangul and Braille fillers), and of combining marks on them becomes one space. A run of 4 or more identical characters (a character with its combining marks counts as one) is shown as the character once and `×N` (for example `=×5`; a literal `x×5` looks the same). Then at most 300 characters are shown, with a note saying how many are not. The limit: filler made of visible characters (two or more characters alternating or cycling, or a run broken every 3 characters) can still take up most of those 300 characters, and so can a character that renders blank in the dialog's font but is not known to se-env. Read the whole text in the dialog, and treat a command that is mostly filler as suspicious.
- **The model chooses an alias and a command, nothing else.** The alias must be registered (and in `--only`); no ssh option is accepted.
- **Batch mode:** no terminal (`-T`, the child runs in a new session without a controlling terminal), `ForwardAgent=no`, `ForwardX11=no`, `ClearAllForwardings=yes`, `ConnectTimeout=15`. Every prompt that is not the one password fails: for a password host the askpass helper refuses it (OpenSSH 8.4 or later), for a key host ssh's own `BatchMode=yes` does (so older clients such as Windows 10's 8.1 work for key hosts). An unknown or changed host key makes the call fail: connect once yourself with `se-env ssh <alias>` to check the key.
- A timeout or `notifications/cancelled` ends the whole process tree (process group on macOS, job object on Windows). When a call ends normally, anything it left running locally (for example a process started by a `ProxyCommand`) is ended too.
- If the plaintext copy was changed, the call fails with a message to run `se-env ls --verify <profile>`, and nothing runs.
- No tool returns a secret.

Register it with Claude Code:

```sh
claude mcp add se-env-ssh -- ~/.local/bin/se-env ssh-mcp
claude mcp add se-env-ssh -- ~/.local/bin/se-env ssh-mcp --only noc     # only some profiles
```

or in JSON:

```json
"se-env-ssh": {
  "command": "/Users/<you>/.local/bin/se-env",
  "args": ["ssh-mcp", "--only", "noc"]
}
```

On Windows, use the full path of se-env.exe as `command`. Do not start the server with `se-env exec`: it needs no secret, and `exec` would put the whole profile in its environment.

## 7. Threat model: what SSH adds

In addition to [design.md](design.md) §7:

### Protected

- Secrets at rest and in transit to ssh: no file, no argument, no environment variable. The password goes over a socket in `run/` to one process, once; the key never leaves se-env's process.
- Where a secret goes: the address and the port come from the encrypted profile (the port is 22 when the definition has none), and so do the user and the jump host when the definition has them. A `HostName` or `Port` in the plaintext copy, the generated config or `~/.ssh/config` cannot change them: se-env's values come first on ssh's command line, and a changed copy stops se-env with status 3. A user or jump host the definition leaves out is taken from ssh's config (§3). Other ssh settings can still affect the connection; see below.
- Other processes (macOS): the broker and the agent answer only the ssh se-env started (its children, for the askpass), as the kernel reports them. Another program of yours that finds the socket gets nothing. On Windows this is weaker: a program running as you can start a process with any parent it can open (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), as [windows.md](windows.md) §13 says for sessions, so it could pass as a child of that ssh.
- The AI: through the MCP server it can only run commands on hosts you registered, and (outside a session) only with your approval of each command.

### Not protected, or limits

- **A command that ssh's own config runs as a direct child of ssh can obtain the password** (verified with a `ProxyCommand` that starts the askpass helper). That covers `ProxyCommand`, `KnownHostsCommand`, `LocalCommand` and `Match exec`: the broker cannot tell them from ssh's own askpass.
- **ssh's own configuration is trusted by ssh.** `~/.ssh/config` and every file it includes (the generated `<home>/ssh/config` too) are outside se-env's protection. Commands it names, such as `ProxyCommand`, `LocalCommand`, `KnownHostsCommand` or `Match exec`, run as children of ssh, so they could start the askpass helper themselves and receive the password before ssh asks for it; a `ProxyCommand` also decides the route for a host without `jump`. A setting that disables host key checking lets a spoofed server receive the password. Keep your ssh config as safe as se-env's home.
- **`se-env exec <profile>`** leaves out `SSHPASS_<ID>` and `SSHKEY_<ID>` (§2), but it still passes every other key as an environment variable, including a password a host only refers to (`--pass-key`). If such a shared password must never be in an environment, keep it in a profile you do not use with `exec`, or store it with `--ask-pass`.
- **Agent forwarding:** if your ssh config enables `ForwardAgent` for a host, the remote side can use the key through ssh for the life of the connection, until the key is dropped (after the login signature or 2 minutes). se-env turns forwarding off only in batch mode.
- **Once on the remote host,** what you type and what the remote side does are outside se-env.
- **Inside a session,** the AI (and anything else in the session) can run commands on every registered host of the session's profiles without asking. Keep `--only` to the profiles the task needs, both for `session` and for `ssh-mcp`, and the TTL short.
- **Inside a registered application** (`se-env app add`) the same holds: once a profile with SSH hosts is registered for it, `ssh-mcp` runs commands without the approval of each one until the TTL ends. Keep hosts you want to approve command by command in a profile of their own, and do not register that one. Changing a host (`host add`, `host rm`) asks for user presence there too.
- **Jump hosts** that are registered ask for their own user presence (two Touch ID prompts outside a session). ssh sets `SSH_AUTH_SOCK` to the host's agent for its children, so a jump host that is *not* registered cannot use your usual ssh-agent for a key host.
- **`IdentitiesOnly`:** for a key host se-env passes `-o IdentitiesOnly=no`, which wins over an `IdentitiesOnly yes` in your ssh config (often under `Host *`), so ssh uses the agent's key. ssh then also tries your default identity files (`~/.ssh/id_*`) after it.
- Memory: the decrypted profile is a Go string; se-env wipes its own copies of the password and key, but cannot guarantee that every copy is gone before the process exits.
- `host ls`, the generated config and `ssh_ping` use the plaintext copies. They are not verified until the next decryption.

## 8. Windows

- Helpers: `<home>\bin\se-env-askpass.exe` (hard link or copy of se-env.exe) and `<home>\shim\ssh.exe` (a copy that only starts `<home>\bin\se-env.exe ssh`, because the DLL, the dialogs and the plugin's parent check go by the program's directory). `host setup` and `se-env sshm` create them and replace them after an upgrade.
- The system's `ssh.exe` is Win32-OpenSSH (`C:\Windows\System32\OpenSSH`), which must be 8.4 or later for passwords.
- The key agent is a named pipe `\\.\pipe\se-env-agent-<random>` with one instance at a time: each is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` (se-env made it, nobody had the name), your user may only read and write it (no right to create instances next to it), remote clients are refused, and the client's process ID must be the ssh se-env started. It uses `golang.org/x/sys/windows` directly (kernel32), not `se_env_win.dll`.
- Prompts of the askpass helper go to the console (`CONIN$`/`CONOUT$`).
- In batch mode ssh runs without a console window and in a job object that ends it when se-env ends. The MCP server's child and that ssh are created suspended, put in their job, and only then resumed, so nothing they start escapes the job.
- These Windows parts are compile-checked but have not been tested on a real machine yet. To be verified on a real machine:
  - `IdentityAgent=$SE_ENV_SSH_AGENT` with a named-pipe path, and Win32-OpenSSH opening a pipe whose DACL grants read and write only;
  - whether a ProxyJump hop reaches the shim: Win32-OpenSSH may start `ssh.exe` from its own directory, which CreateProcess searches first;
  - `SSH_ASKPASS` when the helper's path contains a space;
  - prompting on the console from the askpass helper (`CONIN$`/`CONOUT$`), including Ctrl-C;
  - re-creating the pipe after a connection ends, while the client may still hold its end (se-env retries for about 2 seconds);
  - a program running as you can create the pipe name in the moment between two instances; ssh would then send it sign requests (it never gets the key);
  - a second agent connection while the first is open gets `ERROR_PIPE_BUSY` (one instance at a time);
  - the Windows Hello dialog when se-env is started without a console window (`CREATE_NO_WINDOW`) by the MCP server;
  - job objects nested in another job, when the MCP server itself already runs inside one (a session, or a job of the client).

## 9. Files

```
<home>/
  bin/se-env-askpass     askpass helper (symlink; Windows: se-env-askpass.exe)
  shim/ssh               ssh for sshm (symlink; Windows: ssh.exe that starts bin\se-env.exe)
  ssh/config             ssh config of the registered hosts (generated; hints only)
  run/<id>.ask           broker socket while se-env ssh runs
  run/<id>.agt           agent socket while se-env ssh runs (macOS)
```
