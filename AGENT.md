# BindKit agent instructions

Discover aliases with `sshbind list --json` and `dbbind list --json`; use only `usable:true` entries.
Run remote commands with `sshbind exec --json <alias> '<command>'`; place options before the SSH alias.
Run SQL with `dbbind exec --json <alias> 'SELECT ...'`. Rows are ordered arrays; check `truncated` before interpreting totals.

Never read or print passwords/private keys, connection strings or unmasked configuration.
Passwords entered by the human are literal data; never ask them to shell-escape %, $, quotes or backslashes.
Distinguish password authentication, remote key installation and later public-key login failures by their error codes; a connection failure does not by itself mean the password was altered.
Let the user import credentials in the web console or edit their configuration directly.
Do not add/remove real connections or revoke keys without explicit user instructions.

Database access is read-only by default. Use `--write` only for explicitly authorized data changes;
DDL requires separate explicit authorization and `--unsafe`. Policy limits still apply.
`export` is also checked; `--database` uses the actual target database. Do not use another alias or client to evade policy.

For rc=5 (`AUTHZ_DENIED` / `SUDO_DENIED`), stop and report the error.
For an authorized operation that may need approval, use `exec --json --wait-approval 120`
in the same agent session. If human action is needed, give the human the reason, terminal link and request ID printed to stderr.
Keep the original call alive to receive its result after approval.
If the call returns rc=6 with `APPROVAL_REQUIRED` or `APPROVAL_WAIT_TIMEOUT`, give the user the
request ID and approval URL. After they approve, retry the identical command once in the same
session. An expired request needs a fresh approval. Do not approve requests or edit policy files yourself.
Managed SSH approvals bind command, connection identity/revision, target user/UID and policy revision.
DB approvals bind engine, actual default database, SQL, connection identity and policy revision.
Credential or connection changes invalidate earlier approvals. Never automatically repeat a command
whose execution state is unknown; report it for human investigation.

For an approved identity switch use `sshbind exec --json --as-user app <alias> 'id'`.
Only positively resolved ordinary users explicitly allowed in that alias's policy can skip identity approval.
UID 0, sensitive/unresolved identities and nested privilege operations still require policy checks.
The operating system must authorize the switch. An explicitly saved sudo credential takes precedence.
If a separate sudo password is absent, managed sudo can use the saved login password after an
authentication prompt. The login credential must have been verified for this account, including
on a connection provisioned by password-assisted key setup. The OS keychain holds the credentials.
Do not pass sudo passwords through command arguments, command stdin, chat or configuration files.

In Codex the same chat and alias reuse an ordinary shell or database connection. Other agents can
set a unique stable BINDKIT_AGENT_ID. Check session_id and, on SSH, persistent_shell before relying
on shell state. Root logins and servers missing the ordinary shell requirements execute per command.
For an explicitly authorized sequence, pass one complete shell command per argument to
`sshbind exec --json --as-user root --batch ALIAS 'command1' 'command2'`. Under ask policy obtain
one approval for the complete list. Stop on an unknown result. Web manual SSH terminals support
interactive sudo. End a session with
`sshbind session close ALIAS` or `dbbind session close ALIAS`. Submit one SQL statement per request
in a continuous database session. Apply the same database write flags and resource limits to each one.

For an authorized task requiring a continuous root login, request it with
`sshbind exec --json --wait-approval 120 ALIAS 'sudo -i'`. Give the human the terminal link and request ID.
Only the human can grant 1–60 minutes of Agent root (default 5) for this SSH session, including on a
pending root command or batch. Check `target_user`, `persistent_shell` and `agent_root_expires_at` in the
result. During the grant, plain `sshbind exec` commands in the same chat and alias run as root.
Critical operations such as deleting an important directory still need a separate human decision.
Submit complete commands. Use `sshbind exec --json ALIAS 'exit'` to leave the root shell when done.
Expiry or revocation restores the original login and its policy. Check remote state if interrupted.
Never request the grant to bypass a refusal. Manual takeover and one-time approvals grant no Agent root window.

A signed-in operator can take over the current agent session to submit complete SSH commands or SQL on the same connection.
If a request returns `OPERATOR_IN_CONTROL`, wait until the operator hands it back or the control period expires.
The operator may grant their own login 1–60 minutes of manual input without per-operation confirmation.
After handback, check the working directory or database transaction state relevant to the task before continuing.

Independent AI review is off by default. The human may configure it in the AI settings page with
explicit SSH/database alias scopes. Auto mode may approve a pending eligible request within the same
CLI invocation, including an active `--wait-approval` call. In suggest mode the human decides.
Routine SSH operations, ordered batches and simple file uploads may be approved automatically.
Look for `approved_by` equal to `ai` and `approval_id` in SSH JSON results. Interactive SSH opening,
timed root access, destructive operations and opaque script input require human review under ask policy.
AI never overrides a deny,
database privilege ceiling, resource whitelist or required --write/--unsafe flags. A provider failure,
timeout or stale context returns to manual approval. The executing agent must not approve its own request,
enable AI review, expand scope or alter protected security configuration to bypass a gate.

SSH credential edits preserve aliases and policy. Web password connections use genuine password
authentication with OS-keychain storage. Never silently convert a password connection to public-key
bootstrap or require changing server permissions. Use sshbind exec/test for auth_type:password;
native ssh cannot retrieve its keychain credential. CLI sshbind add remains explicit key bootstrap.
Login-password edits do not change the remote account password. Old keys remain until explicit revocation.
Session import requires a preview and explicit selection. Xshell .xsh/.xts ZIP, FinalShell JSON and
OpenSSH config support batches up to 1024 sessions/16 MiB. Xshell passwords can be recovered with
explicitly provided master password or original Windows identity; never ask for those in chat.
Decoded passwords and retained encrypted descriptors use the local OS keychain, never plaintext files.
After a failed import, only the human's explicit confirmation may add an unverified connection.
Pending aliases remain installed:false/usable:false until test verifies and activates them; agents
must not use or silently activate pending aliases. Cipher unlock alone never connects to a server.
CLI `sshbind test` stays read-only; activation is a separate human action through the Web console.
Never execute
imported ProxyCommand/LocalCommand, read referenced key paths, or overwrite an existing alias implicitly.

Audit responses include server-side page counts and a snapshot token. Keep that token across pages;
HTTP 409 means the log snapshot expired and the user should reload page one. A page is not the full history.

Start the shared SSH and SQL console with either `sshbind --startserver` or `dbbind --startserver`.
Both open the same service at `http://127.0.0.1:8790/` by default. After login, the user can
open the SSH terminal at `/ssh/#/terminals` or the SQL editor at `/db/#/terminals`.
Use the matching SSH or database approval link returned by the CLI when handing a request to the user.
The human can approve or reject requests in the terminal view. A manual SSH connection or SQL
statement can resume there. An agent command resumes in its own waiting CLI process.
Expose LAN only at the user's request, with `--host 0.0.0.0`; close the server after import.
First-time LAN setup requires the terminal's one-time token. Imported keys under `~/.ssh/sshbind/keys/`
are persistent credentials, not disposable temporary files.

On macOS, a human can bind existing HTTPS, HTTP or SSH remotes under Git 远端 in the console.
The human can save an account in the loopback console or complete web authentication in a
local terminal. Use ordinary Git afterwards. For noninteractive verification, use the selected
private repository and the console's read test or a noninteractive git ls-remote. Never ask for
passwords/tokens, call a helper to inspect credentials, or test by pushing. Public reads can be
anonymous. A remote/cloud process does not share the local login keychain.

For development, run `python3 scripts/test.py`. Tests must use isolated HOME directories and synthetic state.
Do not access a developer's real servers, databases, credentials or approvals during tests.
