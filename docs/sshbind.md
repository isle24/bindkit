# sshbind

Web 添加/导入时选择密码即为真正的密码登录：验证密码后存入本机系统钥匙串，后续 `sshbind exec` 自动认证；不安装公钥、不修改服务器家目录或 SSH 配置。普通密码连接不需要公钥认证可用。
密码通过私有内存 askpass 通道交给 OpenSSH，临时辅助文件只含程序代码，不含密码。密码连接请使用 sshbind 命令；原生 `ssh <alias>` 无法读取 BindKit 的钥匙串凭据。

`sshbind add NAME --host HOST [--user USER] [--port PORT]` 首次认证后安装专用公钥。
默认交互输入密码；也可用 `--identity PATH` 或 `--agent` 首次认证。
Web/交互输入的密码按原样传递，`%`、`$`、引号、反斜线无需额外转义。显式密码/私钥口令认证会覆盖全局 BatchMode 设置；日常密钥执行仍禁止密码回退。
已有私钥的口令可用 `--identity-passphrase-stdin` 从 stdin 读入。

`sshbind adopt NAME --host HOST --identity PATH` 只纳管并验证既有密钥，不向远端推送公钥。
支持 `--certificate PATH`；缺省会查找 `<private-key>-cert.pub`。
CLI adopt 引用原路径，请保留原私钥；Web 粘贴导入会在受管 keys 目录保存一份。

```bash
sshbind list --json
sshbind show demo-server --json
sshbind test demo-server
sshbind doctor
sshbind exec --json demo-server 'uptime'
```

exec 的 JSON 包含 alias/host/user/command/exit_code/stdout/stderr/duration_ms；远端退出码透传。
`--json`、超时等选项放在别名之前。若直接使用 OpenSSH，带 `-o BatchMode=yes` 以免卡在密码提示。

FinalShell 先预览：`sshbind import finalshell`；明确执行密码型连接迁移才加 `--with-passwords`。
软件只从用户本机的 FinalShell 配置读取凭据，用于首次认证；不要把配置提交到仓库。
密钥型连接可使用 adopt，避免重新安装已有公钥。

`sshbind remove NAME` 可能吊销远端公钥，属于有副作用的管理操作；务必确认目标与备用登录方式。
不要由 agent 擅自移除连接或使用破坏性选项。不要手工修改 `~/.ssh/config` 的 sshbind 托管块。

Web 中的 sudo=allow/ask/deny 作用于 exec 和网页手动终端。尚未配置策略时，连续会话的提权、批次及手动终端默认需要人工审批，传统单次命令沿用已有行为。
它不能撤销 root 账号本身的权限，也不能代替 sudoers。

添加失败的提示区分 `AUTHENTICATION_FAILED`（密码认证）、`REMOTE_KEY_INSTALL_FAILED`（远端公钥写入）和 `KEY_LOGIN_VERIFICATION_FAILED`（密码认证、公钥写入已完成，但免密验证失败），不回显密码或原始诊断文本。
`REMOTE_HOME_PERMISSIONS_UNSAFE` 表示观测到服务器家目录允许组/其他用户写入，可能触发 OpenSSH StrictModes 拒绝公钥。由本人核对实际家目录并调整权限；工具仅报告权限，不自动修改家目录或 SSH 安全配置。

## 无需删除别名的凭据维护

Web 编辑允许更新 host/user/port、登录密码或私钥。密码连接会验证并更新本机保存的密码；既有密钥连接仍可显式重绑公钥。不修改远端账号密码。
验证成功后保存连接，旧密钥可继续使用。独立 sudo 密码保存在运行 BindKit 的本机系统钥匙串。未配置独立密码时，受管 sudo 提示认证后会使用该账号已验证并保存的登录密码。通过密码验证后安装密钥的连接也可使用这个回退。历史密钥连接需要先验证并保存登录密码。独立密码错误时会报告认证失败。
安装可选依赖：`bash install.sh --with-integrations`。字段留空不修改，显式清除会删除对应钥匙串项。

```bash
sshbind exec --json --as-user app demo-server 'id'
sshbind exec --json --as-user root demo-server 'id'
```

普通身份须位于服务器允许列表并解析出普通 UID，才可免身份审批；root/敏感/未知身份和嵌套命令仍审批。
受管理 sudo 会在实际密码提示时代输；NOPASSWD/认证缓存不发送密码。TTY/MFA 和复杂交互形式不支持自动认证。
`--stdin` 显式启用命令输入；选项仍在别名前。执行状态未知时禁止自动重试。

## 同一 agent 的连续操作

BindKit 按 agent 标识和服务器别名复用普通用户的远端 shell。Codex 自动使用聊天标识，其他执行器可由宿主设置 `BINDKIT_AGENT_ID`。每个 agent 使用独立的值。普通 Linux 登录需要远端提供 Bash 与 util-linux 的 `setpriv`。前一次 `cd` 或 `export` 的结果在同一 shell 的后续命令中可见。CLI 继续分别返回 stdout、stderr 和远端退出码。

实际登录 UID 为 0 或远端不具备普通 shell 所需工具时，命令在独立进程中执行，仍归入同一会话记录。JSON 中的 `persistent_shell` 可用于识别这种情况。提权命令使用受管执行入口。需要按顺序执行多条已知命令时，把完整命令逐条作为参数传入：

```bash
sshbind exec --json --wait-approval 120 --as-user root --batch demo-server 'id -u' 'uptime'
```

在网页终端核对目标账号和批次中的每一条命令后可批准一次。上例让发起批次的 agent 最多等待 120 秒，获批后在原调用中继续。已经返回待审批结果的调用需在获批后原样重试。手动 SSH 会话的「批准并连接」会直接打开当前终端，授权持续到该会话关闭。

别名的 sudo 策略决定允许、拒绝或申请人工批准。批准绑定当前批次、身份、连接与策略。批次接受命令参数，遇到非零退出码即停止。若需要根据输出临时决定下一条 root 命令，可在网页手动终端输入 `sudo -i`，以 `exit` 退出 root shell。手动终端的密码提示由操作者应答，隐藏输入不会进入记录。

普通登录执行 `pwd`、`id`、`uptime` 等命令无需提权审批。在已验证的普通 Linux 受限 shell 中，简单的 HTTP(S) GET 或 HEAD 可以直接执行，例如 `curl -I https://example.org/sudo/status`。实际登录 UID 为 0、显式身份切换及命令中真正的提权操作按该别名的提权策略处理。

统一后台默认使用 `http://127.0.0.1:8790/`。打开 `/ssh/#/terminals`，选择正在运行的 agent 会话，点「接管输入」可在原连接逐条提交命令。支持持久 shell 的连接会保留双方设置的工作目录和环境变量。接管期间，agent 的新命令会收到 `OPERATOR_IN_CONTROL`。交还或到期后即可继续。需要逐键输入、Ctrl+C 或交互式 `sudo -i` 时，选择服务器并新建网页手动终端。

「限时手动免审」可授权当前网页登录在该连接手动操作 1 至 60 分钟。逐键输入的网页 SSH 终端会在手动授权到期或提前结束时关闭。关闭标签页后，可在同一有效登录中找回仍在运行的会话。使用「结束会话」或 `sshbind session close demo-server` 可关闭相应的连接。升级前已打开的旧 agent 会话仍可观看，新建的会话可接管。

服务器页「导入连接」先预览 Xshell `.xsh`/普通 ZIP、FinalShell SSH JSON 或 OpenSSH config，选择条目后补充凭据。
可多选文件/选择目录/导入 ZIP 格式 `.xts`。提供一次 Xshell 主密码或源 Windows 身份后批量恢复支持版本的密码，不读取引用密钥文件、不执行代理/本地命令、不覆盖现有别名。
验证失败可明确确认先添加，状态为待验证；密码或原密文保存在系统钥匙串。后续可解锁密码并点击测试连接，成功后才变为 usable:true。
更多步骤见 [管理说明](administration.md)。
