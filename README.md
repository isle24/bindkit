# BindKit

[![CI](https://github.com/isle24/bindkit/actions/workflows/ci.yml/badge.svg)](https://github.com/isle24/bindkit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/isle24/bindkit)](https://github.com/isle24/bindkit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**把 SSH 和数据库连接绑定为别名，让你和 AI agent 使用同一套 CLI、Web 管理与人工审批。**

BindKit is a local SSH/database alias manager with JSON output, a shared web console and human approvals.
It runs on macOS and Linux with Python 3.9+; the core has no pip dependencies.

| 工具 | 用途 |
|---|---|
| `sshbind` | Web 密码登录与钥匙串保存，私钥/SSH agent 认证，显式公钥绑定，会话导入，远程执行 |
| `dbbind` | MySQL、PostgreSQL、SQLite；配置文件管理；结构查询、SQL 执行、导出 |
| Web 控制台 | SSH 交互终端、SQL 查询、agent 会话实时观看、接管与回放、连接管理、审批和审计，以及 macOS 上的 SSH、HTTPS、HTTP Git 远端账号绑定 |

## 一键安装

需要 **Python 3.9+、OpenSSH（ssh / ssh-keygen）、curl**。支持 macOS/Linux；不需要 sudo。

```bash
curl -fsSL https://github.com/isle24/bindkit/releases/latest/download/install.sh | bash
```

安装器会下载同一版本的发行包、校验 SHA-256，再安装到当前用户目录。
已有连接、私钥、密码、策略、审批和管理密码保持不变；替换已有程序前会在旁边留下备份。
首次安装不会替你配置连接或创建管理密码。

需要密码连接、系统钥匙串代输 sudo 密码或独立 AI 审批时，加上可选集成运行时：

```bash
curl -fsSL https://github.com/isle24/bindkit/releases/latest/download/install.sh | bash -s -- --with-integrations
# 从源码安装：bash install.sh --with-integrations
```

该选项在用户目录创建独立 Python venv，安装固定版本的 `keyring` 和模型 SDK，不修改系统 Python。
macOS 使用系统钥匙串；Linux 需要可用并已解锁的 Secret Service/KWallet 等系统后端。
无安全后端时会明确报错，不降级为明文存储。普通安装仍可使用核心功能；后续普通升级会保留已启用的运行时。

默认命令放在 `~/.local/bin`。如果 shell 找不到命令，加入 PATH：

```bash
export PATH="$HOME/.local/bin:$PATH"
```

也可以先下载、阅读再执行：

```bash
curl -fL https://github.com/isle24/bindkit/releases/latest/download/install.sh -o install-bindkit.sh
less install-bindkit.sh
bash install-bindkit.sh
```

安装指定版本 / 从源码安装：

```bash
curl -fsSL https://github.com/isle24/bindkit/releases/download/v1.6.0/install.sh | bash
# 或下载/clone 本仓库后：
bash install.sh
```

升级时重新执行安装命令，重启原来的 Web 控制台进程，再刷新网页。从 v1.4.0 升级时，已有终端由独立进程维持，原网页登录可继续连接已授权的会话。运行 `sshbind --startserver` 或 `dbbind --startserver` 均可启动新版统一后台，后台运行可加 `--daemon`。

从 v1.3.x 升级时，请先结束旧的 SSH 和数据库控制台，将原数据库书签更新为 `http://127.0.0.1:8790/db/`。
需要自定义安装位置时，可用 `bash install.sh --bin-dir "$HOME/bin" --console-dir "$HOME/.bindconsole"`。
更改 console-dir 后，运行工具时也需设置 `BINDCONSOLE_HOME` 为该路径。
SHA-256 检查检测下载损坏，不等同于独立签名；来源信任仍依赖 GitHub HTTPS 和本仓库发布权限。

## 快速开始

以下任一命令都能打开 SSH 和数据库共用的后台。

```bash
sshbind --startserver --open
# 也可以使用 dbbind --startserver --open
```

默认地址为 `http://127.0.0.1:8790/`。登录一次即可在「服务器」「SSH 终端」「数据库」「SQL 终端」之间切换。再次运行启动命令会显示同一后台的地址。SSH 与数据库分别使用各自的审批和策略，登出会同时结束两边的网页登录。
数据库按服务的启动目录、`DBBIND_CONFIG` 和启动时的环境变量选择连接。从另一个数据库项目启动时，命令会提示已有后台的地址。要切换项目或加载新的数据库环境变量，先停止原服务，再从目标项目启动。
前台服务用 Ctrl-C 退出。需要后台运行时可加 `--daemon`，PID 和日志位于 `~/.bindconsole/run/`。

Web 中选择「密码登录」会直接使用该密码认证，验证成功后保存在本机系统钥匙串，不会自动安装公钥。后续通过 `sshbind exec` 自动取用密码；选择私钥则使用密钥认证。

也可以显式通过 CLI 绑定公钥，密码在终端交互输入：

```bash
sshbind add demo-server --host server.example.com --user deploy
# 已有私钥：只登记与验证，不重新向服务器安装公钥
sshbind adopt existing-server --host server.example.com --user deploy --identity ~/.ssh/id_ed25519
sshbind list --json
sshbind exec --json demo-server 'uname -a'
```

`sshbind exec` 的选项放在别名前；远端退出码原样返回。
Web 粘贴导入的私钥会保留在 `~/.ssh/sshbind/keys/`，不能作为临时文件清理。
在服务器的「编辑」中可以更换地址、端口、登录用户、登录密码或私钥，无需删除别名。
密码连接可更新本机保存的登录密码，验证失败保留原连接。既有密钥连接的密码重绑和私钥替换仍需验证；旧密钥不自动吊销。
sudo 优先使用单独保存的密码。没有单独配置时，受管执行会在 sudo 提示认证后使用该连接已验证并保存的登录密码。编辑时留空保留原值，勾选清除可移除独立的 sudo 密码。

### Git 远端（macOS）

在本机控制台打开 **Git 远端**，点 **添加站点账号**，填写协议、主机、端口和用户名，由本人保存密码或令牌。添加已有仓库的工作树根目录，点 **配置绑定**，核对目标和账号后确认。也可以直接在绑定确认页保存凭据。每个仓库只需配置一次，绑定后照常使用 `git fetch`、`git pull` 和 `git push`。

HTTPS 和 HTTP 使用 macOS 钥匙串。HTTP 明文传输凭据，需单独确认。SSH 默认使用密钥，支持指定私钥文件或使用 ssh-agent。开启了 SSH 密码认证的服务器也可选 **SSH 登录密码**，此功能需要安装可选集成运行时。网站令牌和 SSH 密码分开保存。

控制台关闭后，终端和同一 macOS 用户的本机 Codex 仍可直接使用标准 Git。页面提供只读测试和解绑。请用需要认证的私有测试仓库完成无交互读取验收，公开仓库可能匿名可读。详见 [从添加仓库到 Codex 验证与解绑](docs/git-remotes.md)。

### 连续终端

在统一后台打开「SSH 终端」或「SQL 终端」，选择一个已启用的别名即可手动输入命令或 SQL。也可以直接访问 `/ssh/#/terminals` 和 `/db/#/terminals`。手动 SSH 终端支持方向键、Ctrl+C、窗口缩放和交互式 `sudo -i`。遇到待审批时，在当前终端核对请求，选择「批准并连接」打开自己的 SSH 会话，或「批准并执行」按原权限执行刚提交的 SQL。

同一 Codex 聊天里的 `sshbind exec` 和 `dbbind exec` 自动续接该别名的会话。其他 agent 可以为每个会话设置稳定且独立的 `BINDKIT_AGENT_ID`。在网页选择正在运行的 agent 会话，点「接管输入」后，可以在原 SSH 会话提交完整命令，或在原数据库连接执行 SQL。点「交还给 Agent」后，agent 可继续使用原来的目录、环境或数据库事务。两边的输入与结果都保留在同一份记录中。已结束的会话可以回放。 [SSH 使用指南](docs/sshbind.md) · [数据库指南](docs/dbbind.md)

接管时可选择「按当前策略审批」或「限时手动免审」，时长为 1 至 60 分钟。自己打开的网页终端也支持限时授权。遇到自己提交的待审批操作，可以选「批准并限时手动免审…」一次执行原操作，再开启手动免审。授权绑定当前网页登录和连接，到期或提前交还后终止。数据库账号权限、资源范围和所选写入级别继续生效。正在其他网页登录中操作的会话只供观看。

在 agent 的待审批卡片上选「限时接管并批准一次…」，可以先取得输入权，再批准卡片上的原申请。你交还输入权后，仍在等待且授权有效的原调用会继续。在此期间手动输入的命令和 SQL 会以网页操作者的身份记录。

```bash
sshbind exec --json --wait-approval 120 --as-user root --batch demo-server 'id -u' 'uptime'
sshbind session close demo-server
dbbind session close demo-mysql
```

批次里的每个参数是一条完整命令。`ask` 策略下，一次审批覆盖按顺序列出的命令。执行遇错即停，已经完成的步骤仍然生效。

### 给 Agent 临时授权 root

需要根据输出连续操作时，让 Agent 在同一聊天中执行以下命令。

```bash
sshbind exec --json --wait-approval 120 demo-server 'sudo -i'
sshbind exec --json demo-server 'id -u'
sshbind exec --json demo-server 'exit'
```

在「SSH 终端」或「审批中心」点「授权 Agent 限时 root…」，确认时长，默认 5 分钟，可选 1 至 60 分钟。计时从批准时开始。无需接管输入，原调用会继续。也可以在 Agent 的 root 命令或批次上选择同一授权，点「批准一次」仍只放行原操作。

授权期间，该会话默认以 root 执行后续命令并保留目录和环境。删除重要目录等极高风险操作仍需单独确认。点「撤销 Agent root」、执行 `exit` 或到期后恢复原登录身份。详见 [SSH 授权与使用限制](docs/sshbind.md#agent-限时-root)。

服务器页的「导入会话」支持多选文件、整个会话目录、Xshell `.xsh`（含 UTF-16）、ZIP 格式 `.xts` 导出包、FinalShell SSH JSON、OpenSSH config。
每批最多 1024 个文件/会话、总计 16 MiB，按每十条显示进度和结果。已有别名不会被覆盖。
Xshell 已保存密码可用一次主密码，或源 Windows 用户名/SID 批量解锁；恢复的密码不用逐台重填，导入后存入本机系统钥匙串。
没有解锁信息时会明确提示，未解锁密文可随待验证连接保留到钥匙串，稍后通过「解锁 Xshell 密码」补充信息。
暂时无法连接时，界面会询问是否先添加为「待验证」；只有明确确认才保存，`usable:false`，稍后按保存的认证方式「测试连接」，成功后激活。密码连接不要求服务器允许公钥登录。
解密支持已验证的 Xshell 1–8 会话算法，未知版本和未知容器不会猜测。低于 5.1 的厂商格式没有完整性摘要。此功能需要可选集成运行时（含 PyCryptodome）。
更多认证、证书和 FinalShell 迁移说明见 [SSH 使用指南](docs/sshbind.md)。

数据库连接建议编辑 `~/.dbbind/config.json`，使用环境变量引用密码：

```json
{
  "version": 1,
  "defaults": {"read_only": true, "limit": 1000},
  "databases": {
    "demo-mysql": {
      "engine": "mysql", "host": "db.example.com", "port": 3306,
      "user": "app_reader", "password": "$DEMO_MYSQL_PASSWORD", "database": "appdb"
    }
  }
}
```

密码由本人使用安全的终端或密钥管理方式设置，不要粘贴到聊天、命令历史或 Git。
连接 MySQL/PostgreSQL 需有 `mysql`/`psql` 客户端；SQLite 需 `sqlite3`。
客户端环境变量：`DBBIND_MYSQL` / `DBBIND_PSQL` / `DBBIND_SQLITE3`。

```bash
dbbind config validate --json
dbbind list --json
dbbind tables demo-mysql --json
dbbind exec --json demo-mysql 'SELECT 1 AS ok'
dbbind export --json --format csv --out result.csv demo-mysql 'SELECT 1 AS ok'
```

JSON 的 `rows` 是二维数组；超限时 `truncated:true`，应收紧查询或显式调整 `--limit`。
`--out` 默认导出完整结果；`--limit 0` 返回零行用于探测，不表示不限量。
数据库配置优先级与三种通道见 [数据库指南](docs/dbbind.md)。

## 权限与人工审批

数据库默认只读。明确授权的 DML 使用单次 `--write`；DDL/高危操作使用单次 `--unsafe`。
Web 策略进一步限制 sudo、最大 SQL 等级、库/表/schema 白名单和审批要求。

| 退出码 | 含义 | 处理 |
|---|---|---|
| 3（db） | 原只读/DDL 守卫拦截 | 确认操作与用户授权 |
| 5 | `AUTHZ_DENIED` / `SUDO_DENIED` | 停止；由管理员调整策略 |
| 6 | `APPROVAL_REQUIRED` | 打开提示中的地址审批，再原样重试一次 |

在连续 agent 会话里为 `exec` 加上 `--wait-approval 120`，符合条件的请求会先尝试已配置的独立 AI 审核。需要人工时，CLI 会把原因、请求 ID 和终端链接写到 stderr，原调用最多等待 120 秒。在网页终端批准后，结果返回原调用并出现在会话记录里。若此时正在手动接管，原调用会在剩余等待时间内等到交还后再执行。已经返回退出码 6 的调用，仍由原 agent 在获批后原样重试一次。

DB 审批绑定引擎、实际默认库和 SQL；切换库不能复用原批准。
`export` 与 `exec` 使用相同策略。完整规则见 [安全与策略说明](docs/security-model.md)。

审批后还要通过远端 sudo 认证。受管执行按实际提示从系统钥匙串取用凭据；认证已缓存或远端允许 NOPASSWD 时直接执行。需要 TTY 或多因素认证的操作可以在手动 SSH 终端完成。显式身份切换示例：

```bash
sshbind exec --json --as-user root demo-server 'id'
sshbind exec --json --as-user app demo-server 'id'
```

只有策略允许列表中、成功解析为普通 UID 的用户才能免去身份审批；UID 0、敏感身份、无法解析的用户及嵌套提权仍会检查。
远端 sudoers 权限始终有效。审批绑定连接、目标身份和策略版本；修改连接后旧批准不能复用。
认证阶段已明确失败时可再次使用同一批准；执行状态未知时不会自动重试。

「AI 审批」页可配置 OpenAI-compatible 地址、模型、API key 和精确别名范围。默认关闭，支持仅建议和自动审批。
选择「自动审批」后，所选 SSH 服务器的常规提权命令、运维脚本、整批操作和简单文件上传可由独立 AI 审核。批准后在原调用执行一次，终端显示「AI 自动批准」，JSON 返回 `approved_by` 和 `approval_id`。删除重要目录等极高风险操作需要本人确认，即使在限时 root 会话内也会单独申请。
API key 只存系统钥匙串；只发送脱敏的本次命令/SQL 与必要目标信息，不发送执行 agent 的对话或凭据。
后台审核进程独立运行，关闭网页后仍有效；CLI 最多等待约 20 秒，自动批准后在同一次调用继续。
超时、模型出错、格式无效、人工已处理或配置变化会回到人工审批。AI 不得越过硬拒绝、SQL 上限、白名单和写入参数。
涉及安全配置/凭据管理的请求不交给自动审批。具体流程见 [管理功能说明](docs/administration.md)。

审计页提供每页 25/50/100/200 条、总数、前后翻页和工具/执行者/决策/别名筛选。
翻页使用稳定快照；新增记录不会挤动当前页，刷新后才纳入。日志轮换后会提示返回第一页。

**策略识别是协作守卫，不是隔离沙箱。** 能改本地策略/调用原生客户端的进程仍有操作系统权限；
生产隔离应同时使用独立数据库账号、sudoers 和独立 OS 用户。SQL 识别有保守误报，不能作为完整 SQL 解析器。
未配置 SSH 策略时，agent 连续会话中的提权和整批命令默认申请审批，网页手动终端需要本人批准。传统单次 CLI 命令也会对识别出的极高风险操作申请确认。可以在控制台为每台服务器保存策略。

## 从另一台电脑临时导入

```bash
sshbind --startserver --host 0.0.0.0
```

终端会打印局域网地址，首次设置需输入终端的一次性 setup token。
LAN 使用 HTTP 明文；在可信网络短时使用，导入后关闭。默认仅监听回环，不支持公网部署或多用户权限隔离。

## 提供给 AI agent

将 [AGENT.md](AGENT.md) 的约定加入你的项目提示词。安装器会在两个工具目录创建指引；未修改的受管指引随版本更新，用户自写或修改过的指引保留。

> 使用 sshbind/dbbind 别名和 JSON 输出。只使用 usable:true 的连接。数据库写入先获授权。
> 收到 rc=5 停止报告；rc=6 告知 request_id，等本人批准后原样重试一次。不得自行批准或绕过策略。

## 数据位置与卸载

| 路径 | 内容 |
|---|---|
| `~/.local/bin/sshbind`、`dbbind` | CLI 程序 |
| `~/.bindconsole/lib/`、`web/` | Web 内核与静态资源 |
| `~/.bindconsole/git-remotes.json` | 显式登记的 Git 仓库、账号绑定和非秘密回滚信息 |
| `~/.bindconsole/terminals/` | SSH 与 SQL 会话索引和可回看的终端记录 |
| `~/.ssh/sshbind/` | 服务器记录、密钥、SSH 策略与审批 |
| `~/.dbbind/` | 数据库配置/状态、策略、审批与指引 |
| `~/.bindconsole/secret.json`、`audit.log` | 管理密码哈希/会话材料与审计 |
| `~/.bindconsole/ai/`、`audit.log.index.sqlite3` | AI 设置（仅凭据引用）、脱敏审核队列与审计偏移索引 |
| `~/.local/share/bindkit/` | 版本、安装回执、指引和卸载器 |

数据库配置中的明文密码只受本机文件权限保护，建议环境变量引用并限制文件权限。
`secret.json` 保存密码哈希与随机会话签名材料，不保存管理密码明文。

```bash
python3 "$HOME/.local/share/bindkit/uninstall.py"
```

卸载仅移除与安装回执校验值相符的程序文件，保留数据和用户修改过的文件。
不会吊销远端公钥、删除数据库或删除用户凭据；旧程序备份也会保留。
可选 venv 也保留；卸载前可在 AI 设置中关闭服务。

## 开发与验证

```bash
python3 scripts/test.py
python3 scripts/check_release.py
python3 scripts/build_release.py
```

测试使用隔离 HOME、临时 SQLite、模拟传输与仅监听本机的 SSH 测试服务器，不访问维护者真实设施。
CI 在 Linux/macOS 执行测试；支持范围与版本记录见 [CHANGELOG.md](CHANGELOG.md)。
核心不依赖 pip；FinalShell 密码迁移需要可用 DES 后端（cryptography、pycryptodome 或支持 DES 的 OpenSSL）。
暂不支持原生 Windows。发布包不含个人连接、密钥、数据库文件、截图和运行日志。

## License

[MIT](LICENSE)。安全问题请见 [SECURITY.md](SECURITY.md)。
