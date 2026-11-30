# dbbind

数据库的 SSH/Docker-over-SSH 通道使用原生 OpenSSH，须选择密钥别名。BindKit 密码连接通过 `sshbind exec` 取用钥匙串凭据；这类别名不会被静默当作系统 SSH 别名执行。

引擎：mysql/postgres/sqlite。配置文件支持 JSONC 注释、尾随逗号及环境变量 `$VAR` / `${VAR}`；
`$$` 表示字面 `$`。未知字段会产生 warnings；先运行 `dbbind config validate` 排查拼写。

优先级从低到高：引擎默认值 → `~/.dbbind/config.json` → 当前目录向上找到的首个 `.dbbind.json`
→ `~/.dbbind/databases.json`（CLI/Web 添加）→ `$DBBIND_CONFIG` / `--config PATH`。
以字段为单位合并。示例见 [dbbind.example.json](../examples/dbbind.example.json)。

执行通道：

- local：本机 mysql/psql/sqlite3。
- ssh：`via_ssh` 指定已绑定的 SSH 别名，远端 PATH 需有相应数据库客户端。
- docker：`docker_exec` 格式为容器名或 `SSH别名:容器名`，客户端在容器内运行。

MySQL/PostgreSQL 密码经环境变量（本地）或 stdin（SSH/Docker）传递，不进入客户端 argv。
配置示例只含环境变量引用；不要用明文密码作为 CLI 参数。

```bash
dbbind config path --json
dbbind config validate --json
dbbind list --json
dbbind dbinfo demo-mysql --json
dbbind databases demo-mysql --json
dbbind tables demo-mysql --json
dbbind columns demo-mysql users --json
dbbind schema demo-mysql --json
dbbind exec --json --limit 100 demo-mysql 'SELECT 1 AS ok'
dbbind exec --json --database analytics demo-mysql 'SELECT 1 AS ok'
dbbind export --json --format jsonl --out rows.jsonl demo-mysql 'SELECT 1 AS ok'
```

`list` 的 `config_files` 是路径字符串数组。详细候选文件存在/可读状态看 `config path`。
`usable` 表示配置/客户端具备使用条件，实际连通性仍需 `test` 验证。

`exec --json` 的 `columns` 保持列顺序，`rows` 为二维数组；SQL NULL 保留为 JSON null。
`returned` 是返回行数。截断时 `row_count=limit+1` 是下界，`row_count_exact=false`，不能当总数。
默认 stdout 上限 1000（可配置）；`--out` 不传 limit 则完整导出；`--limit 0` 只探测有无结果。
`--timeout SEC` 限制客户端执行时间。大结果应落盘，批量读应合并 SQL，避免逐条新建连接。

客户端元命令（psql 反斜杠命令、SQLite 点命令）一律禁用；用内置结构命令替代。
默认拒绝 DML/DDL；`--write` 只放 DML，`--unsafe` 才放高危。配置 `read_only:false` 会放松原守卫，
Web 策略仍可限制最大等级及审批。

配置文件来源的连接只能在原文件修改/删除；Web 可以修改其策略。
Web 创建的连接参数可编辑，密码留空表示保留；SQLite file 的修改会实际保存。

## SQL 终端

运行 `dbbind --startserver` 或 `sshbind --startserver` 后，登录 `http://127.0.0.1:8790/db/#/terminals`，选择已启用的数据库即可输入 SQL。同一 agent 连续调用 `dbbind exec` 会复用同一目标库的连接，事务和临时表可以跨调用保留。Codex 自动提供聊天标识，其他执行器可设置独立的 `BINDKIT_AGENT_ID`。不同 agent、实际数据库和项目配置分别建立会话。

每次提交一条 SQL。网页每次提交选择只读、允许写入或允许 DDL，CLI 使用 `--write` 和 `--unsafe`。常规 SELECT 在允许的资源范围内直接执行。持续会话固定实际数据库，切库请重新选择目标。网页点「接管输入」即可在 agent 的同一连接运行 SQL，可以访问原事务和临时表。点「交还给 Agent」后，后续 CLI 调用继续使用该连接。SQL、查询结果和错误均显示在同一会话中。使用 `dbbind session close ALIAS` 结束连接，未提交的事务按数据库自身的断开规则处理。

手动查询遇到审批时，在当前终端核对语句并点「批准并执行」。也可选「批准并限时手动免审…」并指定 1 至 60 分钟。当前语句按送审时的权限执行一次，此后本人在该连接提交的语句按所选写入级别和资源范围执行。到期或提前交还后恢复原策略。在 agent 会话中，`dbbind exec --json --wait-approval 120 --write ALIAS '…'` 支持已配置的独立 AI 审核。需要人工时，网页批准后原调用继续。已经退出的调用需由原 agent 在批准后原样重试。

升级前打开的 SQL 会话可能只有旧审批摘要。若页面只显示「批准一次」，批准后请在原会话按原权限重新提交。若旧记录的 SQL 已被截断，先处理好当前事务，再结束旧会话并打开新的 SQL 编辑器，重新提交即可核对完整内容。

MySQL 和 PostgreSQL 的可写事务在提交或回滚前会保持可写。如果要继续操作这个事务，网页每次提交时都要选择相应的写入权限。要切回只读，先结束事务。
