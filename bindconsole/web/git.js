/* bindconsole — 本机 Git 远端与系统钥匙串。 */
(function () {
  'use strict';
  const BC = window.BC, UI = BC.ui, net = BC.net;
  const base = '/api/git/';
  const direction = value => value === 'push' ? '推送（push）' : '拉取（fetch）';
  const safeError = error => ({message: error instanceof net.APIError ? error.message : '操作未完成，请刷新后重试。'});
  const paragraph = (text, cls = 'text-2') => UI.el('p', {'class': cls, text});
  const heading = text => UI.el('h2', {'class': 'section-title', text});
  const list = items => UI.el('ul', {'class': 'git-list'}, items.map(text => UI.el('li', {text})));
  const matchMode = byPath => byPath ? '按主机、用户名和仓库路径匹配' : '按主机和用户名匹配';
  const authLabel = b => b.auth === 'ssh_key' ? 'SSH 密钥 · ' + (b.identity || '默认密钥或 ssh-agent')
    : b.auth === 'ssh_password' ? 'SSH 登录密码' : matchMode(b.use_http_path);
  const local = !window.location || ['127.0.0.1', 'localhost', '[::1]'].includes(window.location.hostname);
  const plainWarning = () => UI.checkboxInput('我确认使用 HTTP，账号和密码或令牌将以明文传输。', {testid: 'git-http-confirm'});
  const readNote = '只读测试不会推送。公开或空仓库可读，不能证明凭据已经保存，也不能证明有推送权限。';
  // Catch recognizable credentials before a mistaken paste crosses the network.
  const pastedSecret = /gh[pousr]_|github_pat_|gl(?:pat|rt|dt|cbt|oas|soat|agent)-|bitbucket_token_|at[ac]tt3|(?:AKIA|ASIA)[A-Z0-9]{12}|eyJ[A-Za-z0-9_-]{6}|(?:password|passwd|secret|token|api[-_]?key|bearer)\s*[:=]/i;

  function remoteRows(repo) {
    return repo.remotes.flatMap(remote => {
      const targets = remote.targets;
      const fetch = targets.find(t => t.direction === 'fetch'), push = targets.find(t => t.direction === 'push');
      // Only safe, unambiguous URLs can be compared. Redacted display strings may look identical.
      if (targets.length === 2 && fetch && push && fetch.supported && push.supported && fetch.url === push.url &&
          !(fetch.binding_id && push.binding_id && fetch.binding_id !== push.binding_id)) {
        return [{remote: remote.name, target: fetch, use: '拉取与推送（fetch / push）', binding: fetch.binding_id || push.binding_id}];
      }
      return targets.map(t => ({remote: remote.name, target: t, use: direction(t.direction), binding: t.binding_id}));
    });
  }

  function command(kind, label, value) {
    const code = UI.el('code', {text: value});
    const copy = UI.button({label: '复制', small: true, testid: 'git-copy-' + kind, onClick: async () => {
      try {
        await navigator.clipboard.writeText(value);
        UI.successToast('命令已复制');
      } catch {
        // Clipboard access is unavailable on plain HTTP LAN consoles.
        const range = document.createRange(), selection = window.getSelection();
        range.selectNodeContents(code);
        selection.removeAllRanges();
        selection.addRange(range);
        UI.toast('命令已选中，请使用系统复制。');
      }
    }});
    copy.setAttribute('aria-label', '复制' + label + '命令');
    return UI.el('div', {'class': 'git-command'}, [
      UI.el('div', {'class': 'git-command-label'}, [UI.el('span', {'class': 'field-label', text: label}), copy]),
      UI.el('pre', {}, [code])
    ]);
  }

  async function gitPage(view, ctx) {
    const current = () => BC.app.isCurrent(ctx.epoch);
    let catalog, selected = '', modal = null;
    BC.app.registerCleanup(() => { if (modal) modal.close(); });

    function openForm(options) {
      const onClose = options.onClose;
      options.onClose = () => { modal = null; if (onClose) onClose(); };
      modal = UI.openFormModal(options);
    }

    const add = UI.button({label: '添加本地仓库', variant: 'primary', disabled: true, testid: 'git-add', onClick: addRepo});
    const newAccount = UI.button({label: '添加站点账号', disabled: true, testid: 'git-account-add', onClick: () => editAccount()});
    const head = UI.pageHeader({title: 'Git 远端', sub: '为本机 Git 的拉取和推送配置 HTTPS、HTTP 或 SSH 认证。', actions: [newAccount, add]});
    head.setCount(null);
    const notice = UI.el('div'), accounts = UI.el('div'), picker = UI.el('div'), detail = UI.el('div', {'class': 'git-detail'});
    const guide = UI.el('details', {'class': 'git-guide'}, [
      UI.el('summary', {text: '认证方式与适用范围'}),
      paragraph('在本机保存站点账号，再为每个仓库选择一次绑定。也可以在确认绑定时直接保存。GitHub 请使用个人访问令牌（PAT）。已通过 OAuth 登录的远端可继续使用原助手。'),
      paragraph('SSH 默认使用密钥。若服务器仅接受公钥，请先在 Git 网站登记公钥。网站令牌不能作为 SSH 密码使用。'),
      paragraph('本机同一 macOS 用户的 Git 和本地 Codex 可以复用已解锁的钥匙串。云端 Codex、容器和远程主机不会自动取得这些凭据。'),
      paragraph(readNote)
    ]);
    view.append(head.el, UI.el('div', {'class': 'git-workspace'}, [notice, accounts, picker, detail, guide]));
    detail.appendChild(UI.loadingBlock('正在读取本地仓库…'));

    function drawAccounts(items) {
      catalog.accounts = items || [];
      UI.clear(accounts);
      if (!catalog.accounts.length) return;
      accounts.appendChild(UI.el('details', {'class': 'git-guide'}, [
        UI.el('summary', {text: '已保存的站点账号（' + items.length + '）'}),
        UI.dataTable([
          {label: '站点地址', render: a => UI.el('span', {'class': 'mono-sm', text: a.site})},
          {label: '用户名', render: a => UI.el('span', {text: a.username})},
          {label: '凭据', render: a => UI.button({label: '更新凭据', small: true, disabled: !local || !catalog.supported, onClick: () => editAccount(a)})}
        ], items).el,
        paragraph('这里只列出通过本页保存的站点账号。到下方仓库选择「配置绑定」后，Git 会按规则调用钥匙串。', 'field-help')
      ]));
    }

    function editAccount(account) {
      const site = UI.textInput({value: account?.site, readonly: !!account, placeholder: 'https://git.example.com', testid: 'git-site'});
      const user = UI.textInput({value: account?.username, readonly: !!account, testid: 'git-account-user'});
      const secret = UI.textInput({type: 'password', autocomplete: 'new-password', testid: 'git-account-secret'});
      const warning = plainWarning();
      const hint = paragraph('', 'field-help');
      function update() {
        warning.wrap.hidden = !site.value.trim().startsWith('http://');
        warning.input.checked = false;
        hint.textContent = site.value.trim().startsWith('ssh://')
          ? '只填写服务器支持的 SSH 登录密码。SSH 密钥请在仓库的「配置绑定」中选择。'
          : '请使用 Git 服务允许的密码或访问令牌。GitHub 请使用 PAT。';
      }
      site.addEventListener('input', update);
      update();
      openForm({title: account ? '更新站点凭据' : '添加站点账号', narrow: true, submitLabel: '保存到钥匙串',
        body: [UI.field('站点地址', site, {required: true, help: '包括协议和端口，不含仓库路径。SSH 密码用 ssh://主机:端口。'}),
          UI.field('用户名', user, {required: true}), UI.field('密码或访问令牌', secret, {required: true}), hint, warning.wrap,
          paragraph('相同协议、主机、端口和账号共用这份凭据。保存会更新已有条目，不会改写全局 Git 配置。')],
        validate: () => {
          if (!/^(https?|ssh):\/\/[a-z0-9.-]+(:[0-9]+)?\/?$/.test(site.value.trim()) || pastedSecret.test(site.value)) return {message: '请填写不含账号、密码和路径的站点地址。'};
          if (!user.value.trim() || pastedSecret.test(user.value) || !secret.value) return {message: '请核对用户名和密码或令牌。'};
          if (site.value.trim().startsWith('http://') && !warning.input.checked) return {message: '请确认 HTTP 明文传输风险。'};
        },
        onClose: () => { secret.value = ''; },
        onSubmit: async form => {
          const data = {site: site.value.trim(), username: user.value.trim(), password: secret.value, confirm_http: warning.input.checked};
          secret.value = '';
          let result;
          try { result = await net.post(base + 'accounts', data); }
          catch (error) { throw safeError(error); }
          if (!current()) return;
          form.close();
          drawAccounts(result.accounts);
          UI.successToast('已保存到钥匙串。请为需要的仓库配置绑定。');
        }
      });
    }

    function drawPicker() {
      UI.clear(picker);
      head.setCount(catalog.repos.length);
      if (!catalog.repos.length) return;
      const select = UI.selectInput({value: selected, testid: 'git-repo',
        options: catalog.repos.map(r => ({value: r.id, label: r.path}))});
      select.addEventListener('change', () => loadRepo(select.value));
      picker.appendChild(UI.el('div', {'class': 'panel git-picker'}, [
        UI.field('本地仓库', select),
        UI.button({label: '刷新远端', testid: 'git-refresh', onClick: () => loadRepo(select.value)})
      ]));
    }

    async function loadRepo(id) {
      selected = id;
      UI.clear(detail);
      detail.appendChild(UI.loadingBlock('正在读取 Git 远端…'));
      try {
        const repo = await net.get(base + 'repos/' + encodeURIComponent(id));
        if (current() && selected === id) drawRepo(repo);
      } catch (error) {
        if (!current() || selected !== id) return;
        UI.clear(detail);
        detail.appendChild(UI.errorBlock(safeError(error), () => loadRepo(id)));
      }
    }

    function addRepo() {
      const path = UI.textInput({name: 'path', placeholder: '/path/to/project', testid: 'git-path'});
      openForm({title: '添加本地仓库', submitLabel: '读取远端', busyLabel: '读取中…', narrow: true,
        body: [UI.field('工作树根目录', path, {required: true, help: '填写控制台所在电脑的绝对路径。请勿粘贴远端 URL、密码或 Token。'})],
        onClose: () => { path.value = ''; },
        onSubmit: async form => {
          const value = path.value.trim();
          path.value = '';
          if (!value.startsWith('/') || value.includes(':') || pastedSecret.test(value)) {
            throw {message: '请填写本地 Git 工作树根目录的绝对路径，避免包含 URL 或凭据。'};
          }
          let repo;
          try { repo = await net.post(base + 'repos', {path: value}); }
          catch (error) { throw safeError(error); }
          if (!current() || form.modal.isClosed()) return;
          form.close();
          if (!catalog.repos.some(r => r.id === repo.id)) catalog.repos.push({id: repo.id, path: repo.path});
          selected = repo.id;
          drawPicker();
          drawRepo(repo);
        }
      });
    }

    function configure(repo, row, binding) {
      const target = row.target, ssh = target.protocol === 'ssh';
      const saved = catalog.accounts.filter(a => a.site === target.site && (!target.username || target.username === a.username));
      const username = UI.textInput({name: 'username', placeholder: '远端账号的用户名', testid: 'git-username',
        value: binding?.username || target.username || (saved.length === 1 ? saved[0].username : ''), readonly: !!(binding || target.username)});
      const fields = [paragraph(target.url, 'mono-sm')];
      if (!binding && !target.username && saved.length) {
        const account = UI.selectInput({value: username.value, options: [{value: '', label: '填写其他账号'},
          ...saved.map(a => ({value: a.username, label: a.username}))], testid: 'git-saved-account'});
        account.addEventListener('change', () => { username.value = account.value; });
        fields.push(UI.field('已保存的站点账号', account));
      }
      fields.push(UI.field(ssh ? 'SSH 登录名' : 'Git 用户名', username, {required: true, help: target.username ? '远端地址已指定登录名。' : ''}));
      const auth = UI.selectInput({testid: 'git-auth', disabled: !!binding, value: binding?.auth || (ssh && saved.length === 1 ? 'ssh_password' : 'ssh_key'),
        options: [{value: 'ssh_key', label: 'SSH 密钥'}, {value: 'ssh_password', label: 'SSH 登录密码'}]});
      const identity = UI.textInput({testid: 'git-identity', placeholder: '~/.ssh/id_ed25519', value: binding?.identity || ''});
      const path = UI.checkboxInput('按仓库路径区分凭据（useHttpPath）', {testid: 'git-http-path', checked: binding?.use_http_path});
      path.input.disabled = !!binding;
      if (ssh) {
        const key = UI.field('私钥文件路径（可选）', identity, {help: '留空使用本机默认密钥或 ssh-agent。只填文件路径，请勿粘贴私钥。'});
        const note = paragraph('', 'field-help');
        const update = () => {
          key.hidden = auth.value !== 'ssh_key';
          note.textContent = key.hidden ? '仅用于支持密码登录的 SSH 服务器。将直连地址中的主机和端口，网站令牌不适用。'
            : '请先在 Git 网站登记对应的公钥。需要口令的私钥可预先加入 ssh-agent 或 macOS 钥匙串。';
        };
        auth.addEventListener('change', update);
        update();
        fields.push(UI.field('认证方式', auth), key, note);
      } else {
        fields.push(path.wrap, paragraph('同站点共用一个账号时保持默认。每个仓库有独立令牌时请勾选。', 'field-help'));
      }
      openForm({title: '配置 ' + target.protocol.toUpperCase() + ' 绑定', subtitle: row.remote + ' · ' + row.use, submitLabel: '预览变更', busyLabel: '读取中…',
        body: fields,
        validate: () => {
          const value = username.value.trim();
          if (!value) return {message: '请填写 Git 用户名。'};
          if (!/^[A-Za-z0-9][A-Za-z0-9_.+@-]{0,253}$/.test(value) || pastedSecret.test(value) || /[a-z0-9]{32}|[a-f0-9]{24}/i.test(value)) {
            username.value = '';
            return {message: '请仅填写远端用户名或邮箱，请勿粘贴 URL、密码或 Token。'};
          }
          return null;
        },
        onClose: () => { username.value = ''; },
        onSubmit: async form => {
          const body = {repo_id: repo.id, remote: row.remote, direction: row.target.direction, index: row.target.index,
            username: username.value.trim(), use_http_path: path.input.checked};
          if (ssh) {
            body.auth = auth.value;
            if (auth.value === 'ssh_key' && identity.value.trim()) body.identity = identity.value.trim();
          }
          let preview;
          try { preview = await net.post(base + 'preview', body); }
          catch (error) { username.value = ''; throw safeError(error); }
          if (!current() || form.modal.isClosed()) return;
          form.close();
          const plain = preview.site?.startsWith('http://'), warning = plainWarning();
          const savedLogin = !preview.use_http_path && saved.some(a => a.username === preview.username);
          const secret = local && preview.auth !== 'ssh_key'
            ? UI.textInput({type: 'password', autocomplete: 'new-password', testid: 'git-bind-secret'}) : null;
          const required = !!binding || (preview.auth === 'ssh_password' && !savedLogin);
          const controls = [];
          if (secret) {
            const hint = savedLogin ? '已保存该站点账号。留空复用，填写新值将更新钥匙串。'
              : '填写后写入 macOS 钥匙串并供 Git 自动调用。留空则沿用已有凭据，缺少凭据时需在终端首次登录。';
            controls.push(UI.field(ssh ? 'SSH 登录密码' : '密码或访问令牌', secret, {required,
              help: required ? '仅保存到本机钥匙串。' : hint}));
          }
          if (plain) controls.push(warning.wrap);
          openForm({title: '确认 Git 绑定', subtitle: row.remote + ' · ' + row.use, submitLabel: '确认绑定', busyLabel: '绑定中…',
            body: [UI.el('div', {}, [heading('凭据范围'), paragraph(preview.scope, 'mono-sm'),
              paragraph(preview.username + ' · ' + authLabel(preview))]), ...controls,
              UI.el('div', {}, [heading('受影响的远端'), list(preview.affected)]),
              UI.el('div', {}, [heading('共用配置的工作树'), list(preview.worktrees)]),
              UI.el('div', {}, [heading('将写入的本地 Git 配置'), list(preview.changes)])],
            validate: () => {
              if (plain && !warning.input.checked) return {message: '请确认 HTTP 明文传输风险。'};
              if (required && !secret?.value) return {message: '请在本机控制台填写密码或令牌。'};
            },
            onClose: () => { if (secret) secret.value = ''; },
            onSubmit: async confirm => {
              const data = {preview_id: preview.preview_id};
              if (secret?.value) { data.password = secret.value; secret.value = ''; }
              if (plain) data.confirm_http = true;
              let updated;
              try { updated = await net.post(base + 'bind', data); }
              catch (error) { throw safeError(error); }
              if (!current() || selected !== repo.id) return;
              confirm.close();
              const boundTarget = updated.remotes.find(r => r.name === row.remote)?.targets.find(
                t => t.direction === row.target.direction && t.index === row.target.index);
              drawRepo(updated, !ssh && !data.password && !savedLogin ? boundTarget?.binding_id : null);
              UI.successToast('已绑定。可点击「测试读取」验证，尚未测试推送权限。');
            }
          });
        }
      });
    }

    function bindingCard(repo, binding, rows, expand) {
      const linked = rows.filter(r => r.binding === binding.id);
      const title = UI.el('h3', {'class': 'section-title',
        text: binding.remote + ' · ' + (linked.find(r => r.remote === binding.remote)?.use || direction(binding.direction))});
      const card = UI.el('article', {'class': 'settings-section git-binding'}, [
        title, paragraph(binding.url, 'mono-sm'), paragraph(binding.username + ' · ' + authLabel(binding))
      ]);
      if (!linked.length) card.appendChild(paragraph('远端已变更或移除。核对这条旧绑定后可解绑。', 'warn-banner'));
      if (binding.reason) card.appendChild(paragraph(binding.reason, 'warn-banner'));
      const actions = UI.el('div', {'class': 'settings-actions'}), result = UI.el('p', {role: 'status', 'class': 'git-result'});
      if (binding.status !== 'conflict' && repo.supported && linked.some(r => r.target.supported)) {
        if (binding.login_command) card.appendChild(UI.el('details', {'class': 'git-guide', open: expand}, [
          UI.el('summary', {text: '本机终端认证与验证'}),
          paragraph('如未保存凭据，可在本机终端运行首次认证命令。GitHub 如提示输入密码，请填写 PAT。请勿把令牌写入命令或聊天。'),
          command('login', '首次认证', binding.login_command), command('verify', '无交互只读验证', binding.verify_command)
        ]));
        const test = UI.button({label: '测试读取', small: true, testid: 'git-test-' + binding.id, onClick: async () => {
          test.disabled = true;
          result.textContent = '正在检查远端是否可读…';
          try { result.textContent = (await net.post(base + 'test', {repo_id: repo.id, binding_id: binding.id})).message; }
          catch (error) { result.textContent = safeError(error).message; }
          finally { test.disabled = false; }
        }});
        actions.appendChild(test);
        if (local && binding.auth !== 'ssh_key') actions.appendChild(UI.button({label: '更新凭据', small: true,
          testid: 'git-update-' + binding.id, onClick: () => configure(repo, linked[0], binding)}));
      }
      if (repo.supported) actions.appendChild(UI.button({label: '解绑', small: true, variant: 'danger', testid: 'git-unbind-' + binding.id,
        onClick: () => openForm({title: '解绑 Git 远端', subtitle: binding.remote + ' · ' + binding.username, narrow: true,
          body: [paragraph(binding.url, 'mono-sm'), paragraph('解绑会移除 BindKit 管理且仍匹配的仓库配置。此仓库的其他工作树也会受到影响。'),
            paragraph('系统钥匙串里的凭据会保留。', 'warn-banner')],
          submitLabel: '确认解绑', busyLabel: '解绑中…', danger: true,
          onSubmit: async form => {
            let updated;
            try { updated = await net.post(base + 'unbind', {repo_id: repo.id, binding_id: binding.id}); }
            catch (error) { throw safeError(error); }
            if (!current() || selected !== repo.id) return;
            form.close();
            drawRepo(updated);
            UI.successToast('已解除仓库绑定，钥匙串凭据已保留。');
          }
        })
      }));
      card.append(actions, result);
      return card;
    }

    function drawRepo(repo, expandedBinding) {
      UI.clear(detail);
      if (repo.accounts) drawAccounts(repo.accounts);
      if (repo.message && repo.message !== catalog.message) detail.appendChild(paragraph(repo.message, 'warn-banner'));
      const rows = remoteRows(repo);
      const remotes = UI.el('section', {}, [heading('远端地址')]);
      if (rows.length) remotes.appendChild(UI.dataTable([
        {label: '远端', className: 'cell-mono', render: row => UI.el('span', {text: row.remote})},
        {label: '用途', render: row => UI.el('span', {text: row.use})},
        {label: '协议与地址', render: row => UI.el('div', {'class': 'git-target'}, [
          UI.chip(row.target.protocol.toUpperCase()), UI.el('span', {'class': 'mono-sm', text: row.target.url})])},
        {label: '绑定', render: row => {
          if (row.binding) {
            const conflict = repo.bindings.find(b => b.id === row.binding && b.status === 'conflict');
            const reason = conflict ? conflict.reason : row.target.reason;
            return UI.el('div', {}, [conflict ? UI.badge('配置需核对', 'amber') : UI.badge('已绑定', 'blue'),
              reason ? paragraph(reason, 'usable-reason') : null]);
          }
          if (!repo.supported || !row.target.supported) return paragraph(row.target.reason || '当前平台不支持绑定', 'text-2');
          return UI.button({label: '配置绑定', small: true, testid: 'git-configure', onClick: () => configure(repo, row)});
        }}
      ], rows).el);
      else remotes.appendChild(UI.emptyBlock({title: '此仓库没有远端地址', hint: '在本机终端配置 remote 后，点击「刷新远端」。'}));
      detail.appendChild(remotes);
      if (repo.worktrees.length) detail.appendChild(UI.el('details', {'class': 'git-guide'}, [
        UI.el('summary', {text: '共用仓库配置的工作树（' + repo.worktrees.length + '）'}), list(repo.worktrees)
      ]));
      if (repo.bindings.length) detail.appendChild(UI.el('section', {'class': 'git-bindings'}, [
        heading('已登记的绑定'), paragraph(readNote, 'field-help'),
        ...repo.bindings.map(binding => bindingCard(repo, binding, rows, binding.id === expandedBinding))
      ]));
    }

    try {
      catalog = await net.get(base + 'repos');
      if (!current()) return;
      add.disabled = !catalog.supported;
      newAccount.disabled = !catalog.supported || !local;
      drawAccounts(catalog.accounts);
      if (!local) notice.appendChild(paragraph('保存凭据请在运行 BindKit 的 Mac 上通过 127.0.0.1 打开控制台。', 'warn-banner'));
      if (catalog.message) notice.appendChild(paragraph(catalog.message, 'warn-banner'));
      selected = catalog.repos.length ? catalog.repos[0].id : '';
      drawPicker();
      if (selected) await loadRepo(selected);
      else {
        UI.clear(detail);
        detail.appendChild(UI.emptyBlock({title: '还没有登记本地仓库', hint: '在 macOS 上添加已有 Git 工作树后，即可查看它的远端和绑定。'}));
      }
    } catch (error) {
      if (!current()) return;
      UI.clear(detail);
      detail.appendChild(UI.errorBlock(safeError(error), BC.app.reload));
    }
  }
  BC.pages.git = gitPage;
})();
