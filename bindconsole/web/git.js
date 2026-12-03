/* bindconsole — 本地 Git 远端。网页只接收仓库路径和账号，凭据由本机 Git 获取。 */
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
    const head = UI.pageHeader({title: 'Git 远端', sub: '在本机 macOS 上配置 HTTPS 远端使用的 Git 账号。', actions: [add]});
    head.setCount(null);
    const notice = UI.el('div'), picker = UI.el('div'), detail = UI.el('div', {'class': 'git-detail'});
    const guide = UI.el('details', {'class': 'git-guide'}, [
      UI.el('summary', {text: '认证方式与适用范围'}),
      paragraph('首次认证在本机终端完成。GitHub 的密码提示请填写个人访问令牌（PAT）。已通过 OAuth 登录的远端可以保持未绑定，继续使用原助手。只有选中的目标切换到 osxkeychain。'),
      paragraph('本机同一 macOS 用户的 Git 和本地 Codex 可以复用已解锁的钥匙串。云端 Codex、容器和远程主机不会自动取得这些凭据。'),
      paragraph(readNote)
    ]);
    view.append(head.el, UI.el('div', {'class': 'git-workspace'}, [notice, picker, detail, guide]));
    detail.appendChild(UI.loadingBlock('正在读取本地仓库…'));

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

    function configure(repo, row) {
      const username = UI.textInput({name: 'username', placeholder: '远端账号的用户名', testid: 'git-username'});
      const path = UI.checkboxInput('按仓库路径区分凭据（useHttpPath）', {testid: 'git-http-path'});
      openForm({title: '配置 HTTPS 绑定', subtitle: row.remote + ' · ' + row.use, submitLabel: '预览变更', busyLabel: '读取中…',
        body: [paragraph(row.target.url, 'mono-sm'), UI.field('Git 用户名', username, {required: true, help: '仅填写用户名。密码与 Token 在本机终端输入。'}),
          path.wrap, paragraph('使用按仓库发放的 Token 时可勾选。默认按主机和用户名查找钥匙串凭据。', 'field-help')],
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
          let preview;
          try { preview = await net.post(base + 'preview', body); }
          catch (error) { username.value = ''; throw safeError(error); }
          if (!current() || form.modal.isClosed()) return;
          form.close();
          openForm({title: '确认 Git 绑定', subtitle: row.remote + ' · ' + row.use, submitLabel: '确认绑定', busyLabel: '绑定中…',
            body: [UI.el('div', {}, [heading('凭据范围'), paragraph(preview.scope, 'mono-sm'),
              paragraph(preview.username + ' · ' + matchMode(preview.use_http_path))]),
              UI.el('div', {}, [heading('受影响的远端'), list(preview.affected)]),
              UI.el('div', {}, [heading('共用配置的工作树'), list(preview.worktrees)]),
              UI.el('div', {}, [heading('将写入的本地 Git 配置'), list(preview.changes)]),
              paragraph('绑定后请在本机终端按提示完成首次认证。')],
            onSubmit: async confirm => {
              let updated;
              try { updated = await net.post(base + 'bind', {preview_id: preview.preview_id}); }
              catch (error) { throw safeError(error); }
              if (!current() || selected !== repo.id) return;
              confirm.close();
              const boundTarget = updated.remotes.find(r => r.name === row.remote)?.targets.find(
                t => t.direction === row.target.direction && t.index === row.target.index);
              drawRepo(updated, boundTarget?.binding_id);
              UI.successToast('已写入本地配置。请在本机终端完成首次认证。');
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
        title, paragraph(binding.url, 'mono-sm'), paragraph(binding.username + ' · ' + matchMode(binding.use_http_path))
      ]);
      if (!linked.length) card.appendChild(paragraph('远端已变更或移除。核对这条旧绑定后可解绑。', 'warn-banner'));
      if (binding.reason) card.appendChild(paragraph(binding.reason, 'warn-banner'));
      const actions = UI.el('div', {'class': 'settings-actions'}), result = UI.el('p', {role: 'status', 'class': 'git-result'});
      if (binding.status !== 'conflict' && repo.supported && linked.some(r => r.target.supported)) {
        card.appendChild(UI.el('details', {'class': 'git-guide', open: expand}, [
          UI.el('summary', {text: '本机终端认证与验证'}),
          paragraph('先在本机终端运行认证命令。GitHub 如提示输入密码，请填写 PAT。请勿把令牌写入命令或聊天。'),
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
