/* bindconsole — SSH / SQL sessions. History and live output share a byte cursor. */
(function () {
  'use strict';

  const BC = window.BC;
  const UI = BC.ui;
  const net = BC.net;
  const base = '/api/terminals';
  const opening = new Set();
  const stateLabels = { open: '进行中', pending: '待审批', closed: '已结束' };
  const sessionLink = id => '#/terminals?session=' + encodeURIComponent(id);
  const approvalLink = () => UI.el('a', { href: '#/approvals', target: '_blank', rel: 'noopener', text: '前往审批中心' });
  const createdTime = item => UI.fmtDateTime(new Date(item.created_at * 1000).toISOString());
  const decodeBytes = data => Uint8Array.from(atob(data), character => character.charCodeAt(0));

  function showError(container, error) {
    UI.clear(container);
    if (error.code === 'APPROVAL_REQUIRED') {
      const detail = UI.el('div', { 'class': 'terminal-approval' }, [approvalLink()]);
      if (error.request_id) detail.appendChild(UI.el('span', { text: '审批单 ' + error.request_id }));
      container.appendChild(UI.el('div', { 'class': 'warn-banner terminal-approval-notice' }, [
        UI.el('strong', { text: error.message }), UI.el('div', { text: '审批通过后，返回此页再次提交原操作。' }), detail
      ]));
    } else container.appendChild(UI.errorBanner(error));
  }

  async function createSession(alias, button, ctx, onError) {
    if (!alias || button.disabled || opening.has(alias)) return;
    opening.add(alias);
    const label = button.textContent;
    button.disabled = true;
    button.textContent = '连接中…';
    try {
      const session = await net.post(base, { alias });
      if (!BC.app.isCurrent(ctx.epoch)) return;
      const hash = sessionLink(session.id);
      if (hash === location.hash) BC.app.reload();
      else BC.app.navigate(hash);
    } catch (error) {
      if (BC.app.isCurrent(ctx.epoch)) onError(error);
    } finally {
      opening.delete(alias);
      button.disabled = false;
      button.textContent = label;
    }
  }

  function openFromRow(alias, button, ctx) {
    return createSession(alias, button, ctx, error => {
      const body = UI.el('div');
      showError(body, error);
      const done = UI.button({ label: '关闭' });
      const modal = UI.openModal({ title: '无法打开终端 · ' + alias, narrow: true, body: [body], footer: [done] });
      done.addEventListener('click', modal.close);
      BC.app.registerCleanup(modal.close);
    });
  }

  function terminalPage(view, ctx) {
    const ssh = BC.app.state.tool === 'ssh';
    const resource = BC.app.state.resource;
    const resourceLabel = ssh ? '服务器' : '数据库';
    const openLabel = ssh ? '打开 SSH 终端' : '打开 SQL 编辑器';
    const selectedId = new URLSearchParams(location.hash.split('?')[1] || '').get('session');
    const head = UI.pageHeader({ title: ssh ? 'SSH 终端' : 'SQL 终端' });
    head.el.classList.add('terminal-page-head');
    head.setCount(null);
    const picker = UI.selectInput({ testid: 'terminal-alias', disabled: true, options: [{ value: '', label: '正在加载连接…' }] });
    const newButton = UI.button({ label: openLabel, variant: 'primary', disabled: true, testid: 'terminal-new' });
    const openError = UI.el('div', { role: 'status' });
    const list = UI.el('nav', { 'class': 'terminal-list', 'aria-label': '会话记录' });
    const connections = UI.el('div', { id: 'terminal-connections' }, [
      UI.el('div', { 'class': 'terminal-creator' }, [UI.field(resourceLabel, picker), newButton, openError]), list
    ]);
    const toggle = UI.el('button', { type: 'button', 'class': 'terminal-mobile-switch',
      'aria-expanded': String(!selectedId), 'aria-controls': connections.id, text: '连接与会话' });
    toggle.addEventListener('click', () => {
      toggle.setAttribute('aria-expanded', String(toggle.getAttribute('aria-expanded') !== 'true'));
    });
    const aside = UI.el('aside', { 'class': 'terminal-sidebar' }, [toggle, connections]);
    const detail = UI.el('section', { 'class': 'terminal-detail', 'aria-label': '终端工作区' });
    const layout = UI.el('div', { 'class': 'terminal-layout' }, [aside, detail]);
    view.append(head.el, layout);
    list.appendChild(UI.loadingBlock('正在加载会话…'));
    detail.appendChild(UI.emptyBlock({ title: selectedId ? '正在打开会话…' : '选择' + resourceLabel + (ssh ? '以输入命令' : '以输入 SQL'),
      hint: selectedId ? '' : '选择连接并点击「' + openLabel + '」，或从会话记录中查看 Agent 输出。' }));

    let attached = null;
    let lastList = '';
    let refreshing = false;
    const current = () => BC.app.isCurrent(ctx.epoch);
    async function loadAliases() {
      UI.clear(openError);
      try {
        const data = await net.get('/api/' + resource);
        if (!current()) return;
        UI.clear(picker);
        const aliases = data[resource].filter(alias => alias.usable === true);
        picker.appendChild(UI.el('option', { value: '', text: aliases.length ? '选择' + resourceLabel + '…' : '没有可用' + resourceLabel }));
        aliases.forEach(alias => {
          const name = alias.name || alias.alias;
          picker.appendChild(UI.el('option', { value: name, text: name }));
        });
        picker.disabled = !aliases.length;
        if (aliases.length === 1) picker.selectedIndex = 1;
        newButton.disabled = !picker.value;
        if (!aliases.length && !selectedId) {
          UI.clear(detail);
          detail.appendChild(UI.emptyBlock({ title: '暂无可用' + resourceLabel,
            hint: '添加可用连接后即可' + openLabel + '。已有会话仍可从记录中查看。',
            action: UI.el('a', { href: '#/' + resource, text: '管理' + resourceLabel }) }));
        }
      } catch (error) {
        if (current()) openError.appendChild(UI.errorBanner(error, loadAliases));
      }
    }
    picker.addEventListener('change', () => { newButton.disabled = !picker.value; UI.clear(openError); });
    newButton.addEventListener('click', async () => {
      UI.clear(openError);
      picker.disabled = true;
      await createSession(picker.value, newButton, ctx, error => { showError(openError, error); refresh(); });
      picker.disabled = false;
    });

    function renderList(items) {
      const groups = [['当前会话', items.filter(item => item.state !== 'closed')], ['历史记录', items.filter(item => item.state === 'closed')]];
      UI.clear(list);
      groups.forEach(([label, sessions]) => {
        list.appendChild(UI.el('h2', { 'class': 'terminal-list-heading', text: label + ' · ' + sessions.length }));
        if (!sessions.length) list.appendChild(UI.el('div', { 'class': 'terminal-list-empty', text: label === '历史记录' ? '暂无已结束的会话' : '暂无进行中的会话' }));
        sessions.forEach(item => {
          const active = item.id === selectedId;
          const link = UI.el('a', { 'class': 'terminal-session' + (active ? ' selected' : ''),
            href: sessionLink(item.id), 'aria-current': active ? 'page' : null, 'data-testid': 'session-' + item.id,
            title: item.alias + ' · ' + item.id + ' · ' + createdTime(item) }, [
            UI.el('span', { 'class': 'terminal-session-name', text: item.alias }),
            UI.el('span', { 'class': 'terminal-state state-' + item.state, text: stateLabels[item.state] }),
            UI.el('span', { 'class': 'terminal-session-meta', text: (item.mode === 'agent' ? 'Agent' : '手动') + ' · ' + createdTime(item) })
          ]);
          list.appendChild(link);
        });
      });
    }
    async function refresh() {
      if (refreshing) return;
      refreshing = true;
      try {
        const { sessions } = await net.get(base);
        if (!current()) return;
        head.setCount(sessions.length);
        const signature = JSON.stringify(sessions.map(item => [item.id, item.alias, item.state, item.mode, item.created_at]));
        if (signature !== lastList) { renderList(sessions); lastList = signature; }
        if (!selectedId) return;
        const selected = sessions.find(item => item.id === selectedId);
        if (selected) {
          if (attached) attached.update(selected);
          else attached = attachTerminal(detail, selected, ssh, ctx, refresh);
        } else {
          if (attached) { attached.dispose(); attached = null; }
          UI.clear(detail);
          detail.appendChild(UI.emptyBlock({ title: '找不到这个会话', hint: '请选择会话记录中的其他会话。' }));
        }
      } catch (error) {
        if (!current()) return;
        lastList = '';
        UI.clear(list);
        list.appendChild(UI.errorBanner(error, refresh));
      } finally { refreshing = false; }
    }
    BC.app.registerCleanup(() => { if (attached) attached.dispose(); });
    BC.app.registerSilentRefresher(refresh);
    loadAliases();
    return refresh();
  }

  function attachTerminal(detail, initial, ssh, ctx, refreshList) {
    let session = initial;
    const path = base + '/' + encodeURIComponent(session.id);
    const controller = new AbortController();
    const live = () => !controller.signal.aborted;
    const owned = () => session.mode === 'web' && session.writable === true && session.state === 'open';
    const state = UI.el('span', { 'class': 'terminal-state' });
    const access = UI.el('span');
    const end = UI.button({ label: '结束会话', small: true, testid: 'terminal-close' });
    const save = UI.button({ label: '保存完整记录', small: true, testid: 'terminal-download' });
    const again = UI.button({ label: '审批后重新连接', small: true, testid: 'terminal-retry-open' });
    const approval = approvalLink();
    const messages = UI.el('div', { role: 'status' });
    const streamMessage = UI.el('div', { role: 'status' });
    const host = UI.el('div', { 'class': 'terminal-emulator' });
    const frame = UI.el('div', { 'class': 'terminal-frame', 'data-testid': 'terminal-screen' }, [host]);
    const size = UI.el('span', { 'class': 'terminal-size' });
    const help = UI.el('span');
    const header = UI.el('div', { 'class': 'terminal-heading' }, [
      UI.el('div', {}, [UI.el('h2', { 'class': 'terminal-title', text: session.alias }),
        UI.el('div', { 'class': 'terminal-info' }, [state, access, UI.el('time', { text: createdTime(session) })])]),
      UI.el('div', { 'class': 'terminal-tools' }, [approval, again, save, end])
    ]);
    UI.clear(detail);
    detail.append(header, messages, streamMessage);
    const editor = ssh ? null : sqlEditor(detail, path, messages, live);
    detail.append(frame, UI.el('div', { 'class': 'terminal-foot' }, [help, size]));

    const term = new window.Terminal({ cols: session.cols || 80, rows: session.rows || 24,
      disableStdin: true, convertEol: !ssh || session.mode === 'agent', screenReaderMode: true,
      scrollback: 10000, minimumContrastRatio: 4.5,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: 14,
      theme: { background: '#151922', foreground: '#e5ebf2', cursor: '#d6e8fc', selectionBackground: '#485d78' } });
    const fit = new window.FitAddon.FitAddon();
    term.loadAddon(fit);
    // Terminal output may contain arbitrary escape sequences. Do not open links or allow remote clipboard access.
    term.parser.registerOscHandler(8, () => true);
    term.parser.registerOscHandler(52, () => true);
    term.open(host);
    term.textarea.setAttribute('aria-label', ssh ? 'SSH 终端' : 'SQL 输出');

    let ready = false;
    let endedAtTail = false;
    let firstAttach = true;
    let paused = false;
    let offset = 0;
    let reading = false;
    let timer;
    let sending = false;
    let resizing = false;
    let desiredSize = null;
    let remoteCols = term.cols;
    let remoteRows = term.rows;
    const queue = [];
    const utf8 = new TextEncoder();

    function sync() {
      const canType = ssh && owned() && ready && !paused;
      term.options.disableStdin = !canType;
      term.options.cursorBlink = canType;
      state.className = 'terminal-state state-' + session.state;
      state.textContent = stateLabels[session.state];
      access.textContent = session.mode === 'agent' ? 'Agent · 只读' : (owned() ? '手动会话' : '手动 · 只读');
      end.hidden = !owned();
      save.hidden = session.state !== 'closed';
      again.hidden = session.mode !== 'web' || session.state !== 'pending';
      approval.hidden = session.state !== 'pending';
      help.textContent = session.state === 'closed' ? '历史记录' : (session.state === 'pending' ? '等待审批' :
        (canType ? '可输入命令 · Ctrl+C 中断' : (owned() && ssh && !ready ? '正在同步终端…' : '可选择并复制输出')));
      host.classList.toggle('terminal-fixed-grid', ssh && !owned());
      if (editor) editor.hidden = !owned();
    }
    async function sendResize() {
      if (resizing) return;
      resizing = true;
      try {
        while (desiredSize && live() && owned()) {
          const dims = desiredSize;
          desiredSize = null;
          if (dims.cols === remoteCols && dims.rows === remoteRows) continue;
          await net.post(path + '/resize', dims);
          remoteCols = dims.cols; remoteRows = dims.rows;
        }
      } catch (error) { if (live()) showError(messages, error); }
      finally { resizing = false; }
    }
    function fitScreen() {
      if (!live()) return;
      if (!ssh || (owned() && ready && !document.hidden)) {
        const dims = fit.proposeDimensions();
        if (dims && dims.cols && dims.rows) {
          const cols = Math.min(500, Math.max(2, dims.cols));
          const rows = Math.min(300, Math.max(2, dims.rows));
          term.resize(cols, rows);
          if (ssh) { desiredSize = { cols, rows }; sendResize(); }
        }
      }
      size.textContent = term.cols + ' × ' + term.rows;
    }
    const observer = new ResizeObserver(fitScreen);
    observer.observe(frame);

    async function drainInput() {
      if (sending) return;
      sending = true;
      try {
        while (queue.length && live() && owned() && !paused) {
          const part = queue.shift();
          await net.post(path + '/input', { data: btoa(String.fromCharCode(...part)) });
        }
      } catch (error) {
        queue.length = 0;
        if (!live()) return;
        paused = true;
        sync();
        showError(messages, error);
        const resume = UI.button({ label: '恢复输入', small: true, onClick: () => {
          UI.clear(messages); paused = false; sync(); if (owned()) term.focus();
        } });
        messages.appendChild(UI.el('div', { 'class': 'terminal-approval' }, [
          UI.el('span', { text: '输入已暂停。请核对终端输出后再继续。' }), resume
        ]));
        refreshList();
      } finally { sending = false; }
    }
    function enqueue(bytes) {
      if (!live() || !owned() || !ready || paused) return;
      for (let start = 0; start < bytes.length; start += 16384) queue.push(bytes.subarray(start, start + 16384));
      drainInput();
    }
    if (ssh && session.mode === 'web') {
      term.onData(data => enqueue(utf8.encode(data)));
      term.onBinary(data => enqueue(Uint8Array.from(data, character => character.charCodeAt(0))));
    }

    async function readOutput() {
      if (!live() || reading || document.hidden) return;
      reading = true;
      try {
        const batch = await net.fetch(path + '/output', { query: { offset, wait: ready ? 1 : 0 }, signal: controller.signal });
        if (!live()) return;
        if (ssh && (!owned() || !ready) && batch.cols && batch.rows) term.resize(batch.cols, batch.rows);
        const changed = session.state !== batch.state;
        session.state = batch.state;
        if (changed) sync();
        if (batch.data) {
          const bytes = decodeBytes(batch.data);
          await new Promise(resolve => term.write(bytes, resolve));
          if (!live()) return;
        }
        offset = batch.offset;
        UI.clear(streamMessage);
        if (!ready && !batch.more) {
          ready = true; sync(); fitScreen();
          if (firstAttach && owned() && document.activeElement === document.body &&
              !window.matchMedia('(pointer: coarse)').matches) {
            if (ssh) term.focus();
            else editor.querySelector('textarea').focus();
          }
          firstAttach = false;
        }
        size.textContent = term.cols + ' × ' + term.rows;
        if (changed) refreshList();
        endedAtTail = batch.state === 'closed' && !batch.more;
        if (!endedAtTail) timer = setTimeout(readOutput, batch.more ? 0 : 120);
      } catch (error) {
        if (!live()) return;
        ready = false;
        sync();
        UI.clear(streamMessage);
        const retry = () => { clearTimeout(timer); readOutput(); };
        streamMessage.appendChild(UI.errorBanner(error, retry));
        if (!error.status || error.status >= 500) timer = setTimeout(readOutput, 1800);
      } finally { reading = false; }
    }
    function onVisible() {
      if (!document.hidden && live() && !endedAtTail) {
        clearTimeout(timer); fitScreen(); readOutput();
      }
    }
    document.addEventListener('visibilitychange', onVisible);
    save.addEventListener('click', async () => {
      if (save.disabled || session.state !== 'closed') return;
      save.disabled = true;
      save.textContent = '正在读取…';
      const chunks = [];
      let cursor = 0;
      try {
        for (;;) {
          const batch = await net.fetch(path + '/output', { query: { offset: cursor }, signal: controller.signal });
          if (!live()) return;
          chunks.push(decodeBytes(batch.data));
          cursor = batch.offset;
          if (!batch.more) break;
          save.textContent = '已读取 ' + Math.ceil(cursor / 1024) + ' KiB';
        }
        const url = URL.createObjectURL(new Blob(chunks, { type: 'application/octet-stream' }));
        const name = session.alias + '-' + session.id.slice(0, 8) + (ssh ? '.tty' : '.txt');
        const link = UI.el('a', { href: url, download: name });
        document.body.appendChild(link); link.click(); link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (error) { if (live()) showError(messages, error); }
      finally { save.textContent = '保存完整记录'; save.disabled = false; }
    });
    end.addEventListener('click', async () => {
      if (end.disabled || !owned()) return;
      end.disabled = true;
      try {
        const choice = await UI.confirmAction({ title: '结束会话', message: '当前连接将关闭，输出仍可在历史记录中查看。', detail: session.alias, confirmLabel: '结束会话' });
        if (!choice.confirmed || !live()) return;
        await net.post(path + '/close', {});
        if (live()) { clearTimeout(timer); readOutput(); refreshList(); }
      } catch (error) { if (live()) showError(messages, error); }
      finally { end.disabled = false; }
    });
    again.addEventListener('click', () => createSession(session.alias, again, ctx, error => showError(messages, error)));
    sync();
    fitScreen();
    readOutput();
    return {
      update(next) {
        if (session.state === 'closed') next.state = 'closed';
        const changed = session.state !== next.state || session.writable !== next.writable;
        session = next;
        if (changed) { sync(); fitScreen(); }
      },
      dispose() {
        controller.abort(); clearTimeout(timer); observer.disconnect();
        document.removeEventListener('visibilitychange', onVisible);
        queue.length = 0; term.dispose();
      }
    };
  }

  function sqlEditor(detail, path, messages, live) {
    const sql = UI.textareaInput({ rows: 3, testid: 'terminal-sql', placeholder: 'SELECT …' });
    const level = UI.selectInput({ testid: 'terminal-sql-level', value: 'read', options: [
      { value: 'read', label: '只读' }, { value: 'write', label: '允许写入' }, { value: 'ddl', label: '允许 DDL' }
    ] });
    level.setAttribute('aria-label', '本次 SQL 权限');
    const run = UI.button({ label: '执行 SQL', variant: 'primary', disabled: true, testid: 'terminal-run' });
    const editor = UI.el('div', { 'class': 'terminal-editor' }, [UI.field('SQL 语句', sql),
      UI.el('div', { 'class': 'terminal-editor-actions' }, [UI.el('span', { 'class': 'field-help', text: '每次一条语句 · Ctrl / ⌘ + Enter 执行' }), level, run])]);
    detail.appendChild(editor);
    async function execute() {
      if (!live() || editor.hidden || run.disabled || !sql.value.trim()) return;
      run.disabled = true; level.disabled = true; sql.readOnly = true; run.textContent = '执行中…';
      UI.clear(messages);
      try {
        await net.post(path + '/query', { sql: sql.value, write: level.value !== 'read', unsafe: level.value === 'ddl' });
        level.value = 'read';
      } catch (error) { if (live()) showError(messages, error); }
      finally { run.disabled = !sql.value.trim(); level.disabled = false; sql.readOnly = false; run.textContent = '执行 SQL'; }
    }
    run.addEventListener('click', execute);
    sql.addEventListener('input', () => { if (!sql.readOnly) run.disabled = !sql.value.trim(); });
    sql.addEventListener('keydown', event => {
      if (event.key === 'Enter' && (event.metaKey || event.ctrlKey) && !event.isComposing) {
        event.preventDefault(); if (!event.repeat) execute();
      }
    });
    return editor;
  }

  BC.terminals = { openFromRow };
  BC.pages.terminals = terminalPage;
})();
