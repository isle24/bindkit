/* bindconsole — SSH / SQL sessions. History and live output share a byte cursor. */
(function () {
  'use strict';

  const BC = window.BC;
  const UI = BC.ui;
  const net = BC.net;
  const base = '/api/terminals';
  const opening = new Set();
  const stateLabels = { open: '进行中', pending: '准备中', closed: '已结束' };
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
        UI.el('strong', { text: error.message }), UI.el('div', { text: '可在审批中心核对这条请求和处理状态。' }), detail
      ]));
    } else container.appendChild(UI.errorBanner(error));
  }

  async function createSession(alias, button, ctx, onError) {
    if (!alias || button.disabled || opening.has(alias)) return;
    opening.add(alias);
    const label = button.textContent;
    button.disabled = true;
    button.textContent = '连接中…';
    let id;
    try {
      id = (await net.post(base, { alias })).id;
    } catch (error) {
      if (error.code === 'APPROVAL_REQUIRED' && error.session_id && error.request_id) id = error.session_id;
      else {
        if (BC.app.isCurrent(ctx.epoch)) onError(error);
        return;
      }
    } finally {
      opening.delete(alias);
      button.disabled = false;
      button.textContent = label;
    }
    if (BC.app.isCurrent(ctx.epoch)) {
      const hash = sessionLink(id);
      if (hash === location.hash) BC.app.reload();
      else BC.app.navigate(hash);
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
          else attached = attachTerminal(detail, selected, ssh, refresh);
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
    BC.app.registerSilentRefresher(() => Promise.all([refresh(), attached && attached.refreshApprovals()]));
    loadAliases();
    return refresh();
  }

  function terminalApprovals(path, getSession, ssh, live, refreshSession, setSqlResuming, chooseControl) {
    const list = UI.el('div', { 'class': 'approval-list' });
    const panel = UI.el('div', { 'class': 'terminal-review-panel', hidden: true }, [
      UI.el('div', { 'class': 'terminal-review-heading' }, [UI.el('h3', { text: '会话审批' }), approvalLink()]), list
    ]);
    const feedback = UI.el('div', { 'class': 'terminal-decision', role: 'status' });
    const el = UI.el('section', { 'aria-label': '会话审批' }, [panel, feedback]);
    const uncertain = new Set();
    let records = [], snapshot = null, generation = 0, deciding = false;

    function canResume(approval) {
      const session = getSession();
      if (approval.raw.can_resume !== true || session.state === 'closed') return false;
      if (session.mode === 'agent') return session.control_state === 'mine' && session.control_expires_at > Date.now() / 1000 && approval.requester === 'web';
      return session.mode === 'web' && (ssh ? session.state === 'pending' && approval.action === 'terminal_open' :
          session.writable === true && session.state === 'open' && !!approval.scope &&
          typeof approval.scope.write === 'boolean' && typeof approval.scope.unsafe === 'boolean');
    }
    function authorHint(approval) {
      if (getSession().mode === 'agent' && approval.requester === 'web') return '请由发起操作的网页登录在接管期间执行。';
      if (getSession().mode === 'agent') return '仍在等待的原调用会继续。若调用已退出，请由原 Agent 重试相同操作。';
      return ssh ? '请由发起人在原网页登录中连接已批准的终端。' : '请由发起人在原终端按原权限重新提交原 SQL。';
    }
    const expired = approval => Date.parse(approval.expiresAt) <= Date.now();

    async function decide(approval, action, resume = false, minutes = 0) {
      if (!live() || deciding || !records.includes(approval) || uncertain.has(approval.id)) return;
      if (expired(approval)) {
        UI.clear(feedback);
        feedback.appendChild(UI.el('p', { text: '审批单 ' + approval.id + ' 已到期。' }));
        await refresh(); return;
      }
      if (getSession().state === 'closed') { await refresh(); return; }
      if ((resume || action === 'open' || action === 'resume') && !canResume(approval)) { await refresh(); return; }
      deciding = true;
      generation++;
      const locksEditor = (resume || action === 'resume') && (!ssh || getSession().mode === 'agent');
      if (locksEditor) setSqlResuming(true);
      list.querySelectorAll('button').forEach(btn => { btn.disabled = true; });
      UI.clear(feedback);
      feedback.appendChild(UI.el('p', { text: '正在处理审批单 ' + approval.id + '…' }));
      const grantRoot = action === 'grant-root';
      const takeAgentInput = !grantRoot && minutes > 0 && !resume && approval.requester === 'ai';
      let heldBeforeApproval = false;
      try {
        if (action === 'revoke') {
          await net.post(path + '/approvals/' + encodeURIComponent(approval.id) + '/revoke', {});
          UI.clear(feedback);
          feedback.appendChild(UI.el('p', {text: '已撤销 Agent root。请核对执行中的命令结果。'}));
          return;
        }
        if (takeAgentInput) {
          try {
            await net.post(path + '/control', {action: 'take', minutes, approval_mode: 'manual'});
            heldBeforeApproval = true;
          } catch (error) {
            if (live()) {
              UI.clear(feedback);
              feedback.appendChild(UI.errorBanner({message: '接管未确认，本次审批决定尚未提交。' + error.message}));
            }
            return;
          }
          if (!live()) return;
        }
        const body = grantRoot ? {resume: false, agent_root_minutes: minutes} : (action === 'approve' ? {resume} : {});
        const response = action === 'open'
          ? await net.post(path + '/open', { request_id: approval.id })
          : await net.post(path + '/approvals/' + encodeURIComponent(approval.id) + '/' + (grantRoot ? 'approve' : action), body);
        if (!live()) return;
        const record = response && response.approval;
        if (!record || record.id !== approval.id || typeof response.resumed !== 'boolean' || (['open','resume'].includes(action) && !response.resumed) ||
            (action === 'reject' ? record.status !== 'denied' : !['approved', 'consumed'].includes(record.status))) {
          throw new Error('没有收到这张审批单的处理结果。');
        }
        let message = '已拒绝。';
        if (action !== 'reject') {
          message = '已批准。' + (response.resumed ? (approval.action === 'terminal_open' ? '原 SSH 终端已连接。' :
            (ssh ? '原命令已执行，请查看终端输出。' : '原 SQL 已执行，请查看终端输出。')) : authorHint(approval));
        }
        if (grantRoot) {
          message = '已授权 Agent 使用 root ' + minutes + ' 分钟。' + authorHint(approval);
        } else if (heldBeforeApproval) {
          message = '已批准一次，并开启 ' + minutes + ' 分钟手动免审。交还后，仍在等待的原调用会继续。已退出的调用需由原 Agent 重试。';
        } else if (minutes && response.resumed) {
          try {
            await net.post(path + '/control', {action:'take', minutes, approval_mode:'manual'});
            message += '已开启 ' + minutes + ' 分钟手动免审。';
          } catch (error) { message += '限时授权未确认，请核对当前控制状态。' + (error.message || ''); }
          if (!live()) return;
        }
        UI.clear(feedback);
        feedback.appendChild(UI.el('p', { text: '审批单 ' + approval.id + ' ' + message }));
      } catch (error) {
        if (!live()) return;
        const unknown = !error.status || error.status >= 500 || error.code === 'EXECUTION_STATE_UNKNOWN';
        if (unknown) uncertain.add(approval.id);
        const prefix = (heldBeforeApproval ? '限时接管已生效。' : '') + (error.approval_status === 'approved' ? '已批准。' : '');
        const outcome = unknown ? (prefix ? '原操作结果未确认。' : '处理结果未确认。') : '操作未完成。';
        UI.clear(feedback);
        feedback.appendChild(UI.errorBanner({ code: error.code, message: '审批单 ' + approval.id + ' ' + prefix + outcome + error.message,
          hint: unknown ? '请先核对终端输出与审批记录，避免重复提交。' : error.hint }));
        feedback.appendChild(approvalLink());
      } finally {
        deciding = false;
        if (live()) {
          if (locksEditor) setSqlResuming(false);
          records = []; snapshot = null;
          await Promise.all([refresh(), refreshSession()]);
        }
      }
    }

    function render(approval) {
      if (approval.raw.agent_root_minutes) {
        const active = approval.status === 'consumed';
        list.appendChild(UI.el('div', {class: 'approval-actions'}, [
          UI.el('strong', {text: 'Agent root ' + (active ? '使用中' : '已授权，等待连接') + ' · 截止 ' +
              new Date(approval.expiresAt).toLocaleTimeString()}),
          UI.button({label: '撤销 Agent root', variant: 'danger', small: true,
            testid: 'revoke-root-' + approval.id, onClick: () => decide(approval, 'revoke')})
        ]));
        return;
      }
      const card = BC.approvals.card(approval, getSession().id);
      const actions = UI.el('div', { 'class': 'approval-actions' });
      const resume = canResume(approval);
      const approved = approval.status === 'approved';
      const complete = BC.approvals.canApprove(approval, true);
      let hint = '';
      if (!uncertain.has(approval.id)) {
        if (complete && approval.action !== 'agent_root') {
          const opening = approval.action === 'terminal_open';
          const label = approved ? (opening ? '连接已批准的原终端' : '执行已批准的原操作') : (resume ? (opening ? '批准并连接' : '批准并执行') : '批准一次');
          actions.appendChild(UI.button({ label, variant: 'primary', small: true, testid: 'terminal-approve-' + approval.id,
            onClick: () => decide(approval, approved ? (opening ? 'open' : 'resume') : 'approve', !approved && resume) }));
          if (!approved && ['available', 'mine'].includes(getSession().control_state) && getSession().control_mode !== 'manual') {
            if (resume) {
              actions.appendChild(UI.button({ label: '批准并限时手动免审…', small: true, onClick: () =>
                chooseControl(true, minutes => decide(approval, 'approve', true, minutes)) }));
            } else if (getSession().mode === 'agent' && approval.requester === 'ai') {
              actions.appendChild(UI.button({ label: '限时接管并批准一次…', small: true, onClick: () =>
                chooseControl(true, minutes => decide(approval, 'approve', false, minutes),
                  '先接管输入，再批准这条 Agent 申请一次。交还后仍在等待的原调用会继续。') }));
            }
          }
          if (!resume) hint = authorHint(approval);
          else if (!ssh) hint = '按申请时的权限执行原 SQL。';
        } else if (!approval.scope && !['terminal_open', 'sudo_batch'].includes(approval.action)) hint = '授权目标不完整，请核对审批记录。';
        if (complete && !approved && approval.raw.can_grant_agent_root && getSession().mode === 'agent') {
          actions.appendChild(BC.approvals.agentRootButton(approval, minutes => decide(approval, 'grant-root', false, minutes)));
        }
        if (!approved) actions.appendChild(UI.button({ label: '拒绝', variant: 'danger', small: true,
          testid: 'terminal-reject-' + approval.id, onClick: () => decide(approval, 'reject') }));
      } else hint = '处理结果未确认，请核对终端输出与审批记录。';
      if (hint) actions.appendChild(UI.el('span', { 'class': 'field-help', text: hint }));
      card.appendChild(actions);
      list.appendChild(card);
    }

    async function refresh() {
      const version = ++generation;
      if (getSession().state === 'closed') {
        records = []; snapshot = null; panel.hidden = true; UI.clear(list);
        return records;
      }
      if (!live() || deciding) return records;
      try {
        const data = await net.get(path + '/approvals');
        if (!live() || version !== generation) return records;
        const next = data.approvals.map(BC.approvals.normalize).filter(approval => !expired(approval) &&
          (approval.status === 'pending' || approval.raw.agent_root_minutes || (approval.status === 'approved' && canResume(approval))));
        const signature = JSON.stringify([next.map(approval => approval.raw), getSession().state,
          getSession().writable, getSession().control_state, getSession().control_mode]);
        if (signature !== snapshot) {
          records = next; snapshot = signature; panel.hidden = !records.length;
          UI.clear(list); records.forEach(render);
        }
      } catch (error) {
        if (!live() || version !== generation) return records;
        records = []; snapshot = null; panel.hidden = false; UI.clear(list);
        list.appendChild(UI.errorBanner(error, refresh));
      }
      return records;
    }
    return { el, refresh };
  }

  function attachTerminal(detail, initial, ssh, refreshList) {
    let session = initial;
    const path = base + '/' + encodeURIComponent(session.id);
    const controller = new AbortController();
    const live = () => !controller.signal.aborted;
    const owned = () => session.mode === 'web' && session.writable === true && session.state === 'open';
    const state = UI.el('span', { 'class': 'terminal-state' });
    const access = UI.el('span');
    const end = UI.button({ label: '结束会话', small: true, testid: 'terminal-close' });
    const save = UI.button({ label: '保存完整记录', small: true, testid: 'terminal-download' });
    const control = UI.button({ label: '接管输入', small: true, testid: 'terminal-control' });
    const approvals = terminalApprovals(path, () => session, ssh, live, refreshList,
      busy => { if (editor) editor.setResuming(busy); }, chooseControl);
    const messages = UI.el('div', { role: 'status' });
    const streamMessage = UI.el('div', { role: 'status' });
    const host = UI.el('div', { 'class': 'terminal-emulator' });
    const frame = UI.el('div', { 'class': 'terminal-frame', 'data-testid': 'terminal-screen' }, [host]);
    const size = UI.el('span', { 'class': 'terminal-size' });
    const help = UI.el('span');
    const header = UI.el('div', { 'class': 'terminal-heading' }, [
      UI.el('div', {}, [UI.el('h2', { 'class': 'terminal-title', text: session.alias }),
        UI.el('div', { 'class': 'terminal-info' }, [state, access, UI.el('time', { text: createdTime(session) })])]),
      UI.el('div', { 'class': 'terminal-tools' }, [control, save, end])
    ]);
    UI.clear(detail);
    detail.append(header, approvals.el, messages, streamMessage);
    const agentSession = session.mode === 'agent';
    const editor = ssh && !agentSession ? null : commandEditor(detail, path + (agentSession ? '/operator' : '/query'),
      messages, live, approvals.refresh, ssh);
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
    let changingControl = false;

    function chooseControl(grantOnly, submit, explanation) {
      if (!live() || changingControl) return;
      const minutes = UI.textInput({ type: 'number', min: 1, max: 60, step: 1, value: '15', testid: 'control-minutes' });
      const mode = UI.selectInput({ value: grantOnly ? 'manual' : 'policy', testid: 'control-approval-mode', options: [
        {value:'policy', label:'按当前策略审批'}, {value:'manual', label:'限时手动免审'}] });
      const error = UI.el('div', {role:'status'});
      const fields = [UI.field('时长（分钟）', minutes)];
      if (!grantOnly) fields.push(UI.field('手动操作权限', mode));
      if (explanation) fields.push(UI.el('p', {class:'field-help', text:explanation}));
      fields.push(UI.el('p', {class:'field-help', text: '手动免审仅对你在这个连接输入的操作生效。' +
        (agentSession ? '接管期间，Agent 暂停提交。' : (ssh ? '到期或提前结束授权会关闭该 SSH 连接。' : '到期后恢复逐条审批。'))}), error);
      const confirm = UI.button({ label: grantOnly ? '确认限时授权' : '确认接管', variant:'primary', testid:'control-confirm' });
      const cancel = UI.button({label:'取消'});
      const modal = UI.openModal({title:grantOnly ? '限时手动免审' : '接管当前会话', subtitle:session.alias, narrow:true,
        body:fields, footer:[cancel, confirm]});
      cancel.addEventListener('click', modal.close);
      BC.app.registerCleanup(modal.close);
      confirm.addEventListener('click', async () => {
        const duration = Number(minutes.value);
        if (!Number.isInteger(duration) || duration < 1 || duration > 60) { error.textContent = '请输入 1 至 60 的整数分钟。'; return; }
        if (confirm.disabled || !live()) return;
        confirm.disabled = true; modal.close();
        await submit(duration, grantOnly ? 'manual' : mode.value);
      });
    }

    async function updateControl(body) {
      if (!live() || changingControl) return;
      changingControl = true; control.disabled = true; UI.clear(messages);
      try { await net.post(path + '/control', body); }
      catch (error) { if (live()) showError(messages, error); }
      finally {
        changingControl = false;
        if (live()) { await refreshList(); sync(); }
      }
    }
    control.addEventListener('click', () => {
      if (!live() || control.disabled || control.hidden) return;
      if (session.control_state === 'mine') return updateControl({action:'release'});
      if (session.control_state === 'available') chooseControl(!agentSession,
        (minutes, approval_mode) => updateControl({action:'take', minutes, approval_mode}));
    });

    function sync() {
      const canType = ssh && owned() && ready && !paused;
      term.options.disableStdin = !canType;
      term.options.cursorBlink = canType;
      state.className = 'terminal-state state-' + session.state;
      state.textContent = stateLabels[session.state];
      const held = session.control_state === 'mine' && session.control_expires_at > Date.now() / 1000 && session.state !== 'closed';
      access.textContent = agentSession ? 'Agent · 旁观中' : (owned() || session.state === 'pending' ? '手动会话' : '手动 · 只读');
      if (held) access.textContent = (session.control_mode === 'manual' ? '手动免审至 ' : '已接管至 ') + new Date(session.control_expires_at * 1000).toLocaleTimeString();
      if (session.control_state === 'other') access.textContent = '其他登录正在操作';
      control.hidden = !['available','mine'].includes(session.control_state) || session.state === 'closed' || (!agentSession && !owned());
      control.disabled = changingControl || (session.control_state === 'mine' && !held);
      control.textContent = held ? (agentSession ? '交还给 Agent' : '结束限时授权') : (agentSession ? '接管输入' : '限时手动免审');
      end.hidden = !owned();
      save.hidden = session.state !== 'closed';
      if (session.state === 'closed') approvals.refresh();
      help.textContent = session.state === 'closed' ? '历史记录' : (session.state === 'pending' ? '会话尚未就绪' :
        (canType ? '可输入命令 · Ctrl+C 中断' : (owned() && ssh && !ready ? '正在同步终端…' : '可选择并复制输出')));
      host.classList.toggle('terminal-fixed-grid', ssh && !owned());
      if (editor) editor.el.hidden = !owned() && !(agentSession && held);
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
            else editor.focus();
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
    approvals.refresh();
    sync();
    fitScreen();
    readOutput();
    return {
      refreshApprovals: approvals.refresh,
      update(next) {
        if (session.state === 'closed') next.state = 'closed';
        const changed = session.state !== next.state || session.writable !== next.writable || session.control_state !== next.control_state ||
          session.control_mode !== next.control_mode || session.control_expires_at !== next.control_expires_at;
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

  function commandEditor(detail, endpoint, messages, live, refreshApprovals, ssh) {
    const sql = UI.textareaInput({ rows: ssh ? 2 : 3, testid: ssh ? 'terminal-command' : 'terminal-sql', placeholder: ssh ? '输入命令' : 'SELECT …' });
    const level = ssh ? null : UI.selectInput({ testid: 'terminal-sql-level', value: 'read', options: [
      { value: 'read', label: '只读' }, { value: 'write', label: '允许写入' }, { value: 'ddl', label: '允许 DDL' }
    ] });
    if (level) level.setAttribute('aria-label', '本次 SQL 权限');
    const label = ssh ? '执行命令' : '执行 SQL';
    const run = UI.button({ label, variant: 'primary', disabled: true, testid: 'terminal-run' });
    const editor = UI.el('div', { 'class': 'terminal-editor' }, [UI.field(ssh ? 'SSH 命令' : 'SQL 语句', sql),
      UI.el('div', { 'class': 'terminal-editor-actions' }, [UI.el('span', { 'class': 'field-help', text: (ssh ? '整条命令提交' : '每次一条语句') + ' · Ctrl / ⌘ + Enter 执行' }), level, run])]);
    detail.appendChild(editor);
    let resuming = false;
    function syncRun() {
      run.disabled = sql.readOnly || resuming || !sql.value.trim();
      run.textContent = resuming ? '原操作执行中…' : (sql.readOnly ? '执行中…' : label);
    }
    async function execute() {
      if (!live() || editor.hidden || run.disabled || !sql.value.trim()) return;
      sql.readOnly = true; if (level) level.disabled = true; syncRun();
      UI.clear(messages);
      try {
        await net.post(endpoint, ssh ? {command:sql.value} : { sql: sql.value, write: level.value !== 'read', unsafe: level.value === 'ddl' });
        if (level) level.value = 'read';
      } catch (error) {
        if (!live()) return;
        if (error.code === 'APPROVAL_REQUIRED' && error.request_id) {
          const records = await refreshApprovals();
          if (!live() || records.some(approval => approval.id === error.request_id)) return;
        }
        showError(messages, error);
      }
      finally { if (level) level.disabled = false; sql.readOnly = false; syncRun(); }
    }
    run.addEventListener('click', execute);
    sql.addEventListener('input', syncRun);
    sql.addEventListener('keydown', event => {
      if (event.key === 'Enter' && (event.metaKey || event.ctrlKey) && !event.isComposing) {
        event.preventDefault(); if (!event.repeat) execute();
      }
    });
    return { el: editor, focus: () => sql.focus(), setResuming(active) { resuming = active; syncRun(); } };
  }

  BC.terminals = { openFromRow };
  BC.pages.terminals = terminalPage;
})();
