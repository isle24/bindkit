"""Synthetic frontend interaction checks; no browser, service or credential access."""
import pathlib
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


FRONTEND_HARNESS = r'''
const assert = require('assert');
const fs = require('fs');
class N {
  constructor(tag, attrs={}, children=[]) { this.tag=tag; this.attrs=attrs; this.children=[]; this.events={}; this.value=attrs.value||''; this.checked=!!attrs.checked; this.disabled=!!attrs.disabled; this.hidden=!!attrs.hidden; this.textContent=attrs.text||''; this.id=attrs.id||''; this.append(...children); }
  append(...items) { items.filter(Boolean).forEach(x=>{ this.children.push(x); x.parentNode=this; }); }
  appendChild(x) { this.append(x); return x; }
  addEventListener(k,fn) { this.events[k]=fn; }
  setAttribute(k,v) { this.attrs[k]=v; }
  querySelector() { return null; }
  focus() {}
  removeChild(x) { this.children=this.children.filter(v=>v!==x); }
}
let nodes=[], requests=[], modals=[], cleanups=[], refresh, handler;
const make=(tag,a={},c=[])=>{const n=new N(tag,a,c);nodes.push(n);return n;};
const UI={el:make,clear:n=>n.children=[],textInput:o=>make('input',o),textareaInput:o=>make('textarea',o),
 selectInput:o=>make('select',o),field:(label,control)=>make('field',{text:label},[control]),
 button:o=>{let n=make('button',{...o,text:o.label});if(o.onClick)n.events.click=o.onClick;return n;},
 btnLink:(label,o={})=>make('button',{...o,text:label}),checkboxInput:(label,o={})=>{let input=make('input',{...o,type:'checkbox'});return{input,wrap:make('label',{text:label},[input])};},
 pageHeader:o=>({el:make('header',{},o.actions||[]),setCount:()=>{}}),
 dataTable:(cols,rows)=>{let el=make('table');rows.forEach(r=>cols.forEach(c=>el.append(c.render(r))));return{el};},
 openFormModal:o=>{modals.push(o);return{modal:{isClosed:()=>false},close:()=>{},setError:()=>{}};},
 openModal:o=>{modals.push(o);let closed=false;return{body:make('div',{},o.body||[]),footer:make('div',{},o.footer||[]),close:()=>{closed=true;if(o.onClose)o.onClose();},isClosed:()=>closed};},
 formError:()=>({el:make('error'),hide:()=>{},show:()=>{}}),
 loadingBlock:()=>make('loading'),emptyBlock:o=>make('empty',o),errorBlock:e=>make('error',{text:e.message}),
 badge:t=>make('badge',{text:t}),chip:t=>make('chip',{text:t}),flag:()=>make('flag'),
 fmtDateTime:v=>v,truncate:v=>v,successToast:()=>{},toast:()=>{},errorToast:()=>{}};
const net={};['get','post','put','del'].forEach(method=>net[method]=(url,body)=>{requests.push({method,url,body:body===undefined?undefined:JSON.parse(JSON.stringify(body))});return Promise.resolve().then(()=>handler(method,url,body));});
let tool='ssh';
global.window={BC:{ui:UI,net,app:{state:{tool:'ssh',resource:'servers'},isCurrent:()=>true,ensurePolicy:()=>Promise.resolve(),policyEntry:()=>({}),policyDefaults:()=>({}),registerSilentRefresher:fn=>refresh=fn,registerCleanup:fn=>cleanups.push(fn)}}};
global.document={createTextNode:t=>make('text',{text:t})};
const BC=window.BC;
eval(fs.readFileSync('bindconsole/web/pages.js','utf8'));
const flush=async()=>{for(let i=0;i<15;i++)await Promise.resolve();};
const find=id=>nodes.filter(n=>n.attrs.testid===id||n.attrs['data-testid']===id).at(-1);
const click=async n=>{assert(n,'missing control');await n.events.click({preventDefault(){}});await flush();};
const change=async(n,value)=>{n.value=value;await n.events.change({preventDefault(){}});await flush();};
'''


TERMINAL_HARNESS = FRONTEND_HARNESS + r'''
Object.defineProperty(N.prototype, 'classList', {get: () => ({add(){}, toggle(){}})});
UI.errorBanner = error => make('error', {text: [error.message, error.hint].filter(Boolean).join(' ')});
let onVisible;
document.hidden = false;
document.addEventListener = (name, fn) => {if (name === 'visibilitychange') onVisible = fn;};
document.removeEventListener = () => {};
global.location = {hash: '#/terminals?session=fixture'};
window.matchMedia = () => ({matches: true});
global.ResizeObserver = class {observe() {} disconnect() {}};
const timers = new Map(); let sequence = 0;
global.setTimeout = (fn, milliseconds) => {
  const id = ++sequence;
  if (!milliseconds) queueMicrotask(fn); else timers.set(id, fn);
  return id;
};
global.clearTimeout = id => timers.delete(id);
window.FitAddon = {FitAddon: class {proposeDimensions() {return {cols: 100, rows: 30};}}};
let tty;
window.Terminal = class {
  constructor(options) {
    tty = this; this.options = options; this.cols = options.cols; this.rows = options.rows;
    this.rendered = []; this.textarea = make('textarea'); this.parser = {registerOscHandler() {}};
  }
  open() {} loadAddon() {} focus() {} dispose() {this.disposed = true;}
  resize(cols,rows) {this.cols = cols; this.rows = rows;}
  onData(fn) {this.send = fn;}
  onBinary(fn) {this.binary = fn;}
  write(bytes, done) {
    this.rendered.push(Buffer.from(bytes));
    if (this.send) this.send('automatic reply during history replay');
    done();
  }
};
eval(fs.readFileSync('bindconsole/web/terminals.js', 'utf8'));
'''


TERMINAL_APPROVAL_HARNESS = TERMINAL_HARNESS + r'''
const view = make('view'), base = '/api/terminals', path = base + '/fixture';
const session = {id:'fixture', alias:'demo', mode:'web', state:'pending', writable:false, created_at:1800000000};
const item = {id:'review-1', tool:'ssh', alias:'demo', requester:'web', status:'pending',
  expires_at:new Date(Date.now()+600000).toISOString(), can_resume:true, action:'terminal_open',
  target:JSON.stringify({version:2, connection:{user:'operator',host:'fixture.invalid',port:2222},
    target_user:'operator',session:session.id})};
let items = [], list = () => ({approvals:items}), post = () => ({}), transcript = '';
function descendants(node) {return [node, ...node.children.flatMap(descendants)];}
const visible = () => descendants(view).filter(node => {
  for (let el=node; el; el=el.parentNode) if (el.hidden) return false;
  return true;
});
const button = label => visible().find(node => node.tag==='button' && node.textContent===label);
const hasText = text => visible().some(node => node.textContent.includes(text));
N.prototype.querySelectorAll = function(tag) {return descendants(this).filter(node => node.tag===tag);};
UI.countdown = iso => ({state:Date.parse(iso)<=Date.now()?'expired':'normal'});
BC.app.navigate = hash => {location.hash=hash;};
BC.app.refreshStatus = async () => {};
async function mount(tool='ssh') {
  BC.app.state.tool=tool; BC.app.state.resource=tool==='ssh'?'servers':'databases';
  handler = (method, url, body) => {
    if (method==='post') return post(url,body);
    if (url===base) return {sessions:[{...session}]};
    if (url===path+'/approvals') return list();
    return {[BC.app.state.resource]:[{alias:'demo',usable:true}]};
  };
  net.fetch = async (url, options) => {
    assert.equal(url,path+'/output');
    return {state:session.state, data:options.query.offset?'':Buffer.from(transcript).toString('base64'),
      more:false, offset:Buffer.byteLength(transcript), cols:80, rows:24};
  };
  await BC.pages.terminals(view,{epoch:1}); await flush();
}
const mutations = () => requests.filter(r => r.method==='post' && !r.url.endsWith('/resize'));
'''


@unittest.skipUnless(shutil.which('node'), 'Node is required for frontend checks')
class AdminFrontendTests(unittest.TestCase):
    def test_logout_only_clears_the_session_after_success_or_unauthorized(self):
        script = FRONTEND_HARNESS + r'''
const originalRoute = '#/terminals?session=fixture';
global.location = window.location = {pathname:'/db/', hash:originalRoute};
window.addEventListener = document.addEventListener = () => {};
document.readyState = 'loading';
eval(fs.readFileSync('bindconsole/web/api.js', 'utf8'));
eval(fs.readFileSync('bindconsole/web/app.js', 'utf8'));
let status, unauthorized = 0;
const calls = [], notices = [];
BC.net.setUnauthorizedHandler(() => {unauthorized++;});
UI.toast = (message, options) => notices.push({message, tone:options.tone});
UI.errorToast = error => notices.push({message:error.message, tone:'error'});
global.fetch = async (url, options) => {
  calls.push([url, options.method]);
  if (status === 0) throw new TypeError('fixture offline');
  return {ok:status === 200, status, headers:{get:() => 'application/json'},
    json:async () => status === 200 ? {ok:true, data:{authenticated:false, revoked:true}}
      : {ok:false, error:{code:'HTTP_' + status}}};
};
(async () => {
  const state = BC.app.state, policy = {defaults:{}};
  for (status of [0, 500, 200, 401]) {
    Object.assign(state, {authed:true, pendingCount:2, policy, policyLoaded:true});
    location.hash = originalRoute; BC.net.csrf = 'fixture'; notices.length = 0;
    await BC.app.logout(); await flush();
    assert.equal(notices.length, 1);
    if (status === 0 || status === 500) {
      assert.equal(state.authed, true);
      assert.equal(location.hash, originalRoute);
      assert.equal(state.pendingCount, 2); assert.equal(state.policy, policy);
      assert.equal(state.policyLoaded, true); assert.equal(BC.net.csrf, 'fixture');
      assert.equal(notices[0].tone, 'error'); assert.match(notices[0].message, /重试/);
    } else {
      assert.equal(state.authed, false);
      assert.equal(location.hash, '#/login');
      assert.equal(state.pendingCount, 0); assert.equal(state.policy, null);
      assert.equal(state.policyLoaded, false); assert.equal(BC.net.csrf, '');
      assert.equal(notices[0].message, '已退出登录');
    }
  }
  assert.equal(unauthorized, 0, 'logout should handle the already-expired case once');
  assert.deepEqual(calls, Array(4).fill(['/db/api/logout','POST']));
})().catch(error => {console.error(error); process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_api_keeps_requests_csrf_refresh_and_terminal_output_on_the_page_mount(self):
        script = r'''
const assert = require('assert');
const fs = require('fs');
const source = fs.readFileSync('bindconsole/web/api.js', 'utf8');
global.document = {cookie: ''};
(async () => {
  for (const mount of ['/ssh', '/db', '']) {
    global.window = {location: {pathname: mount + '/'}};
    eval(source);
    const calls = [];
    global.fetch = async (url, options) => {
      calls.push([options.method, url]);
      const retry = calls.length === 1;
      return {ok: !retry, status: retry ? 403 : 200, headers: {get: () => 'application/json'},
        json: async () => retry ? {ok:false, error:{code:'CSRF_INVALID'}} : {ok:true, data:{}}};
    };
    const api = window.BC.net;
    await api.post('/api/terminals', {alias:'fixture'});
    await api.fetch('/api/terminals/session/output', {query:{offset:0, wait:1}});
    assert.deepStrictEqual(calls, [
      ['POST', mount + '/api/terminals'], ['GET', mount + '/api/status'],
      ['POST', mount + '/api/terminals'], ['GET', mount + '/api/terminals/session/output?offset=0&wait=1']
    ]);
  }
})().catch(error => {console.error(error); process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_terminal_deep_link_survives_setup_and_login_and_both_tools_are_visible(self):
        script = FRONTEND_HARNESS + r'''
const deepLink = '#/terminals?session=agent-history';
const root = make('app');
const events = {};
global.location = window.location = {pathname:'/db/', hostname:'localhost', hash:deepLink,
  replace(hash) {this.hash=hash; queueMicrotask(events.hashchange);}};
window.addEventListener = (name, fn) => {events[name]=fn;};
document.readyState = 'loading';
document.documentElement = make('html');
document.getElementById = () => root;
document.querySelectorAll = () => [];
document.addEventListener = () => {};
global.setInterval = () => 1;
net.syncCsrf = () => {};
net.setUnauthorizedHandler = () => {};
window.__BINDCONSOLE_TOOL__ = 'db';
let status = {tool:'db', tools:['ssh','db'], setup_required:true, authenticated:false};
handler = (method, path) => {
  if (path === '/api/setup') status.setup_required = false;
  if (path === '/api/login') status.authenticated = true;
  return status;
};
let selected;
BC.pages.terminals = () => {selected = new URLSearchParams(location.hash.split('?')[1]).get('session');};
eval(fs.readFileSync('bindconsole/web/app.js', 'utf8'));
(async () => {
  await BC.app.boot(); await flush();
  assert(find('setup-submit'));
  find('setup-password').value = find('setup-confirm').value = 'fixture-only';
  nodes.filter(n => n.tag === 'form').at(-1).events.submit({preventDefault(){}});
  await flush();
  assert(find('login-submit'));
  find('login-password').value = 'fixture-only';
  nodes.filter(n => n.tag === 'form').at(-1).events.submit({preventDefault(){}});
  await flush();
  assert.strictEqual(selected, 'agent-history');
  const links = nodes.filter(n => n.tag === 'a' && n.attrs.class.includes('nav-link'));
  for (const [label, href] of [
    ['服务器','/ssh/#/servers'], ['SSH 终端','/ssh/#/terminals'],
    ['数据库','/db/#/databases'], ['SQL 终端','/db/#/terminals']
  ]) assert(links.some(link => link.textContent === label && link.attrs.href === href), label);
  assert.deepStrictEqual(links.filter(n => n.attrs['aria-current'] === 'page').map(n => n.textContent), ['SQL 终端']);
  nodes = [];
  delete status.tools;
  await BC.app.refreshStatus(); BC.app.render();
  assert(!nodes.some(n => n.tag === 'a' && n.textContent === 'SSH 终端'));
  assert(nodes.some(n => n.tag === 'a' && n.textContent === 'SQL 终端' && n.attrs.href === '#/terminals'));
})().catch(error => {console.error(error); process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_human_terminal_and_batch_approvals_show_the_complete_scope(self):
        script = FRONTEND_HARNESS + r'''
N.prototype.querySelectorAll = () => [];
N.prototype.classList = {toggle(){}};
const commands = ['printf "%s" "<literal>"', 'printf start\nprintf end', 'printf ' + 'x'.repeat(700)];
const bindings = {version:2,managed:true,target_user:'root',target_uid:0,session:'session-fixture',
  connection:{host:'fixture.invalid',user:'operator',port:2222,revision:5}};
const items = [
  {id:'batch', action:'sudo_batch', target:JSON.stringify({...bindings,commands})},
  {id:'shell', action:'terminal_open', target:JSON.stringify({...bindings,target_user:'operator',target_uid:null})},
  {id:'login', action:'agent_root', requester:'ai', can_grant_agent_root:true, target:JSON.stringify({...bindings,command:'sudo -i'})},
  {id:'broken', action:'sudo_batch', target:'invalid target'},
  {id:'detached', action:'sudo_batch', target:JSON.stringify({...bindings,session:undefined,commands:['pwd']})},
  {id:'ordinary', action:'sudo', requester:'ai', target:'original command'},
  {id:'waiting', action:'sudo', requester:'ai', human_only:true, target:'waiting command'}
].map(item=>({...item,alias:'demo',tool:'ssh',status:'pending'}));
(async () => {
  handler = () => ({approvals:items});
  BC.pages.approvals(make('view'),{epoch:1}); await flush();
  assert.deepEqual(nodes.filter(n=>n.tag==='pre').map(n=>n.textContent),[...commands,'pwd','original command','waiting command']);
  assert(find('agent-root-login') && !find('approve-once-login') && !find('approve-ttl-login'));
  assert(!find('agent-root-shell') && !find('agent-root-ordinary'));
  BC.approvals.card(BC.approvals.normalize({...items[0],status:'consumed',decided_by:'ai'}));
  assert(nodes.some(n=>n.textContent.includes('AI 自动批准')));
  assert(!find('approve-once-broken') && find('reject-broken'));
  assert(find('approve-once-ordinary') && find('approve-ttl-ordinary') && find('approve-consumes-ordinary'));
  assert(find('reject-waiting'));
  assert(nodes.some(n=>n.textContent.includes('root') && n.textContent.includes('UID 0')));
  assert(nodes.some(n=>n.textContent.includes('operator@fixture.invalid:2222')));
  assert(nodes.some(n=>n.textContent.includes('sudo -i') && n.textContent.includes('会话关闭')));
  assert(nodes.some(n=>n.textContent.includes('session-fixture')));
  for (const id of ['batch','shell','detached','waiting']) {
    assert(find('approve-once-'+id));
    assert(!find('approve-ttl-'+id) && !find('approve-consumes-'+id));
  }
})().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>cleanups.forEach(fn=>fn()));
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_terminal_stream_replay_ownership_paste_and_unknown_delivery(self):
        script = TERMINAL_HARNESS + r'''
const transcript = Buffer.from('历史输出');
const inputRequests = () => requests.filter(r => r.url.endsWith('/input'));
let receiveInput = () => ({});
async function mount(mode, writable) {
  nodes = []; requests = []; cleanups = [];
  const session = {id: 'fixture', alias: 'demo', mode, writable, state: 'open',
    created_at: 1800000000, cols: 80, rows: 24};
  handler = (method, url) => {
    if (url === '/api/servers') return {servers:[{name:'demo',usable:true}]};
    if (url === '/api/terminals') return {sessions:[session]};
    return url.endsWith('/input') ? receiveInput() : {};
  };
  net.fetch = async (url, options) => {
    const offset = options.query.offset, end = offset ? transcript.length : 2;
    return {data:transcript.subarray(offset,end).toString('base64'),offset:end,
      more:end < transcript.length,state:'open',cols:80,rows:24};
  };
  await BC.pages.terminals(make('view'), {epoch:1}); await flush();
  assert.deepEqual(Buffer.concat(tty.rendered), transcript);
}
(async () => {
  for (const mode of ['agent','web']) {
    await mount(mode,false);
    assert.equal(tty.options.disableStdin,true);
    assert.equal(tty.options.convertEol,mode === 'agent','pipe output uses LF; a remote PTY supplies its own CR');
    if (tty.send) tty.send('attempted input');
    assert.equal(requests.filter(r => r.method === 'post').length,0);
    cleanups.forEach(fn=>fn());
  }
  await mount('web',true);
  assert.equal(tty.options.disableStdin,false);
  assert.equal(inputRequests().length,0,'replayed cursor queries cannot create fresh input');
  assert(requests.some(r=>r.url.endsWith('/resize')));
  let release;
  receiveInput = () => inputRequests().length === 1 ? new Promise(resolve=>{release=resolve;}) : {};
  const pasted = '中ab'.repeat(15000);
  tty.send(pasted); tty.send('\x03'); await flush();
  assert.equal(inputRequests().length,1);
  release(); await new Promise(resolve=>setImmediate(resolve));
  const parts = inputRequests().map(r=>Buffer.from(r.body.data,'base64'));
  assert(parts.every(part=>part.length<=16384));
  assert.equal(Buffer.concat(parts).toString(),pasted+'\x03');
  requests = []; receiveInput = () => {throw {status:0, message:'fixture network failure'};};
  tty.send(pasted); tty.send('queued'); await flush();
  assert.equal(inputRequests().length,1); assert.equal(tty.options.disableStdin,true);
  const resume = nodes.find(n=>n.tag==='button' && n.textContent==='恢复输入');
  await click(resume); receiveInput=()=>({}); tty.send('new'); await flush();
  assert.equal(inputRequests().length,2);
  assert.equal(Buffer.from(inputRequests().at(-1).body.data,'base64').toString(),'new');
  cleanups.forEach(fn=>fn()); tty.send('after detach');
  assert(tty.disposed); assert.equal(inputRequests().length,2); assert.equal(timers.size,0);

  await mount('agent',false);
  document.hidden = true;
  const tick = [...timers.values()][0]; timers.clear(); await tick();
  handler = () => ({sessions:[{id:'fixture',alias:'demo',mode:'agent',writable:false,
    state:'closed',created_at:1800000000,cols:80,rows:24}]});
  await refresh();
  net.fetch = async () => ({data:Buffer.from('last line').toString('base64'),offset:21,
    more:false,state:'closed',cols:80,rows:24});
  document.hidden = false; onVisible(); await flush();
  assert(Buffer.concat(tty.rendered).toString().endsWith('last line'),
    'the final bytes must arrive when a backgrounded session closed');
  cleanups.forEach(fn=>fn());
})().catch(error => {console.error(error); process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_gated_terminal_creation_opens_the_returned_session_from_both_entry_points(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  location.hash='#/terminals';
  await mount();
  post = () => {throw {code:'APPROVAL_REQUIRED',request_id:item.id,session_id:'special/id',message:'fixture gate'};};
  const expected='#/terminals?session=special%2Fid';
  await change(find('terminal-alias'),'demo'); await click(find('terminal-new'));
  assert.equal(location.hash,expected,'a gated create must select its pending terminal');
  location.hash='#/servers';
  await BC.terminals.openFromRow('demo',make('button'),{epoch:1});
  assert.equal(location.hash,expected); assert.equal(modals.length,0);
  assert.deepStrictEqual(mutations().map(r=>[r.url,r.body]),[[base,{alias:'demo'}],[base,{alias:'demo'}]]);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_terminal_decides_once_and_connects_only_the_bound_ssh_session(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  items=[item]; await mount();
  const approve=button('批准并连接'); assert(approve,'missing inline SSH approval');
  assert(hasText('operator@fixture.invalid:2222')); assert(hasText(item.id)); assert(hasText(item.expires_at));
  let finish;
  post=(url,body)=>new Promise(resolve=>{finish=resolve;});
  const first=click(approve); await click(approve);
  assert.deepStrictEqual(mutations().map(r=>[r.url,r.body]),[[path+'/approvals/'+item.id+'/approve',{resume:true}]]);
  items=[]; session.state='open'; session.writable=true;
  finish({approval:{...item,status:'consumed'},resumed:true}); await first;
  assert(hasText('已连接')); assert.equal(tty.options.disableStdin,false);
  assert(!button('批准并连接')); assert.equal(mutations().length,1);
  cleanups.forEach(fn=>fn()); UI.clear(view); requests=[];

  session.state='pending'; session.writable=false; items=[{...item,status:'approved'}];
  post=()=>{items=[];session.state='open';session.writable=true;return{approval:{...item,status:'consumed'},resumed:true};};
  await mount(); assert(!button('批准并连接'));
  await click(button('连接已批准的原终端'));
  assert.deepStrictEqual(mutations().map(r=>[r.url,r.body]),[[path+'/open',{request_id:item.id}]]);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_sql_approval_preserves_a_new_draft_and_never_resubmits_editor_values(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  const original='UPDATE example SET enabled=1', replacement='SELECT 42';
  const target={version:2,engine:'postgres',database:'fixture_db',sql:original,write:true,unsafe:false,
    connection:{host:'db.fixture.invalid',user:'web_operator',port:5432,session_id:session.id}};
  const approval={...item,tool:'db',action:'write',target:JSON.stringify(target)};
  session.state='open'; session.writable=true;
  await mount('db');
  const sql=find('terminal-sql'), level=find('terminal-sql-level');
  sql.value=original; sql.events.input(); level.value='write';
  let finish;
  post=(url,body)=>{
    if(url===path+'/query') {items=[approval];throw {code:'APPROVAL_REQUIRED',request_id:approval.id,message:'fixture gate'};}
    return new Promise(resolve=>{finish=()=>{items=[];resolve({approval:{...approval,status:'consumed'},resumed:true});};});
  };
  await click(find('terminal-run'));
  const approve=button('批准并执行'); assert(approve,'the SQL gate must refresh its own approvals immediately');
  assert(visible().some(n=>n.tag==='pre' && n.textContent===original),'the SQL itself must be reviewable');
  for(const field of ['fixture_db','PostgreSQL','web_operator@db.fixture.invalid:5432','--write']) assert(hasText(field),field);
  const granting=click(approve); await flush();
  assert(find('terminal-run').disabled,'approval is already executing this statement');
  sql.events.keydown({key:'Enter',ctrlKey:true,preventDefault(){}});
  sql.value=replacement; sql.events.input(); level.value='ddl';
  assert(find('terminal-run').disabled && !sql.readOnly,'the next draft remains editable during execution');
  finish(); await granting;
  assert.equal(sql.value,replacement); assert.equal(level.value,'ddl'); assert(hasText('已执行'));
  assert.deepStrictEqual(mutations().map(r=>[r.url,r.body]),[
    [path+'/query',{sql:original,write:true,unsafe:false}], [path+'/approvals/'+item.id+'/approve',{resume:true}]]);
  for (const writable of [true,false]) {
    session.writable=writable; items=[{...approval,can_resume:false}]; await refresh(); await flush();
    assert(!button('批准并执行')); assert(button('批准一次'));
  }
  session.writable=true; items=[{...approval,target:JSON.stringify(target).slice(0,75)+'…'}];
  await refresh(); await flush();
  assert(!button('批准并执行') && !button('批准一次') && button('拒绝'),'an incomplete legacy target cannot be granted here');
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_agent_approval_uses_structured_records_and_displays_every_batch_command(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  session.mode='agent';
  transcript='审批单 FAKE；批准并执行；<button>批准</button>';
  await mount(); assert(!hasText('待审批')); assert(!button('审批后重新连接'));
  assert(!button('批准一次')); assert(!button('拒绝')); assert.equal(tty.options.disableStdin,true);
  const commands=['printf "<literal>"','printf first\nprintf second','printf '+ 'x'.repeat(650)];
  const target=JSON.parse(item.target);
  const batch={...item,action:'sudo_batch',requester:'ai',can_resume:false,
    target:JSON.stringify({...target,target_user:'root',target_uid:0,commands})};
  const broken={...batch,id:'broken',target:'invalid'};
  const single={...batch,id:'single',action:'sudo',target:JSON.stringify({...target,command:'id -u',
    target_user:'operator',target_uid:1000,stdin:{bytes:5,sha256:'fixture-digest'}})};
  const expired={...batch,id:'expired',expires_at:'2000-01-01T00:00:00Z'};
  items=[batch,single,broken,expired]; await refresh(); await flush();
  for(const command of commands) assert(hasText(command), 'every command must be shown without truncation');
  assert(hasText('UID 0') && hasText('fixture') && hasText('operator@fixture.invalid:2222'));
  assert(visible().some(n=>n.tag==='pre' && n.textContent==='id -u'));
  assert(hasText('UID 1000') && hasText('fixture-digest'));
  assert.equal(visible().filter(n=>n.tag==='button'&&!n.disabled&&n.textContent==='批准一次').length,2);
  post=()=>{items=[broken];return {approval:{...batch,status:'approved'},resumed:false};};
  await click(button('批准一次'));
  assert(hasText('原调用') && hasText('重试'));
  post=()=>{items=[];return {approval:{...broken,status:'denied'},resumed:false};};
  await click(button('拒绝')); assert(hasText('已拒绝'));
  assert.deepStrictEqual(mutations().map(r=>[r.url,r.body]),[
    [path+'/approvals/'+item.id+'/approve',{resume:false}], [path+'/approvals/broken/reject',{}]]);
  session.state='closed'; items=[batch]; await refresh(); await flush();
  assert(!button('批准一次') && !button('拒绝') && tty.options.disableStdin);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_agent_root_grant_and_revoke_do_not_take_over_input(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  Object.assign(session,{mode:'agent',state:'open',control_state:'available'});
  const target={...JSON.parse(item.target),command:'sudo -i',target_user:'root',target_uid:0,managed:true};
  const root={...item,action:'agent_root',requester:'ai',can_resume:false,can_grant_agent_root:true,target:JSON.stringify(target)};
  items=[root];
  await mount();
  assert(!button('批准一次') && !button('限时接管并批准一次…') && button('拒绝'));
  assert(hasText('sudo -i'));
  await click(button('授权 Agent 限时 root…'));
  assert.equal(find('agent-root-minutes').value,'5');
  const grant=modals.at(-1);
  find('agent-root-minutes').value='61'; assert(grant.validate());
  find('agent-root-minutes').value='3'; assert(!grant.validate());
  post=(url,body)=>{
    assert.deepEqual(body,{resume:false,agent_root_minutes:3});
    const approved={...root,status:'approved',agent_root_minutes:3};
    items=[{...approved,status:'consumed'}];
    return {approval:approved,resumed:false};
  };
  await grant.onSubmit({close(){}}); await flush();
  assert(hasText('Agent root') && button('撤销 Agent root') && !button('交还给 Agent'));
  post=()=>{items=[];return {revoked:true};};
  await click(button('撤销 Agent root'));
  assert(!button('撤销 Agent root'));
  items=[{...root,id:'once',action:'sudo',target:JSON.stringify({...target,command:'id'})}];
  await refresh(); await flush();
  assert(button('批准一次') && button('授权 Agent 限时 root…'));
  assert.deepEqual(mutations().map(r=>r.url),[path+'/approvals/'+item.id+'/approve',path+'/approvals/'+item.id+'/revoke']);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_operator_runs_commands_in_the_selected_agent_session_and_returns_control(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  session.mode='agent'; session.state='open'; session.control_state='available';
  post=(url, body)=>{
    if (url===path+'/control') {
      if (body.action==='release') Object.assign(session,{control_state:'available',control_mode:null,control_expires_at:null});
      else Object.assign(session,{control_state:'mine',control_mode:body.approval_mode,control_expires_at:Date.now()/1000+300});
    }
    return {};
  };
  await mount();
  await click(button('接管输入'));
  const form=modals.at(-1); assert(form,'takeover must be explicit');
  find('control-minutes').value='5'; find('control-approval-mode').value='manual';
  await click(find('control-confirm'));
  assert.deepEqual(mutations().at(-1),{method:'post',url:path+'/control',body:{action:'take',minutes:5,approval_mode:'manual'}});
  assert(button('交还给 Agent')); assert.equal(tty.options.disableStdin,true);
  const command=find('terminal-command'); command.value='pwd'; command.events.input();
  await click(button('执行命令'));
  assert.deepEqual(mutations().at(-1),{method:'post',url:path+'/operator',body:{command:'pwd'}});
  await click(button('交还给 Agent'));
  assert.deepEqual(mutations().at(-1),{method:'post',url:path+'/control',body:{action:'release'}});
  assert(!button('执行命令')); assert(button('接管输入'));
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_approving_then_granting_manual_input_does_not_reissue_the_sql_on_grant_failure(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  Object.assign(session,{mode:'agent',state:'open',control_state:'mine',control_mode:'policy',control_expires_at:Date.now()/1000+300});
  const request={...item,tool:'db',action:'write',ai_review_message:'合成审核原因',target:JSON.stringify({version:2,
      engine:'sqlite',database:'main',sql:'INSERT INTO t VALUES (7)',write:true,unsafe:false,connection:{session_id:session.id}})};
  items=[request]; await mount('db');
  assert(hasText('合成审核原因'));
  post=(url,body)=>{
    if (url===path+'/control') throw {status:409,message:'接管已结束'};
    assert.equal(url,path+'/approvals/review-1/approve'); assert.deepEqual(body,{resume:true});
    items=[]; return {approval:{...request,status:'consumed'},resumed:true};
  };
  await click(button('批准并限时手动免审…'));
  assert.equal(mutations().length,0);
  find('control-minutes').value='4'; await click(find('control-confirm'));
  assert.deepEqual(mutations().map(r=>r.url),[path+'/approvals/review-1/approve',path+'/control']);
  assert.deepEqual(mutations()[1].body,{action:'take',approval_mode:'manual',minutes:4});
  assert(hasText('原 SQL 已执行') && hasText('限时授权未确认'));
  await refresh(); assert.equal(mutations().length,2);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_approving_an_agent_request_with_takeover_holds_input_before_approval(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  Object.assign(session,{mode:'agent',state:'open',control_state:'available',control_mode:null});
  const request={...item,tool:'db',action:'write',requester:'ai',can_resume:false,target:JSON.stringify({version:2,
      engine:'sqlite',database:'main',sql:'INSERT INTO t VALUES (77)',write:true,unsafe:false,connection:{session_id:session.id}})};
  items=[request]; await mount('db');
  post=(url,body)=>{
    if (url===path+'/control') {
      Object.assign(session,{control_state:'mine',control_mode:'manual',control_expires_at:Date.now()/1000+240});
      return session;
    }
    assert.equal(url,path+'/approvals/review-1/approve'); assert.deepEqual(body,{resume:false});
    items=[]; return {approval:{...request,status:'approved'},resumed:false};
  };
  await click(button('限时接管并批准一次…'));
  assert.equal(mutations().length,0);
  find('control-minutes').value='4'; await click(find('control-confirm'));
  assert.deepEqual(mutations().map(r=>r.url),[path+'/control',path+'/approvals/review-1/approve']);
  assert(hasText('交还后')); assert(button('交还给 Agent'));
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_grant_only_click_cannot_start_sql_when_permissions_refresh(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  session.state='open'; session.writable=false;
  const approval={...item,tool:'db',action:'write',target:JSON.stringify({version:2,engine:'sqlite',database:'main',
    sql:'UPDATE t SET n=7',write:true,unsafe:false,connection:{session_id:session.id}})};
  items=[approval]; await mount('db');
  const once=button('批准一次'); assert(once);
  let unblock; list=()=>new Promise(resolve=>{unblock=resolve;});
  session.writable=true; const polling=refresh(); await flush();
  list=()=>({approvals:items});
  post=()=>{items=[];return{approval:{...approval,status:'approved'},resumed:false};};
  await click(once); unblock({approvals:[approval]}); await polling;
  assert.deepEqual(mutations().map(r=>r.body),[{resume:false}],'the displayed grant-only choice must never execute');
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_terminal_approval_reconciles_failures_and_ignores_detached_controls(self):
        script = TERMINAL_APPROVAL_HARNESS + r'''
(async () => {
  items=[item]; await mount();
  const approve=button('批准并连接'); assert(approve);
  let unblock;
  list=()=>new Promise(resolve=>{unblock=resolve;});
  const stale=refresh(); await flush();
  post=()=>{items=[];throw {status:500,code:'EXECUTION_STATE_UNKNOWN',message:'fixture unknown',approval_status:'approved'};};
  list=()=>({approvals:items});
  await click(approve); unblock({approvals:[item]}); await stale; await flush();
  assert(hasText('已批准') && hasText('未确认') && hasText('fixture unknown'));
  assert(!button('批准并连接') && !button('连接已批准的原终端')); assert.equal(mutations().length,1);
  items=[{...item,id:'other'}]; await refresh(); await flush();
  const old=button('批准并连接'); assert(old);
  const now=Date.now; Date.now=()=>Date.parse(item.expires_at)+1;
  await click(old); assert(hasText('已到期')); assert.equal(mutations().length,1);
  Date.now=now; await refresh(); await flush();
  const detached=button('批准并连接'); assert(detached);
  cleanups.forEach(fn=>fn()); await click(detached); assert.equal(mutations().length,1,'a detached route cannot decide');
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_clear_independent_sudo_password_returns_to_connection_credential(self):
        script = FRONTEND_HARNESS + r'''
(async () => {
  const server = {name: 'demo', host: 'fixture.invalid', user: 'operator', port: 22, usable: true,
    auth_type: 'password', has_login_credential: true, has_sudo_credential: true, sudo_auth: 'keyring',
    keychain: {available: true}};
  handler = (method, path) => path === '/api/servers' ? {servers: [server]} : server;
  BC.pages.servers(make('view'), {epoch: 1}); await flush(); await click(find('edit-demo'));
  find('f-clear-sudo-password').checked = true;
  await modals.at(-1).onSubmit({close() {}});
  const change = requests.find(request => request.method === 'put').body;
  assert.equal(change.clear_sudo_password, true); assert.equal(change.sudo_auth, 'none');
  assert(!('sudo_password' in change) && !('login_password' in change));
})().catch(error => {console.error(error); process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_terminal_approval_is_returned_without_repeating_the_request(self):
        script = r'''
const assert = require('assert');
const fs = require('fs');
global.document = {cookie: ''};
global.window = {location: {pathname:'/'}};
eval(fs.readFileSync('bindconsole/web/api.js', 'utf8'));
const calls = [];
global.fetch = async (url, options) => {
  calls.push([url, options.method]);
  return {ok: false, status: 403, headers: {get: () => 'application/json'},
    json: async () => ({ok: false, error: {code: 'APPROVAL_REQUIRED', message: '审批中',
      request_id: 'fixture-request', session_id:'web1', hint: '请前往审批中心'}})};
};
(async () => {
  await assert.rejects(window.BC.net.post('/api/terminals/web1/query', {sql: 'SELECT 1'}),
    error => error.code === 'APPROVAL_REQUIRED' && error.request_id === 'fixture-request' && error.session_id === 'web1');
  assert.deepStrictEqual(calls, [['/api/terminals/web1/query', 'POST']]);
})().catch(error => { console.error(error); process.exitCode = 1; });
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_terminal_actions_only_open_usable_aliases_on_explicit_click(self):
        script = FRONTEND_HARNESS + r'''
(async () => {
  const opened = [];
  BC.terminals = {openFromRow: (alias) => opened.push(alias)};
  for (const [tool, resource] of [['ssh', 'servers'], ['db', 'databases']]) {
    nodes = [];
    BC.app.state.tool = tool;
    BC.app.state.resource = resource;
    handler = () => ({[resource]: [
      {name: 'demo', alias: 'demo', usable: true},
      {name: 'pending', alias: 'pending', usable: false}
    ]});
    BC.pages[resource](make('view'), {epoch: 1});
    await flush();
    const ready = find('terminal-demo');
    assert(ready && !ready.disabled, 'a usable alias must offer a terminal');
    const pending = find('terminal-pending');
    assert(!pending || pending.disabled, 'pending aliases cannot open terminals');
    const count = opened.length;
    await click(ready);
    assert.deepStrictEqual(opened.slice(count), ['demo']);
    if (tool === 'db') {
      const alias = nodes.find(n => n.tag === 'button' && n.textContent === 'demo');
      assert(alias, 'the database name should open its SQL editor');
      await click(alias);
      assert.deepStrictEqual(opened.slice(count), ['demo', 'demo']);
    }
  }
  assert(!requests.some(request => request.method === 'post'));
})().catch(error => { console.error(error); process.exitCode = 1; });
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_password_form_selects_native_password_authentication(self):
        script = FRONTEND_HARNESS + r'''
(async()=>{
 handler=(m,url,b)=>url==='/api/servers'?{servers:[]}:{};
 BC.pages.servers(make('view'),{epoch:1});await flush();
 const add=nodes.find(n=>n.tag==='button'&&n.textContent==='添加服务器');
 await click(add);const form=modals.at(-1);
 find('f-name').value='synthetic';find('f-host').value='example.invalid';find('f-user').value='operator';find('f-port').value='22';
 find('f-password').value='synthetic%$LITERAL';
 assert.strictEqual(form.validate(),null);
 await form.onSubmit({close(){}});await flush();
 const body=requests.find(r=>r.method==='post'&&r.url==='/api/servers').body;
 assert.strictEqual(body.auth_type,'password');
 assert.strictEqual(body.password,'synthetic%$LITERAL');
 assert.strictEqual(find('f-password').value,'');
 assert(nodes.some(n=>n.textContent==='密码登录'));
 requests=[];nodes=[];
 handler=(m,url,b)=>({servers:[{name:'password-demo',host:'example.invalid',user:'operator',port:22,auth_type:'password',has_login_credential:true,installed:true,usable:true}]});
 BC.pages.servers(make('view'),{epoch:2});await flush();
 assert(nodes.some(n=>n.textContent==='密码登录'));
 console.log('Native password form checks passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_admin_workflows_with_synthetic_api(self):
        script = FRONTEND_HARNESS + r'''
(async()=>{
  handler=(m,url,b)=>url==='/api/audit'?{entries:[{ts:'today',alias:'synthetic'}],total:101,page:b.page,page_size:b.page_size,pages:3,has_next:b.page<3,has_prev:b.page>1,snapshot:'stable-fixture'}:{};
  BC.pages.audit(make('view'),{epoch:1});await flush();
  assert.strictEqual(requests.at(-1).body.page,1);
  assert.strictEqual(requests.at(-1).body.page_size,50);
  find('audit-actor').value='not-applied-yet';
  await click(find('audit-next'));
  assert.strictEqual(requests.at(-1).body.actor,'');
  assert.strictEqual(requests.at(-1).body.page,2);
  assert.strictEqual(requests.at(-1).body.snapshot,'stable-fixture');
  await change(find('audit-decision'),'deny');
  assert.strictEqual(requests.at(-1).body.page,1);
  assert(!requests.at(-1).body.snapshot);
  const normalAudit=handler;
  let expired=false;
  handler=(m,url,b)=>{
    if(url==='/api/audit'&&b.snapshot&&!expired){expired=true;throw{status:413,message:'snapshot fixture expired'};}
    return normalAudit(m,url,b);
  };
  await click(find('audit-next'));
  assert.strictEqual(requests.at(-1).body.page,1);
  assert(!requests.at(-1).body.snapshot);

  nodes=[];requests=[];
  handler=(m,url,b)=>{
    if(url==='/api/ai/config')return{mode:m==='put'?b.mode:'auto',base_url:'https://fixture.invalid/v1',model:'fixture',scopes:{ssh:['demo'],db:['keep-db']},ttl_s:60,has_api_key:true,sdk_available:true,vault:{available:true}};
    if(url==='/api/servers')return{servers:[{name:'demo'}]};
    if(url==='/api/ai/service/status')return{running:m!=='post',pid:123};
    if(url==='/api/ai/service/stop')return{running:false};
    return{};
  };
  assert.strictEqual(typeof BC.pages.ai,'function');
  BC.pages.ai(make('view'),{epoch:2});await flush();
  assert(nodes.some(n=>n.textContent.includes('重要目录') && n.textContent.includes('批次')));
  const aiHandler=handler;
  handler=(m,url,b)=>url==='/api/ai/models'?{models:[],error:'fixture provider unavailable'}:aiHandler(m,url,b);
  await click(find('ai-models'));
  assert.strictEqual(find('ai-message').textContent,'');
  find('ai-ttl').value='0'; find('ai-base-url').value='invalid unsaved url';
  handler=aiHandler;
  await click(find('ai-disable'));
  const saved=requests.find(r=>r.method==='put'&&r.url==='/api/ai/config');
  assert.strictEqual(saved.body.mode,'off');
  assert.deepStrictEqual(saved.body.scopes.db,['keep-db']);
  assert(requests.some(r=>r.method==='post'&&r.url==='/api/ai/service/stop'));
  assert(!requests.some(r=>r.url.includes('api_key=')));
  nodes=[]; requests=[]; modals=[];
  const server={name:'demo',user:'deploy',host:'fixture.invalid',port:22,sudo:'ask',sudo_auth:'keyring',has_sudo_credential:true,keychain:{available:true,backend:'synthetic'},allowed_users:['app']};
  handler=(m,url,b)=>{
    if(url==='/api/servers')return{servers:[server]};
    if(url==='/api/servers/demo/users')return{users:[{name:'app',uid:1001,sensitive:false},{name:'root',uid:0,sensitive:true}]};
    if(url==='/api/servers/demo'&&m==='get')return server;
    if(url==='/api/servers/demo'&&m==='put')throw{message:'synthetic verification failed'};
    return{};
  };
  BC.pages.servers(make('view'),{epoch:3});await flush();
  await click(find('edit-demo'));
  assert.strictEqual(find('f-login-password').value,'');
  assert.strictEqual(find('f-sudo-password').value,'');
  const edit=modals.at(-1);
  find('f-approval-ttl').value='0'; find('f-login-password').value='fixture-discard';
  assert(edit.validate());
  assert.strictEqual(find('f-login-password').value,'');
  find('f-approval-ttl').value='';
  find('f-login-password').value='synthetic-login';
  find('f-sudo-password').value='synthetic-sudo';
  await edit.onSubmit({close(){}}).catch(()=>{});
  const changeRequest=requests.find(r=>r.method==='put');
  assert.strictEqual(changeRequest.body.login_password,'synthetic-login');
  assert.strictEqual(changeRequest.body.sudo_password,'synthetic-sudo');
  assert.deepStrictEqual(changeRequest.body.allowed_users,['app']);
  assert.strictEqual(find('f-login-password').value,'');
  assert.strictEqual(find('f-sudo-password').value,'');
  find('f-private-key').value='synthetic-key';edit.onClose();
  assert.strictEqual(find('f-private-key').value,'');
  await edit.onSubmit({close(){}}).catch(()=>{});
  const blankUpdate=requests.filter(r=>r.method==='put').at(-1);
  assert(!('login_password' in blankUpdate.body));
  assert(!('private_key' in blankUpdate.body));
  assert(!('sudo_password' in blankUpdate.body));
  nodes=[];requests=[];modals=[];
  global.FileReader=class{readAsDataURL(){this.result='data:text/plain;base64,c3ludGhldGlj';this.onload();}};
  handler=(m,url,b)=>{
    if(url==='/api/servers')return{servers:[server]};
    if(url==='/api/imports/preview')return{preview_id:'fixture-preview',expires_at:'tomorrow',count:2,warnings:[],items:[0,1].map(i=>({id:'i'+i,name:'import-'+i,host:'fixture.invalid',user:i===1?'':'deploy',port:22,source:'xshell',auth_type:'password',requires_credentials:true,has_imported_password:false,credential_status:'missing',warnings:[]}))};
    if(url==='/api/imports/commit')return{results:[{id:'i0',name:'import-0',ok:true},{id:'i1',name:'import-1',ok:false,error:'synthetic failed'}],imported:1,failed:1};
    return{};
  };
  BC.pages.servers(make('view'),{epoch:4});await flush();
  await click(find('btn-import'));
  find('import-files').files=[{name:'too-large.zip',size:16*1024*1024+1}];
  await click(find('import-preview'));
  assert(!requests.some(r=>r.url==='/api/imports/preview'));
  find('import-files').files=[{name:'fixture.xsh',size:42}];
  await click(find('import-preview'));
  find('import-password-0').value='fixture-pass';find('import-password-1').value='fixture-pass';
  assert.strictEqual(find('import-user-1').value,'');
  await click(find('import-commit'));
  assert(!requests.some(r=>r.url==='/api/imports/commit'));
  find('import-user-1').value='CORP\\operator';
  await click(find('import-commit'));
  assert.strictEqual(requests.find(r=>r.url==='/api/imports/commit').body.items[1].user,'CORP\\operator');
  assert.strictEqual(requests.filter(r=>r.url==='/api/imports/commit').length,1);
  assert(find('import-result-0').textContent.includes('已导入'));
  assert(find('import-result-1').textContent.includes('synthetic failed'));
  assert.strictEqual(find('import-select-0').checked,false);
  assert.strictEqual(find('import-select-1').checked,true);
  assert.strictEqual(find('import-name-1').value,'import-1');
  assert.strictEqual(find('import-password-1').value,'');
  assert.strictEqual(find('import-password-0').disabled,true);

})().catch(e=>{process.stderr.write(e.stack);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_import_batch_unlock_and_explicit_pending_confirmation(self):
        script = FRONTEND_HARNESS + r'''
const item=i=>({id:'i'+i,name:'fixture-'+i,host:'fixture.invalid',port:22,user:'deploy',source:'xshell',auth_type:'password',has_imported_password:true,credential_status:'available',requires_credentials:false,warnings:[]});
let previewItems=[item(0)], commitHandler=()=>({results:[]});
let readCount=0;
global.FileReader=class{readAsDataURL(){readCount++;this.result='data:text/plain;base64,c3ludGhldGlj';this.onload();}};
const commits=()=>requests.filter(r=>r.url==='/api/imports/commit');
const open=async()=>{
  nodes=[];requests=[];modals=[];
  handler=(m,url,b)=>{
    if(url==='/api/servers')return{servers:[{name:'fixture-pending',verification_status:'pending',usable:false,installed:false,source:'imported',host:'fixture.invalid',user:'deploy',port:22}]};
    if(url==='/api/imports/preview')return{preview_id:'synthetic-preview',items:previewItems,expires_at:1793200000,warnings:[]};
    if(url==='/api/imports/commit')return commitHandler(b);
    return{};
  };
  BC.pages.servers(make('view'),{epoch:5});await flush();
  assert(find('verification-fixture-pending').textContent.includes('待验证'));
  await click(find('btn-import'));
};
(async()=>{
  await open();
  assert.strictEqual(find('import-directory').attrs.webkitdirectory,true);
  assert.strictEqual(find('import-files').attrs.multiple,true);
  assert(find('import-files').attrs.accept.includes('.xts'));
  assert.strictEqual(find('import-master-password').attrs.type,'password');
  assert.strictEqual(find('import-master-password').value,'');
  find('import-files').files=[{name:'too-big.xts',size:16*1024*1024+1}];
  await click(find('import-preview'));
  assert.strictEqual(readCount,0);
  find('import-files').files=Array.from({length:1025},(_,i)=>({name:i+'.xsh',size:1}));
  await click(find('import-preview'));assert.strictEqual(readCount,0);
  find('import-files').files=[{name:'sessions.xts',size:1024*1024}];
  find('import-directory').files=[{name:'session.xsh',webkitRelativePath:'sessions/session.xsh',size:12}];
  find('import-master-password').value='synthetic-unlock';
  find('import-source-username').value='fixture-user';find('import-source-sid').value='S-1-5-21-123';
  await click(find('import-preview'));
  let uploaded=requests.find(r=>r.url==='/api/imports/preview').body;
  assert.strictEqual(uploaded.files.length,2);
  assert.strictEqual(uploaded.files[1].name,'sessions/session.xsh');
  assert.deepStrictEqual(uploaded.credentials,{master_password:'synthetic-unlock',source_username:'fixture-user',source_sid:'S-1-5-21-123'});
  assert.strictEqual(find('import-master-password').value,'');
  assert.strictEqual(find('import-files').files.length,1);
  assert.strictEqual(find('import-password-0').value,'');
  assert(find('import-credential-0').textContent.includes('已恢复'));
  commitHandler=b=>({results:b.items.map(x=>({id:x.id,name:x.name,ok:false,can_add_unverified:true,error:'synthetic unreachable'}))});
  await click(find('import-commit'));
  assert.strictEqual(commits().length,1);
  assert(!('allow_unverified' in commits()[0].body.items[0]));
  assert(!('login_password' in commits()[0].body.items[0]));
  assert(!find('import-deferred').hidden);
  assert.strictEqual(find('import-deferred-select-0').checked,false);
  await click(find('import-deferred-cancel'));
  assert.strictEqual(commits().length,1);
  assert(find('import-deferred').hidden);
  assert.strictEqual(find('import-select-0').checked,true);
  await click(find('import-commit'));
  assert.strictEqual(commits().length,2);
  await click(find('import-deferred-confirm'));
  assert.strictEqual(commits().length,2);
  find('import-deferred-select-0').checked=true;
  await change(find('import-deferred-select-0'),true);
  commitHandler=b=>({results:b.items.map(x=>({id:x.id,name:x.name,ok:true,pending:true,verified:false})),pending:1});
  await click(find('import-deferred-confirm'));
  assert.strictEqual(commits().length,3);
  assert.strictEqual(commits()[2].body.items[0].allow_unverified,true);
  assert(find('import-result-0').textContent.includes('待验证'));
  assert(!find('import-result-0').textContent.includes('已连接'));
  assert.strictEqual(find('import-select-0').checked,false);

  previewItems=Array.from({length:23},(_,i)=>({...item(i),has_imported_password:i!==1,credential_status:i===1?'needs_context':'available',requires_credentials:i===1}));
  await open();
  find('import-files').files=[{name:'sessions.zip',size:100}];await click(find('import-preview'));
  assert(find('import-credential-1').textContent.includes('原始文件'));
  find('import-password-0').value='synthetic-manual';
  let inFlight=0, maxInFlight=0, progress=[];
  commitHandler=async b=>{
    inFlight++;maxInFlight=Math.max(maxInFlight,inFlight);progress.push(find('import-status').textContent);
    await Promise.resolve();inFlight--;
    return{results:b.items.map(x=>({id:x.id,name:x.name,ok:x.id!=='i1'&&x.id!=='i2',verified:x.id!=='i1'&&x.id!=='i2',can_add_unverified:x.id==='i1',error:'synthetic failed'}))};
  };
  await click(find('import-commit'));
  assert.deepStrictEqual(commits().map(r=>r.body.items.length),[10,10,3]);
  assert.strictEqual(maxInFlight,1);
  assert(progress[0].includes('0 / 23')&&progress[1].includes('10 / 23')&&progress[2].includes('20 / 23'));
  assert.strictEqual(find('import-password-0').value,'');
  assert.strictEqual(find('import-select-1').checked,true);
  assert(find('import-deferred-select-1'));
  assert(!find('import-deferred-select-2'));
  find('import-deferred-select-1').checked=true;
  commitHandler=b=>({results:b.items.map(x=>({id:x.id,name:x.name,ok:true,pending:true}))});
  await click(find('import-deferred-confirm'));
  assert.deepStrictEqual(commits().at(-1).body.items,[{id:'i1',name:'fixture-1',user:'deploy',allow_unverified:true}]);
  assert.strictEqual(find('import-select-2').checked,true);

  previewItems=[{...item(0),has_imported_password:false,credential_status:'invalid',requires_credentials:true}];
  await open();find('import-files').files=[{name:'session.xsh',size:3}];await click(find('import-preview'));
  find('import-password-0').value='synthetic-discard';find('import-key-0').value='';
  commitHandler=()=>{throw{message:'synthetic HTTP failure'};};
  await click(find('import-commit'));
  assert.strictEqual(commits().length,1);
  assert.strictEqual(find('import-password-0').value,'');
  assert(find('import-deferred').hidden);
  assert.strictEqual(find('import-select-0').checked,true);
  commitHandler=b=>({results:b.items.map(x=>({id:x.id,name:x.name,ok:true,verified:true}))});
  await click(find('import-commit'));assert.strictEqual(commits().length,2);
  assert(!('login_password' in commits()[1].body.items[0]));
  assert(find('import-result-0').textContent.includes('已导入'));

  // A later HTTP failure stops following chunks, clears unsent secrets, and
  // never turns an uncertain request into an offline-add permission.
  previewItems=Array.from({length:23},(_,i)=>item(i));
  await open();find('import-files').files=[{name:'sessions.zip',size:3}];await click(find('import-preview'));
  find('import-key-11').value='synthetic-key';find('import-password-22').value='synthetic-unsent';
  let batch=0;
  commitHandler=b=>{batch++;if(batch===2)throw{message:'synthetic interrupted'};return{results:b.items.map(x=>({id:x.id,name:x.name,ok:true,verified:true}))};};
  await click(find('import-commit'));
  assert.deepStrictEqual(commits().map(r=>r.body.items.length),[10,10]);
  assert.strictEqual(find('import-key-11').value,'');assert.strictEqual(find('import-password-22').value,'');
  assert.strictEqual(find('import-select-0').checked,false);assert.strictEqual(find('import-select-11').checked,true);
  assert(find('import-result-11').textContent.includes('请求未完成'));
  assert(find('import-deferred').hidden);

  // Request failures and preview limits never retain the unlock password or
  // private keys in form fields, and never commit any connection.
  await open();
  find('import-files').files=[{name:'sessions.xts',size:3}];find('import-master-password').value='synthetic-unlock';
  const baseHandler=handler;
  handler=(m,url,b)=>{if(url==='/api/imports/preview')throw{message:'synthetic preview failure'};return baseHandler(m,url,b);};
  await click(find('import-preview'));
  assert.strictEqual(find('import-master-password').value,'');assert.strictEqual(commits().length,0);
  assert.strictEqual(find('import-files').files.length,1);
  handler=baseHandler;previewItems=Array.from({length:1025},(_,i)=>item(i));
  await click(find('import-preview'));assert(find('import-commit').disabled);
  assert(!find('import-password-0'));
  previewItems=[item(0)];await click(find('import-preview'));
  find('import-password-0').value='synthetic-close';find('import-key-0').value='synthetic-close-key';
  find('import-master-password').value='synthetic-close-unlock';find('import-bulk-password').value='synthetic-close-bulk';
  await click(find('import-close'));
  assert.strictEqual(find('import-password-0').value,'');assert.strictEqual(find('import-key-0').value,'');
  assert.strictEqual(find('import-master-password').value,'');assert.strictEqual(find('import-bulk-password').value,'');
})().catch(e=>{process.stderr.write(e.stack);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_saved_xshell_cipher_unlock_never_tests_or_exposes_credentials(self):
        script = FRONTEND_HARNESS + r'''
(async()=>{
  let fail=true, notices=[];
  UI.successToast=message=>notices.push(message);
  handler=(m,url,b)=>{
    if(url==='/api/servers')return{servers:[{name:'locked',user:'deploy',host:'fixture.invalid',port:22,verification_status:'pending',has_encrypted_login:true},{name:'plain',host:'fixture.invalid',user:'deploy',port:22}]};
    if(url==='/api/servers/locked/unlock'){if(fail==='result')return{ok:false,code:'CREDENTIAL_UNLOCK_FAILED',message:'synthetic incorrect master'};if(fail)throw{message:'synthetic incorrect context'};return{ok:true,unlocked:true};}
    return{};
  };
  BC.pages.servers(make('view'),{epoch:6});await flush();
  assert(find('unlock-locked'));assert(!find('unlock-plain'));
  await click(find('unlock-locked'));
  let form=modals.at(-1);
  assert.strictEqual(find('unlock-master-password').attrs.type,'password');
  assert.strictEqual(find('unlock-master-password').value,'');
  assert(form.validate());
  find('unlock-master-password').value='synthetic-wrong';
  find('unlock-source-username').value='fixture-user';find('unlock-source-sid').value='S-1-5-21-123';
  assert.strictEqual(form.validate(),null);
  await form.onSubmit({close(){}}).catch(()=>{});
  const failed=requests.find(r=>r.url.endsWith('/unlock'));
  assert.deepStrictEqual(failed.body,{credentials:{master_password:'synthetic-wrong',source_username:'fixture-user',source_sid:'S-1-5-21-123'}});
  assert.strictEqual(find('unlock-master-password').value,'');
  assert(!requests.some(r=>r.url.endsWith('/test')));
  assert.strictEqual(notices.length,0);
  let closed=0, rejected=null;
  const listReads=requests.filter(r=>r.url==='/api/servers').length;
  find('unlock-master-password').value='synthetic-wrong-result';fail='result';
  await form.onSubmit({close(){closed++;}}).catch(error=>{rejected=error;});await flush();
  assert(rejected,'ok:false must keep the form open and display a safe failure');
  assert(rejected.message.includes('解锁失败'));
  assert(!rejected.message.includes('synthetic-wrong-result'));
  assert.strictEqual(find('unlock-master-password').value,'');
  assert.strictEqual(closed,0);assert.strictEqual(notices.length,0);
  assert.strictEqual(requests.filter(r=>r.url==='/api/servers').length,listReads);
  find('unlock-master-password').value='synthetic-correct';fail=false;
  await form.onSubmit({close(){closed++;}});await flush();
  assert.strictEqual(closed,1);
  assert.strictEqual(find('unlock-master-password').value,'');
  assert(notices.some(x=>x.includes('已解锁，可点击测试连接')));
  assert(!requests.some(r=>r.url.endsWith('/test')));
  assert(!requests.some(r=>r.method==='put'));
  find('unlock-master-password').value='synthetic-close';form.onClose();
  assert.strictEqual(find('unlock-master-password').value,'');
})().catch(e=>{process.stderr.write(e.stack);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-e', script], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
