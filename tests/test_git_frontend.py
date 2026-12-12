"""Exercise Git console interactions with synthetic repositories and the existing UI harness."""
import os
import shutil
import subprocess
import tempfile
import unittest

from test_admin_frontend_source import FRONTEND_HARNESS, ROOT


GIT_HARNESS = FRONTEND_HARNESS + r'''
const asset = 'bindconsole/web/git.js';
if (fs.existsSync(asset)) eval(fs.readFileSync(asset, 'utf8'));
assert.equal(typeof BC.pages.git, 'function', 'Git 远端 must be a console page');
net.APIError = class extends Error { constructor(message, hint) { super(message); this.hint=hint; } };
const view = make('view'), forms = [], notices = [];
UI.openFormModal = opts => {
  let closed=false;
  const api={opts, modal:{isClosed:()=>closed}, close(){closed=true;if(opts.onClose)opts.onClose();},
    async submit(){const error=opts.validate && opts.validate(); if (error) throw error; await opts.onSubmit(api); await flush();}};
  forms.push(api); return api;
};
UI.errorToast = e => notices.push(e.message);
UI.successToast = UI.toast = message => notices.push(message);
const descendants = n => [n, ...(n.children||[]).flatMap(descendants)];
const textOf = n => (Array.isArray(n)?n:[n]).flatMap(descendants).map(n=>n.textContent || n.attrs.hint || '').join('\n');
const button = (root, id) => descendants(root).find(n=>n.attrs.testid===id);
const form = () => forms.at(-1);
const posts = path => requests.filter(x=>x.method==='post' && x.url==='/api/git/'+path);
const url='https://fixture.invalid/team/paper.git', fork='https://other.invalid/operator/paper.git';
const target = (direction, url, extra={}) => ({direction,index:0,url,protocol:'https',supported:true,reason:'',...extra});
const binding = {id:'fixture-binding',remote:'origin',direction:'push',index:0,url:fork,username:'operator',
  use_http_path:true,login_command:'git -C /fixture/paper ls-remote -- '+fork,
  verify_command:'GIT_TERMINAL_PROMPT=0 git -C /fixture/paper ls-remote -- '+fork};
let detail = {id:'repo1',path:'/fixture/paper',supported:true,message:'',worktrees:['/fixture/paper','/fixture/second'],
  remotes:[{name:'origin',targets:[target('fetch',url),target('push',fork)]},
    {name:'mirror',targets:[target('fetch',url),target('push',url)]},
    {name:'legacy',targets:[target('fetch','SSH 远端',{protocol:'ssh',supported:false,reason:'走 SSH key，暂不支持绑定'})]}],
  bindings:[]};
const preview={preview_id:'one-use-preview',scope:'https://other.invalid/operator/paper.git',
  affected:['origin · push'],worktrees:detail.worktrees,username:'operator',use_http_path:true,
  login_command:binding.login_command,verify_command:binding.verify_command,changes:['写入仓库级用户名']};
let list={repos:[{id:detail.id,path:detail.path}],supported:true,message:''};
let post=()=>{throw Error('unexpected operation');};
handler=(method,path,body)=>{
  if (method==='post') return post(path,body);
  if (path==='/api/git/repos') return list;
  assert.equal(path,'/api/git/repos/'+detail.id);return detail;
};
async function mount(){
  for(const fn of cleanups.splice(0)) fn();
  UI.clear(view);await BC.pages.git(view,{epoch:1});await flush();
}
'''


@unittest.skipUnless(shutil.which('node'), 'Node is required for frontend checks')
class GitFrontendTests(unittest.TestCase):
    def run_js(self, source, harness=GIT_HARNESS):
        script = harness + '\n(async()=>{\n' + source + '\n})().catch(e=>{console.error(e);process.exitCode=1;});'
        with tempfile.TemporaryDirectory(prefix='bindkit-git-ui-') as home:
            result = subprocess.run(['node', '-e', script], cwd=ROOT, env=dict(os.environ, HOME=home),
                                    capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_authenticated_navigation_preserves_git_deep_link(self):
        index = (ROOT / 'bindconsole/web/index.html').read_text()
        self.assertIn('src="git.js"', index)
        self.run_js(r'''
const root=make('app');
global.location=window.location={pathname:'/db/',hostname:'localhost',hash:'#/git',replace(hash){this.hash=hash;}};
window.addEventListener=document.addEventListener=()=>{};
document.readyState='loading'; document.documentElement=make('html');
document.getElementById=()=>root;document.querySelectorAll=()=>[];global.setInterval=()=>1;
net.syncCsrf=net.setUnauthorizedHandler=()=>{};
window.__BINDCONSOLE_TOOL__='db';
let authed=false;
handler=(m,p)=>p==='/api/status'?{tool:'db',tools:['ssh','db'],setup_required:false,authenticated:authed}
  :p==='/api/git/repos'?list:detail;
eval(fs.readFileSync('bindconsole/web/app.js','utf8'));
await BC.app.boot();
assert(find('login-submit'));assert(!requests.some(r=>r.url==='/api/git/repos'));
assert.equal(location.hash,'#/git');
authed=true;await BC.app.refreshStatus();BC.app.render();await flush();
const nav=find('nav-git');assert.equal(nav.textContent,'Git 远端');
assert.equal(nav.attrs.href,'/db/#/git');assert.equal(nav.attrs['aria-current'],'page');
assert(requests.some(r=>r.url==='/api/git/repos'));
''')

    def test_registration_clears_bad_paths_and_loads_safe_repository_detail(self):
        self.run_js(r'''
list.repos=[];await mount();await click(find('git-add'));
const field=find('git-path');
field.value='https://someone:synthetic-only@fixture.invalid/repo';
await assert.rejects(form().submit(),e=>!e.message.includes('synthetic-only'));
assert.equal(field.value,'');assert.equal(posts('repos').length,0);
post=()=>{throw Error('raw fixture diagnostic must stay hidden');};
field.value='/fixture/invalid';
await assert.rejects(form().submit(),e=>!e.message.includes('raw fixture'));
assert.equal(field.value,'');
post=()=>detail;field.value=detail.path;await form().submit();
assert.deepEqual(posts('repos').at(-1).body,{path:'/fixture/paper'});
assert(textOf(view).includes(detail.worktrees[1]));assert(textOf(view).includes(fork));
assert(textOf(view).includes('走 SSH key'));assert(textOf(view).includes('macOS'));
assert(!nodes.some(n=>n.tag==='input'&&n.attrs.type==='password'));
''')

    def test_preview_uses_selected_direction_and_bind_only_submits_preview_id(self):
        self.run_js(r'''
await mount();
const actions=descendants(view).filter(n=>n.attrs.testid==='git-configure');
assert.equal(actions.length,3,'shared fetch/push URL should have one action and SSH should have none');
await click(actions[1]);
assert.equal(find('git-http-path').checked,false);
await assert.rejects(form().submit(),e=>e.message.includes('用户名'));
assert.equal(posts('preview').length,0);
find('git-username').value='operator';find('git-http-path').checked=true;
post=(path)=>{assert.equal(path,'/api/git/preview');return preview;};
await form().submit();
assert.deepEqual(posts('preview').at(-1).body,
  {repo_id:'repo1',remote:'origin',direction:'push',index:0,username:'operator',use_http_path:true});
assert.equal(posts('bind').length,0);
const rendered=textOf(form().opts.body);
for(const value of [preview.scope,...preview.affected,...preview.worktrees,...preview.changes,preview.username]) assert(rendered.includes(value),value);
form().close();assert.equal(posts('bind').length,0);
await click(actions[2]);find('git-username').value='operator';await form().submit();
assert.equal(posts('preview').at(-1).body.direction,'fetch');
assert.equal(posts('preview').at(-1).body.remote,'mirror');
post=(path)=>{assert.equal(path,'/api/git/bind');return {...detail,bindings:[binding],
  remotes:[{name:'origin',targets:[target('push',fork,{binding_id:binding.id})]}]};};
await form().submit();
assert.deepEqual(posts('bind').at(-1).body,{preview_id:preview.preview_id});
const page=textOf(view);
for(const value of [binding.login_command,binding.verify_command,'GitHub','PAT','OAuth','本机终端','公开','推送权限']) assert(page.includes(value),value);
assert.equal(posts('test').length,0);
''')

    def test_save_site_and_reuse_ssh_without_password_in_preview(self):
        self.run_js(r'''
await mount();await click(find('git-account-add'));
find('git-site').value='http://code.example';
find('git-account-user').value='dev';
const secret=find('git-account-secret');
secret.value='fixture-only';
await assert.rejects(form().submit(),e=>e.message.includes('HTTP'));
assert.equal(posts('accounts').length,0);
find('git-http-confirm').checked=true;
post=()=>({accounts:[{site:'http://code.example',username:'dev'}]});
await form().submit();
assert.equal(posts('accounts')[0].body.password,'fixture-only');
assert.equal(secret.value,'');assert(!textOf(view).includes('fixture-only'));
const ssh='ssh://dev@code.example:29418/team/r.git';
detail.remotes=[{name:'origin',targets:[target('fetch',ssh,{username:'dev',site:'ssh://code.example:29418',protocol:'ssh'})]}];
await mount();await click(find('git-configure'));
assert.equal(find('git-username').value,'dev');assert.equal(find('git-auth').value,'ssh_key');
await change(find('git-auth'),'ssh_password');
post=()=>({...preview,username:'dev',auth:'ssh_password',site:'ssh://code.example:29418'});
await form().submit();
assert.equal(posts('preview')[0].body.auth,'ssh_password');
assert(!('password' in posts('preview')[0].body));
const s=find('git-bind-secret');s.value='synthetic-only';
post=()=>detail;await form().submit();
assert.equal(posts('bind')[0].body.password,'synthetic-only');
assert.equal(s.value,'');assert(!textOf(view).includes('synthetic-only'));
''')

    def test_read_only_test_and_explicit_unbind_keep_orphan_and_helper_failures_visible(self):
        self.run_js(r'''
detail.bindings=[binding,{...binding,id:'orphan',remote:'removed',url:'https://fixture.invalid/removed.git'}];
detail.remotes[0].targets[1].binding_id=binding.id;
await mount();
assert(textOf(view).includes('removed'));assert(textOf(view).includes('远端已变更或移除'));
assert(!button(view,'git-test-orphan'));
assert.equal(button(view,'git-test-'+binding.id).textContent,'测试读取');
post=(path)=>{assert.equal(path,'/api/git/test');return{status:'readable',readable:true,message:'仅确认远端可读'};};
await click(button(view,'git-test-'+binding.id));
assert.deepEqual(posts('test')[0].body,{repo_id:'repo1',binding_id:binding.id});
assert(textOf(view).includes('仅确认远端可读'));
await click(button(view,'git-unbind-orphan'));
assert(textOf(form().opts.body).includes('钥匙串'));form().close();assert.equal(posts('unbind').length,0);
await click(button(view,'git-unbind-orphan'));
post=()=>{throw new net.APIError('配置已改变，未删除原配置','raw fixture hint');};
await assert.rejects(form().submit(),e=>e.message.includes('配置已改变')&&!e.hint);
post=()=>({...detail,bindings:[binding]});await form().submit();
assert.deepEqual(posts('unbind').at(-1).body,{repo_id:'repo1',binding_id:'orphan'});
assert(!button(view,'git-unbind-orphan'));
detail.remotes[0].targets[1].supported=false;detail.remotes[0].targets[1].reason='缺少 osxkeychain';
await mount();assert(button(view,'git-unbind-'+binding.id));
''')

    def test_unsupported_platform_and_close_during_preview_do_not_enable_mutations(self):
        self.run_js(r'''
list.supported=detail.supported=false;list.message=detail.message='仅支持 macOS';
await mount();assert(textOf(view).includes('仅支持 macOS'));
assert(!descendants(view).some(n=>(n.attrs.testid==='git-configure'||n.attrs.testid==='git-add')&&!n.disabled));
list.supported=detail.supported=true;await mount();
await click(button(view,'git-configure'));find('git-username').value='operator';
let resolve;post=()=>new Promise(done=>{resolve=done;});
const opened=form(),pending=opened.submit();await flush();
for (const fn of cleanups) fn();
assert(opened.modal.isClosed());
resolve(preview);await pending;
assert.equal(form(),opened);assert.equal(posts('bind').length,0);
''')

    def test_terminal_commands_copy_only_the_selected_safe_command_and_hide_on_conflict(self):
        self.run_js(r'''
detail.bindings=[binding];
detail.remotes[0].targets[1].binding_id=binding.id;
const copied=[];
Object.defineProperty(global,'navigator',{value:{clipboard:{writeText:async text=>copied.push(text)}},configurable:true});
await mount();
const copy=button(view,'git-copy-verify');
assert(copy,'a saved binding should offer the noninteractive verification command');
await click(copy);assert.deepEqual(copied,[binding.verify_command]);assert.equal(posts('test').length,0);
Object.assign(binding,{status:'conflict',reason:'用户名配置已被修改',login_command:'',verify_command:''});
await mount();
assert(textOf(view).includes(binding.reason));assert(textOf(view).includes('配置需核对'));
assert(!button(view,'git-test-'+binding.id));assert(!button(view,'git-copy-login'));assert(!button(view,'git-copy-verify'));
assert(button(view,'git-unbind-'+binding.id));
''')

    def test_pasted_remote_credentials_do_not_leave_browser_inputs(self):
        self.run_js(r'''
await mount();
const marker='ghp_'+'SyntheticOnly'.repeat(3);
await click(button(view,'git-configure'));
for(const value of [marker,'https://someone:fixture-only@fixture.invalid','operator:fixture-only','a'.repeat(40)]){
  find('git-username').value=value;
  await assert.rejects(form().submit(),e=>!e.message.includes(value));
  assert.equal(find('git-username').value,'');assert.equal(posts('preview').length,0);
}
form().close();await click(find('git-add'));find('git-path').value='/fixture/'+marker;
await assert.rejects(form().submit(),e=>!e.message.includes(marker));
assert.equal(find('git-path').value,'');assert.equal(posts('repos').length,0);
''')


if __name__ == '__main__':
    unittest.main()
