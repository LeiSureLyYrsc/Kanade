import shutil
import subprocess
from pathlib import Path

import pytest


def test_host_binding_requires_review_and_supports_manual_copy():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for the portal interaction test")
    script = Path(__file__).resolve().parents[1] / "src/kanade/web/account.js"
    harness = r'''
const assert = require('node:assert/strict');
const nodes = {}, writes = [];
function el(id) { return nodes[id] ||= {hidden:true, addEventListener(n,f){this[n]=f},
  setAttribute(){}, removeAttribute(){}, reset(){}, focus(){}, select(){this.selected=true}}; }
const markup = require('node:fs').readFileSync(require('node:path').join(require('node:path').dirname(process.argv[1]), 'account.html'), 'utf8');
const shellIds = new Set(Array.from(markup.matchAll(/\bid="([^"]+)"/g), match => match[1]));
global.document = {readyState:'complete',getElementById:id=>shellIds.has(id)?el(id):null};
global.window = {location:{protocol:'http:'},clearTimeout(){},setTimeout(fn){this.expire=fn}};
global.fetch = async (path, options) => {
  let data = {installations:[]};
  if(path.endsWith('/session')) data={login:'current-user',role:'user',csrf_token:'test-csrf'};
  if(options.method==='POST') {writes.push([path,options]); data={code:'one-time-code',expires_at:Date.now()/1000+60};}
  return {ok:true,status:200,json:async()=>data};
};
require(process.argv[1]);
setImmediate(async()=>{
  assert.equal(el('host-binding').hidden,false);
  el('binding-label').value='Desk host';
  el('binding-key').value=Buffer.alloc(32,1).toString('base64');
  await el('binding-form').submit({preventDefault(){}});
  assert.equal(writes.length,0);
  assert.equal(el('binding-account').textContent,'current-user');
  assert.equal(el('binding-review-key').textContent,el('binding-key').value);
  assert.match(el('binding-fingerprint').textContent,/完整公钥/);
  await el('binding-confirm').click();
  assert.equal(writes.length,1);
  const [path, options]=writes[0];
  assert.equal(path,'/v1/account/web/host-bindings');
  assert.equal(options.headers['X-CSRF-Token'],'test-csrf');
  assert.equal(options.credentials,'same-origin');
  assert.deepEqual(JSON.parse(options.body),{public_key:el('binding-key').value,label:'Desk host'});
  assert.equal(el('binding-code').value,'one-time-code');
  await el('binding-copy').click();
  assert.equal(el('binding-code').selected,true);
  window.expire();
  assert.equal(el('binding-code').value,'');
  assert.equal(el('binding-result').hidden,true);
});
'''
    subprocess.run([node, "-e", harness, str(script)], check=True, timeout=10)
