"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const prepare = require("./addon/fill.js");
function fixture(action="/login") {
  const origin = "https://example.test", href = origin + "/start";
  const events = {};
  const form = {getAttribute:()=>form.action, action, querySelector:()=>null};
  class Input {
    constructor(type) { this.form=form; this.type=type; }
    matches(){return false;}
    checkVisibility(){return true;}
    getClientRects(){return [1];}
    set value(value){this.filled=value;}
    dispatchEvent(){}
  }
  const password = new Input("password"), login = new Input("email");
  const port = {onDisconnect:{addListener(){}},onMessage:{addListener(fn){events.receive=fn;}},
    postMessage(msg){events.last=msg;},disconnect(){events.closed=true;}};
  const hooks = {addEventListener(k,v){events[k]=v;},removeEventListener(){}};
  const window = {...hooks,origin};
  window.top=window;
  const document = {...hooks,baseURI:href,visibilityState:"visible",
    querySelectorAll:selector=>selector==="[formaction]" ? document.overrides || [] :
      selector==="input"?[login,password]:[password]};
  const run = vm.runInNewContext("(" + prepare.toString() + ")",{
    URL,Event,window,document,location:{href},HTMLInputElement:Input,
    MutationObserver:class {observe(){} disconnect(){}},browser:{runtime:{connect:()=>port}}
  });
  return {form,login,password,events,document,run:()=>run("test",origin,href)};
}
const insert = {kind:"insert",login:"alice",password:"synthetic"};
test("require a stable same-origin form, including at insertion",()=>{
  for(const action of ["https://other.test/","https://example.test:8443","http://example.test"]) {
    assert.equal(fixture(action).run(),false);
    const f=fixture();
    assert.ok(f.run());
    f.form.action=action;
    f.events.receive(insert);
    assert.equal(f.password.filled,undefined);
  }
});
test("consume the form once and discard after page suspension or edits",()=>{
  for(const invalidate of [e=>e.freeze(),e=>e.pagehide(),e=>e.pageshow({persisted:true}), (e,f)=>e.input({target:f.login})]){
    const f=fixture();
    assert.ok(f.run());
    invalidate(f.events,f);
    f.events.receive(insert);
    assert.equal(f.password.filled,undefined);
  }
  const f=fixture();
  assert.ok(f.run());
  f.events.receive(insert);
  f.events.receive({...insert,password:"duplicate"});
  assert.equal(f.login.filled,"alice");
  assert.equal(f.password.filled,"synthetic");
});

test("covering Firefox preserves approval but never inserts into a hidden document",()=>{
  const f=fixture();
  assert.ok(f.run());
  f.document.visibilityState="hidden";
  f.events.visibilitychange();
  assert.ok(!f.events.closed);
  f.events.receive({kind:"check"});
  assert.equal(f.events.last,"prepared");
  f.document.visibilityState="visible";
  f.events.visibilitychange();
  assert.equal(f.events.last,"ready");
  f.events.receive(insert);
  assert.equal(f.password.filled,"synthetic");

  const hidden=fixture();
  assert.ok(hidden.run());
  hidden.document.visibilityState="hidden";
  hidden.events.receive(insert);
  assert.equal(hidden.password.filled,undefined);
});

test("suspension or a changed form while covered invalidates a waiting fill",()=>{
  for (const change of [f=>f.events.freeze(),f=>f.events.pagehide(),f=>{f.form.action="/other";}]) {
    const f=fixture();
    assert.ok(f.run());
    f.document.visibilityState="hidden";
    f.events.receive({kind:"check"});
    change(f);
    f.document.visibilityState="visible";
    f.events.visibilitychange();
    assert.equal(f.events.closed,true);
    assert.equal(f.events.last,"prepared");
  }
});

test("check alternate submit controls outside the form before and after approval",()=>{
  const f=fixture();
  f.document.overrides=[{form:f.form}];
  assert.equal(f.run(),false);
  const g=fixture();
  g.document.overrides=[{form:{}}];
  assert.ok(g.run());
  g.document.overrides.push({form:g.form});
  g.events.receive(insert);
  assert.equal(g.login.filled,undefined);
  assert.equal(g.password.filled,undefined);
});
