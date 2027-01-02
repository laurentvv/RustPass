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
    postMessage(){},disconnect(){events.closed=true;}};
  const hooks = {addEventListener(k,v){events[k]=v;},removeEventListener(){}};
  const window = {...hooks,origin};
  window.top=window;
  const document = {...hooks,baseURI:href,visibilityState:"visible",
    querySelectorAll:selector=>selector==="input"?[login,password]:[password]};
  const run = vm.runInNewContext("(" + prepare.toString() + ")",{
    URL,Event,window,document,location:{href},HTMLInputElement:Input,
    MutationObserver:class {observe(){} disconnect(){}},browser:{runtime:{connect:()=>port}}
  });
  return {form,login,password,events,run:()=>run("test",origin,href)};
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
  for(const invalidate of [e=>e.pagehide(),e=>e.pageshow({persisted:true}), (e,f)=>e.input({target:f.login})]){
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
