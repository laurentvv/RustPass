"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const createSearch = require("./addon/search.js");
const row = {uuid:"a".repeat(32),title:"Orbit",url:"https://example.test"};
function fixture() {
  const events = {};
  const event = name => ({addListener(fn) { events[name] = fn; }});
  const tab = {id:7,windowId:4,url:"https://example.test/login"};
  const sender = {id:"extension",tab,frameId:0,documentId:"doc",url:tab.url,origin:row.url};
  const messages = [];
  const view = {postMessage:msg=>messages.push(msg)};
  const api = {
    runtime:{id:"extension",onMessage:event("probe")},
    tabs:{query:async()=>[tab],onActivated:event("switch"),onDetached:event("detach"),onRemoved:event("remove"),onUpdated:event("update")},
    windows:{onFocusChanged:event("focus")},
    scripting:{executeScript:async ({args})=>{
      const result = await events.probe({kind:"rustpass-document",challenge:args[0],origin:row.url},sender);
      return [{frameId:0,result,documentId:sender.documentId}];
    }}
  };
  return {api,search:createSearch(api),sender,tab,messages,view,events};
}
test("only a verified top-level HTTPS document can start a search", async()=>{
  for (const mutation of [
    f=>{f.tab.url="http://example.test";},
    f=>{f.sender.frameId=1;},
    f=>{delete f.sender.documentId;},
    f=>{f.sender.origin="https://other.test";},
    f=>{f.sender.id="other";}
  ]) {
    const f=fixture();
    mutation(f);
    let called=false;
    await f.search.run(f.view,async()=>{called=true;});
    assert.equal(called,false);
    assert.equal(f.messages[0].kind,"failed");
  }
});
test("popup alone receives a strict metadata projection",async()=>{
  const f=fixture();
  await f.search.run(f.view,async origin=>{
    assert.equal(origin,row.url);
    return {success:"true",entries:[row],hash:"not forwarded"};
  });
  assert.deepEqual(f.messages,[{kind:"listing",rows:[row],origin:row.url}]);
  for(const entries of [[{...row,password:"secret"}],[row,row],[{...row,url:row.url+"/private"}],
    [{...row,uuid:"bad"}],Array(5001).fill(row)]) {
    const s=fixture();
    await s.search.run(s.view,async()=>({success:"true",entries}));
    assert.deepEqual(s.messages,[{kind:"failed",reason:"unavailable"}]);
  }
});
test("stale documents and closed views discard late listings",async()=>{
  for(const mutation of [
    f=>{f.sender.documentId="replacement";},f=>f.events.switch(),
    f=>f.events.update(7,{status:"loading"}),f=>f.events.remove(7),
    f=>f.search.clear(f.view),f=>f.search.invalidate()
  ]) {
    const f=fixture();
    await f.search.run(f.view,async()=>{
      mutation(f);
      return {success:"true",entries:[row]};
    });
    assert.ok(f.messages.every(m=>!m.rows));
  }
});

test("site results reject other origins and missing addresses",async()=>{
  for (const url of ["",row.url+":8443","http://example.test"]) {
    const f=fixture();
    await f.search.run(f.view,async()=>({success:"true",entries:[{...row,url}]}),true);
    assert.equal(f.messages[0].kind,"failed");
  }
});

test("popup filters locally and clears results when the connection drops",()=>{
  const vm=require("node:vm");
  const fs=require("node:fs");
  const nodes=new Map();
  const sent=[];
  let receive, disconnect;
  const port={
    onDisconnect:{addListener(fn){disconnect=fn;}},
    onMessage:{addListener(fn){receive=fn;}},
    postMessage:msg=>sent.push(msg)
  };
  function element(){
    return {dataset:{},children:[],value:"",setAttribute(k,v){this[k]=v;},focus(){this.focused=true;},addEventListener(k,f){this[k]=f;},
      replaceChildren(){this.children=[];},append(...items){this.children.push(...items);}};
  }
  const document={
    createElement:element, createElementNS:element, querySelector(k){
      if(!nodes.has(k))nodes.set(k,element());
      return nodes.get(k);
    }
  };
  vm.runInNewContext(fs.readFileSync(__dirname+"/addon/popup.js","utf8"),{
    document,browser:{runtime:{connect:()=>port}}
  });
  receive("connected");
  assert.deepEqual(sent,["site"]);
  const input=nodes.get("#query"), list=nodes.get("#results");
  assert.equal(nodes.get("#pair").hidden,true);
  assert.equal(nodes.get("#search").hidden,false);
  assert.equal(input.focused,true);
  assert.equal(nodes.get("#badge").textContent,"Connected");
  nodes.get("#settings").hidden=true;
  nodes.get("#settings-toggle").onclick();
  assert.equal(nodes.get("#home").hidden,true);
  nodes.get("#back").onclick();
  assert.equal(nodes.get("#home").hidden,false);
  assert.deepEqual(sent,["site"]);
  input.value=" ";
  input.input();
  assert.deepEqual(sent,["site"]);
  input.value="o";
  input.input();
  receive("connected");
  input.value="orb";
  input.input();
  assert.deepEqual(sent,["site"]);
  receive({kind:"listing",origin:row.url,rows:[]});
  assert.equal(list.children.length,0);
  assert.deepEqual(sent,["site","search"]);
  receive({kind:"listing",origin:row.url,rows:[row,{...row,title:"<img>",url:"https://other.example.test",uuid:"b".repeat(32)}]});
  assert.equal(nodes.get("#site").textContent,row.url);
  assert.equal(input.value,"orb");
  assert.equal(list.children.length,1);
  input.value="";
  input.input();
  assert.equal(list.children.length,1);
  assert.equal(nodes.get("#here")["aria-pressed"],"true");
  input.value="example.test";
  input.input();
  assert.equal(list.children.length,2);
  input.value="<img>";
  input.input();
  assert.equal(list.children.length,1);
  assert.equal(list.children[0].children[1].children[0].textContent,"<img>");
  assert.deepEqual(sent,["site","search"]);
  receive({kind:"clear"});
  input.value="o";
  input.input();
  input.value="";
  input.input();
  receive({kind:"listing",origin:row.url,rows:[row]});
  assert.equal(list.children.length,1);
  assert.deepEqual(sent,["site","search","site"]);
  receive({kind:"clear"});
  input.value="orb";
  input.input();
  receive({kind:"listing",origin:row.url,rows:[row]});
  const second = {...row,uuid:"b".repeat(32)};
  receive({kind:"listing",origin:row.url,rows:[row,second]});
  const choice = list.children[1];
  assert.equal(choice.children[1].children[1].children[1].textContent,"· bbbbbbbb");
  assert.equal(choice.children[2].textContent,"Fill once…");
  const icon = choice.children[0];
  assert.deepEqual(icon.children.map(child=>child.class),["key","star"]);
  assert.equal(icon.children[0].children[0].d,list.children[0].children[0].children[0].children[0].d);
  assert.equal(icon["aria-pressed"],"false");
  icon.onclick();
  assert.equal(icon["aria-pressed"],"true");
  nodes.get("#fav").onclick();
  assert.equal(list.children.length,1);
  assert.equal(sent.length,5);
  list.children[0].children[2].onclick();
  assert.equal(sent.length,6);
  assert.equal(sent[5].kind,"fill");
  assert.equal(sent[5].uuid,second.uuid);
  assert.equal(list.children.length,0);
  receive({kind:"fillFailed"});
  assert.equal(nodes.get("#search").hidden,false);
  nodes.get("#fav").onclick();
  assert.equal(list.children.length,0);
  assert.equal(sent.length,7);
  nodes.get("#here").onclick();
  assert.equal(sent[6],"site");
  receive({kind:"listing",origin:row.url,rows:[row]});
  assert.equal(list.children.length,1);
  nodes.get("#widen").onclick();
  assert.equal(sent[7],"search");
  receive({kind:"listing",origin:row.url,rows:[row,{...second,url:row.url+":8443"}]});
  assert.equal(list.children.length,2);
  assert.equal(sent.length,8);
  nodes.get("#here").onclick();
  assert.equal(list.children.length,1);
  input.value="orb";
  input.input();
  assert.equal(list.children.length,2);
  assert.equal(sent.length,8);
  receive({kind:"clear"});
  for (const scope of ["here","all","here"]) {
    nodes.get("#"+scope).onclick();
    receive({kind:"failed",reason:"disabled"});
    assert.equal(nodes.get("#badge").textContent,"Connected");
    assert.match(nodes.get("#notice").textContent,/Enable Vault search/);
    assert.equal(list.children.length,0);
  }
  assert.deepEqual(sent.slice(-3),["site","search","site"]);
  receive({kind:"waiting",request:"current"});
  assert.equal(nodes.get("#search").hidden,true);
  assert.equal(nodes.get("#cancel-fill").hidden,false);
  assert.match(nodes.get("#detail").textContent,/RustPass/);
  const count=sent.length;
  nodes.get("#all").onclick();
  assert.equal(sent.length,count);
  nodes.get("#cancel-fill").onclick();
  assert.equal(sent.at(-1).kind,"cancelFill");
  assert.equal(sent.at(-1).request,"current");
  receive("connected");
  assert.equal(sent.at(-1),"site");
  assert.equal(nodes.get("#cancel-fill").hidden,true);
  receive({kind:"fillFailed"});
  assert.equal(sent.length,count+2);
  receive("unpaired");
  assert.equal(nodes.get("#pair").hidden,false);
  assert.equal(nodes.get("#search").hidden,true);
  disconnect();
  assert.equal(nodes.get("#retry").hidden,false);
  assert.equal(list.children.length,0);
  assert.equal(input.value,"");
  assert.equal(nodes.get("#search").hidden,true);
});

async function setupFill() {
  const f = fixture();
  const probe = f.api.scripting.executeScript;
  f.inserted = [];
  f.api.scripting.executeScript = async request => {
    if (!request.target.documentIds) return probe(request);
    assert.deepEqual(request.target.documentIds, ["doc"]);
    const port = {
      name:"fill:" + request.args[0], sender:f.sender,
      onDisconnect:{addListener(fn){f.lost=fn;}},
      onMessage:{addListener(fn){f.send=fn;}},
      disconnect(){f.closed=true;},
      postMessage(msg){
        if (msg.kind === "check") f.send("ready");
        else f.inserted.push(msg);
      }
    };
    f.search.attach(port);
    f.send("prepared");
    return [{frameId:0,documentId:"doc",result:true}];
  };
  await f.search.run(f.view,async()=>({success:"true",entries:[row]}));
  return f;
}

const synthetic = {uuid:row.uuid,login:"test-user",password:"synthetic-password"};
test("one selection survives popup closure and desktop focus without exposing secrets",async()=>{
  const f = await setupFill();
  let count = 0;
  const request = async (origin,live,id) => {
    count++;
    assert.equal(origin,row.url);
    assert.equal(id,row.uuid);
    f.search.clear(f.view);
    f.events.focus(-1);
    f.events.focus(4);
    f.events.switch({windowId:4,tabId:7});
    assert.ok(live());
    return {success:"true",entries:[synthetic]};
  };
  await f.search.fill(f.view,row.uuid,request);
  await f.search.fill(f.view,row.uuid,request);
  assert.equal(count,1);
  assert.deepEqual(f.inserted,[{kind:"insert",login:synthetic.login,password:synthetic.password}]);
  assert.ok(!JSON.stringify(f.messages).includes(synthetic.password));
});

test("repeated Spaces changes can activate tabs in other windows during review",async()=>{
  const f = await setupFill();
  let pending = false;
  await f.search.fill(f.view,row.uuid,async(_,live)=>{
    for (const id of [5,6,5]) {
      f.events.focus(-1);
      f.events.focus(id);
      f.events.switch({windowId:id,tabId:id+10});
      f.events.focus(-1);
      f.events.switch({windowId:4,tabId:7});
      f.events.focus(4);
    }
    pending = live();
    return {success:"true",entries:[synthetic]};
  });
  assert.equal(pending,true);
  assert.equal(f.inserted.length,1);
});

test("check unrelated activation reports against the requesting window before delivery",async()=>{
  for (const mode of ["stale","active","missing","error","switch back","disconnect"]) {
    const f = await setupFill();
    let release;
    const query = f.api.tabs.query;
    const waiting = f.search.fill(f.view,row.uuid,async()=>{
      f.api.tabs.query = options => {
        if (options.windowId !== 4 || !options.active) return query(options);
        return new Promise((resolve,reject)=>{
          release = () => {
            if (mode === "error") reject(Error("closed"));
            else if (mode === "missing") resolve([]);
            else resolve([{...f.tab,id:mode === "active" ? 8 : 7}]);
          };
        });
      };
      f.events.switch({windowId:4,previousTabId:9,tabId:8});
      return {success:"true",entries:[synthetic]};
    });
    await new Promise(resolve=>setImmediate(resolve));
    assert.deepEqual(f.inserted,[]);
    assert.equal(typeof release,"function");
    if (mode === "switch back") {
      f.events.switch({windowId:4,previousTabId:7,tabId:8});
      f.events.switch({windowId:4,previousTabId:8,tabId:7});
    }
    if (mode === "disconnect") f.search.invalidate();
    release();
    await waiting;
    assert.equal(f.inserted.length,mode === "stale" ? 1 : 0,mode);
  }
});

test("focus reports alone do not shorten a 60 second desktop review",async t=>{
  t.mock.timers.enable({apis:["Date","setTimeout"]});
  const f = await setupFill();
  f.api.tabs.get = async id => ({...f.tab,id,active:true});
  let alive;
  await f.search.fill(f.view,row.uuid,async(_,live)=>{
    for (let i=0;i<59;i++) {
      f.events.focus(-1);
      f.events.switch({windowId:4,previousTabId:7,tabId:8});
      await new Promise(resolve=>setImmediate(resolve));
      f.events.focus(4);
      t.mock.timers.tick(1000);
    }
    alive = live();
    return {success:"true",entries:[synthetic]};
  });
  assert.equal(alive,true);
  assert.equal(f.inserted.length,1);
});

test("real tab changes stop the job even while Firefox lacks focus",async()=>{
  const f = await setupFill();
  f.api.tabs.get = async()=>({...f.tab,active:false});
  await f.search.fill(f.view,row.uuid,async()=>{
    f.events.focus(-1);
    f.events.switch({windowId:4,previousTabId:7,tabId:8});
    return {success:"true",entries:[synthetic]};
  });
  assert.deepEqual(f.inserted,[]);
});

test("a reported switch away from the target cancels even on immediate return",async()=>{
  const f = await setupFill();
  const badges = [];
  f.api.action = {setBadgeText:async({text})=>badges.push(text)};
  await f.search.fill(f.view,row.uuid,async()=>{
    f.events.switch({windowId:4,previousTabId:7,tabId:8});
    f.events.switch({windowId:4,previousTabId:8,tabId:7});
    return {success:"true",entries:[synthetic]};
  });
  assert.deepEqual(f.inserted,[]);
  assert.deepEqual(badges,[]);
  assert.equal(f.search.takeFailure(),"original tab deactivated");
  assert.deepEqual(badges,[]);
});

test("Spaces focus detour waits for the original window without retargeting",async()=>{
  for (const action of ["return","switch","other","cancel"]) {
    const f = await setupFill();
    let pending;
    const result = f.search.fill(f.view,row.uuid,async(_,live)=>{
      f.events.focus(5);
      f.events.focus(-1);
      pending = live();
      return {success:"true",entries:[synthetic]};
    });
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(pending,true);
    assert.deepEqual(f.inserted,[]);
    if (action === "switch") f.events.switch({windowId:4,tabId:8});
    if (action === "other") f.events.focus(6);
    if (action === "cancel") f.search.invalidate();
    f.events.focus(4);
    await result;
    assert.equal(f.inserted.length,action === "return" ? 1 : 0);
  }
});

test("approval expires without delivery if the original window never returns",async t=>{
  const f = await setupFill();
  t.mock.timers.enable({apis:["setTimeout"]});
  const result = f.search.fill(f.view,row.uuid,async()=>{
    f.events.focus(5);
    return {success:"true",entries:[synthetic]};
  });
  await new Promise(resolve=>setImmediate(resolve));
  t.mock.timers.tick(12000);
  await result;
  f.events.focus(4);
  assert.equal(f.search.takeFailure(),"window");
  assert.deepEqual(f.inserted,[]);
});

test("discard a late approval on navigation, switch, form loss or disconnect",async()=>{
  for (const change of [
    f=>f.events.update(7,{status:"loading"}),
    f=>f.events.switch(),
    f=>f.events.switch({windowId:4,tabId:8}),
    f=>{f.events.focus(5);f.events.switch({windowId:4,tabId:8});f.events.focus(4);},
    f=>f.events.switch({windowId:5,tabId:7}),
    f=>f.events.detach(7,{oldWindowId:4}),
    f=>f.events.update(7,{frozen:true}),
    f=>{f.tab.windowId=5;},
    f=>f.lost(),
    f=>f.search.invalidate(),
    f=>{f.sender.documentId="other";}
  ]) {
    const f = await setupFill();
    await f.search.fill(f.view,row.uuid,async()=>{
      change(f);
      return {success:"true",entries:[synthetic]};
    });
    assert.deepEqual(f.inserted,[]);
    assert.equal(f.closed,true);
    assert.ok(f.search.takeFailure());
    assert.equal(f.search.takeFailure(),undefined);
  }
});

test("reject unknown selections, cancellation, duplicate rows and substituted IDs",async()=>{
  for (const result of [
    {errorCode:"7"}, {success:"true",entries:[synthetic,synthetic]},
    {success:"true",entries:[{...synthetic,uuid:"b".repeat(32)}]}
  ]) {
    const f = await setupFill();
    let calls = 0;
    const request = async()=>{calls++;return result;};
    await f.search.fill(f.view,"b".repeat(32),request);
    assert.equal(calls,0);
    await f.search.fill(f.view,row.uuid,request);
    assert.equal(calls,1);
    assert.deepEqual(f.inserted,[]);
  }
});

test("desktop expiry is distinct from cancellation and never delivers a login",async()=>{
  for (const [error,reason] of [
    ["Approval expired","approval expired (60 s)"],
    ["User rejected the request","cancelled"]
  ]) {
    const f=await setupFill();
    await f.search.fill(f.view,row.uuid,async()=>({errorCode:"7",error}));
    assert.deepEqual(f.inserted,[]);
    assert.equal(f.search.takeFailure(),reason);
  }
});

test("listing grants are site-only and must name listed rows",async()=>{
  const f=fixture();
  await f.search.run(f.view,async()=>({success:"true",entries:[row],grants:[row.uuid]}),true);
  assert.deepEqual(f.messages,[{kind:"listing",rows:[row],origin:row.url,grants:[row.uuid]}]);
  for (const grants of [[row.uuid,"bad"],["b".repeat(32)],"not-array"]) {
    const s=fixture();
    await s.search.run(s.view,async()=>({success:"true",entries:[row],grants}),true);
    assert.deepEqual(s.messages,[{kind:"failed",reason:"unavailable"}]);
  }
});

async function setupGrantedFill(grants, siteOnly = true) {
  const f = fixture();
  const probe = f.api.scripting.executeScript;
  f.inserted = [];
  f.api.scripting.executeScript = async request => {
    if (!request.target.documentIds) return probe(request);
    const port = {
      name:"fill:" + request.args[0], sender:f.sender,
      onDisconnect:{addListener(fn){f.lost=fn;}},
      onMessage:{addListener(fn){f.send=fn;}},
      disconnect(){f.closed=true;},
      postMessage(msg){
        if (msg.kind === "check") f.send("ready");
        else f.inserted.push(msg);
      }
    };
    f.search.attach(port);
    f.send("prepared");
    return [{frameId:0,documentId:"doc",result:true}];
  };
  await f.search.run(f.view,async()=>({success:"true",entries:[row],grants}),siteOnly);
  return f;
}

test("remembered site fill skips approval mode only for a granted site row",async()=>{
  const granted=await setupGrantedFill([row.uuid],true);
  let seenArgs;
  await granted.search.fill(granted.view,row.uuid,async(...args)=>{
    seenArgs=args;
    return {success:"true",entries:[synthetic]};
  },true);
  assert.equal(seenArgs[2],row.uuid);
  assert.equal(seenArgs[3],undefined);
  assert.equal(seenArgs[4],true);
  assert.ok(!granted.messages.some(m=>m.kind==="approval"));
  assert.deepEqual(granted.inserted,[{kind:"insert",login:synthetic.login,password:synthetic.password}]);

  // No grant for the row in a valid site listing, or a click outside site scope
  // (siteFlag false uses the active listing): falls back to by-uuid approval.
  for (const [grants,siteOnly,siteFlag] of [
    [[],true,true], [[row.uuid],true,false]
  ]) {
    const f=await setupGrantedFill(grants,siteOnly);
    let seen;
    await f.search.fill(f.view,row.uuid,async(...args)=>{
      seen=args;
      return {success:"true",entries:[synthetic]};
    },siteFlag);
    assert.equal(seen[4],false);
    assert.equal(typeof seen[3],"function");
    assert.ok(f.messages.some(m=>m.kind==="approval"));
  }

  // A site-scoped click without any verified site listing fails closed (fillFailed,
  // popup resets and re-lists) instead of silently switching to by-uuid approval.
  const noSite = await setupGrantedFill([row.uuid],false);
  let called = false;
  await noSite.search.fill(noSite.view,row.uuid,async()=>{
    called = true;
    return {success:"true",entries:[synthetic]};
  },true);
  assert.equal(called,false);
  assert.deepEqual(noSite.inserted,[]);
  assert.ok(noSite.messages.some(m=>m.kind==="fillFailed"));
  assert.ok(!noSite.messages.some(m=>m.kind==="approval"));
});

test("remembered site fill never uses review focus detours or delivers on refusal",async()=>{
  const away=await setupGrantedFill([row.uuid],true);
  await away.search.fill(away.view,row.uuid,async()=>{
    away.events.focus(5);
    away.events.focus(-1);
    return {success:"true",entries:[synthetic]};
  },true);
  assert.deepEqual(away.inserted,[]);
  assert.ok(away.search.takeFailure());

  const refused=await setupGrantedFill([row.uuid],true);
  await refused.search.fill(refused.view,row.uuid,async()=>({errorCode:"7",error:"Approval required"}),true);
  assert.deepEqual(refused.inserted,[]);
  assert.equal(refused.search.takeFailure(),"grant unavailable");
});

test("popup labels Fill only for granted exact-origin rows in This site",()=>{
  const vm=require("node:vm");
  const fs=require("node:fs");
  const nodes=new Map(), sent=[];
  let receive;
  const port={onDisconnect:{addListener(){}},onMessage:{addListener(fn){receive=fn;}},postMessage:msg=>sent.push(msg)};
  function element(){
    return {dataset:{},children:[],value:"",setAttribute(k,v){this[k]=v;},focus(){},addEventListener(k,f){this[k]=f;},
      replaceChildren(){this.children=[];},append(...items){this.children.push(...items);}};
  }
  const document={
    createElement:element, createElementNS:element, querySelector(k){
      if(!nodes.has(k))nodes.set(k,element());
      return nodes.get(k);
    }
  };
  vm.runInNewContext(fs.readFileSync(__dirname+"/addon/popup.js","utf8"),{
    document,browser:{runtime:{connect:()=>port}}
  });
  const list=nodes.get("#results");
  receive("connected");
  receive({kind:"listing",origin:row.url,rows:[row],grants:[row.uuid]});
  assert.equal(list.children[0].children[2].textContent,"Fill");

  // Typing switches to All logins and renders Fill once… even for a granted uuid.
  nodes.get("#query").value="orb";
  nodes.get("#query").input();
  receive({kind:"listing",origin:row.url,rows:[row],grants:[row.uuid]});
  assert.equal(list.children[0].children[2].textContent,"Fill once…");
  list.children[0].children[2].onclick();
  assert.equal(sent.at(-1).kind,"fill");
  assert.equal(sent.at(-1).uuid,row.uuid);
  assert.equal(sent.at(-1).site,undefined);

  // A fresh This-site listing for the granted pair shows Fill and sends the site flag.
  receive({kind:"fillFailed"});
  receive({kind:"listing",origin:row.url,rows:[row],grants:[row.uuid]});
  assert.equal(list.children[0].children[2].textContent,"Fill");
  list.children[0].children[2].onclick();
  assert.equal(sent.at(-1).kind,"fill");
  assert.equal(sent.at(-1).uuid,row.uuid);
  assert.equal(sent.at(-1).site,true);
});

test("switching to All logins and back to This site keeps Fill labels",()=>{
  const vm=require("node:vm");
  const fs=require("node:fs");
  const nodes=new Map(), sent=[];
  let receive;
  const port={onDisconnect:{addListener(){}},onMessage:{addListener(fn){receive=fn;}},postMessage:msg=>sent.push(msg)};
  function element(){
    return {dataset:{},children:[],value:"",setAttribute(k,v){this[k]=v;},focus(){},addEventListener(k,f){this[k]=f;},
      replaceChildren(){this.children=[];},append(...items){this.children.push(...items);}};
  }
  const document={
    createElement:element, createElementNS:element, querySelector(k){
      if(!nodes.has(k))nodes.set(k,element());
      return nodes.get(k);
    }
  };
  vm.runInNewContext(fs.readFileSync(__dirname+"/addon/popup.js","utf8"),{
    document,browser:{runtime:{connect:()=>port}}
  });
  const list=nodes.get("#results");
  receive("connected");
  receive({kind:"listing",origin:row.url,rows:[row],grants:[row.uuid]});
  assert.equal(list.children[0].children[2].textContent,"Fill");

  // All logins listing carries no grants field at all and must not wipe site grants.
  nodes.get("#all").onclick();
  assert.equal(sent.at(-1),"search");
  receive({kind:"listing",origin:row.url,rows:[row]});
  assert.equal(list.children[0].children[2].textContent,"Fill once…");

  // Back to This site: requestListing reuses rows (full is true), label must be Fill again.
  nodes.get("#here").onclick();
  assert.equal(list.children.length,1);
  assert.equal(list.children[0].children[2].textContent,"Fill");
  list.children[0].children[2].onclick();
  assert.equal(sent.at(-1).site,true);

  // Clearing a typed search back to This site filters locally with the same label.
  receive("connected");
  receive({kind:"listing",origin:row.url,rows:[row],grants:[row.uuid]});
  nodes.get("#query").value="orb";
  nodes.get("#query").input();
  receive({kind:"listing",origin:row.url,rows:[row]});
  assert.equal(list.children[0].children[2].textContent,"Fill once…");
  nodes.get("#query").value="";
  nodes.get("#query").input();
  assert.equal(list.children.length,1);
  assert.equal(list.children[0].children[2].textContent,"Fill");
});

test("real popup.js and search.js keep silent Fill aligned after All logins round trip", async()=>{
  const vm = require("node:vm"), fs = require("node:fs");
  const f = await setupGrantedFill([row.uuid],true);
  const nodes = new Map();
  let receive;
  let chain = Promise.resolve();
  const lookupArgs = [], fillRequests = [];
  async function handle(msg) {
    if (msg === "site") {
      await f.search.run(f.view,async()=>({success:"true",entries:[row],grants:[row.uuid]}),true);
    } else if (msg === "search") {
      await f.search.run(f.view,async()=>({success:"true",entries:[row]}),false);
    } else if (msg?.kind === "fill") {
      fillRequests.push(msg);
      await f.search.fill(f.view,msg.uuid,(...args)=>{
        lookupArgs.push(args);
        return Promise.resolve({success:"true",entries:[synthetic]});
      },msg.site === true);
    }
  }
  const port = {
    onDisconnect:{addListener(){}},
    onMessage:{addListener(fn){receive = fn;}},
    postMessage(msg){ chain = chain.then(()=>handle(msg)); }
  };
  function element(){
    return {dataset:{},children:[],value:"",setAttribute(k,v){this[k]=v;},focus(){},addEventListener(k,f){this[k]=f;},
      replaceChildren(){this.children=[];},append(...items){this.children.push(...items);}};
  }
  const document = {
    createElement:element, createElementNS:element, querySelector(k){
      if(!nodes.has(k))nodes.set(k,element());
      return nodes.get(k);
    }
  };
  vm.runInNewContext(fs.readFileSync(__dirname+"/addon/popup.js","utf8"),{
    document,browser:{runtime:{connect:()=>port}}
  });
  f.view.postMessage = msg => receive(msg);
  const settle = async()=>{ await chain; await new Promise(r=>setImmediate(r)); await chain; };
  const list = nodes.get("#results");

  receive("connected");
  await settle();
  assert.equal(list.children[0].children[2].textContent,"Fill");

  // Round trip through All logins, then back to This site.
  nodes.get("#all").onclick();
  await settle();
  assert.equal(list.children[0].children[2].textContent,"Fill once…");

  nodes.get("#here").onclick();
  assert.equal(list.children.length,1);
  await settle();
  assert.equal(list.children[0].children[2].textContent,"Fill");

  list.children[0].children[2].onclick();
  await settle();
  assert.equal(fillRequests.length,1);
  assert.equal(JSON.stringify(fillRequests[0]),JSON.stringify({kind:"fill",uuid:row.uuid,site:true}));
  assert.equal(lookupArgs.length,1);
  assert.equal(lookupArgs[0][4],true);
  assert.equal(lookupArgs[0][3],undefined);
  assert.deepEqual(f.inserted,[{kind:"insert",login:synthetic.login,password:synthetic.password}]);
});

