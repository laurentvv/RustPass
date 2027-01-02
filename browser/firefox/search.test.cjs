"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const createSearch = require("./addon/search.js");
const row = {uuid:"a".repeat(32),title:"Orbit",url:"https://example.test"};
function fixture() {
  const events = {};
  const event = name => ({addListener(fn) { events[name] = fn; }});
  const tab = {id:7,url:"https://example.test/login"};
  const sender = {id:"extension",tab,frameId:0,documentId:"doc",url:tab.url,origin:row.url};
  const messages = [];
  const view = {postMessage:msg=>messages.push(msg)};
  const api = {
    runtime:{id:"extension",onMessage:event("probe")},
    tabs:{query:async()=>[tab],onActivated:event("switch"),onRemoved:event("remove"),onUpdated:event("update")},
    windows:{onFocusChanged:event("focus")},
    scripting:{executeScript:async ({args})=>{
      const result = await events.probe({kind:"rustpass-document",challenge:args[0],origin:row.url},sender);
      return [{frameId:0,result,documentId:sender.documentId}];
    }}
  };
  return {search:createSearch(api),sender,tab,messages,view,events};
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
    return {dataset:{},children:[],value:"",focus(){},addEventListener(k,f){this[k]=f;},
      replaceChildren(){this.children=[];},append(...items){this.children.push(...items);}};
  }
  const document={
    createElement:element, querySelector(k){
      if(!nodes.has(k))nodes.set(k,element());
      return nodes.get(k);
    }
  };
  vm.runInNewContext(fs.readFileSync(__dirname+"/addon/popup.js","utf8"),{
    document,browser:{runtime:{connect:()=>port}}
  });
  receive("connected");
  assert.deepEqual(sent,[]);
  nodes.get("button").onclick();
  assert.deepEqual(sent,["search"]);
  receive({kind:"listing",origin:row.url,rows:[row,{...row,title:"<img>",uuid:"b".repeat(32)}]});
  const input=nodes.get("input"), list=nodes.get("ul");
  assert.equal(list.children.length,2);
  input.value="<img>";
  input.input();
  assert.equal(list.children.length,1);
  assert.equal(list.children[0].children[0].textContent,"<img>");
  assert.deepEqual(sent,["search"]);
  disconnect();
  assert.equal(list.children.length,0);
  assert.equal(input.value,"");
  assert.equal(nodes.get("section").hidden,true);
});
