"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const nacl = require("./addon/nacl-fast.js");
const flush = () => new Promise(resolve => setImmediate(resolve));

function start(records = new Map()) {
  const h = {hash:"a".repeat(64), calls:[], states:[], connections:0};
  const event = name => ({addListener(listener) { h[name] = listener; }});
  const store = {
    load: async hash => records.get(hash),
    save: async entry => records.set(entry.hash, entry),
    remove: async hash => records.delete(hash)
  };
  const browser = {
    runtime: {
      id:"addon", getURL:path => path, onConnect:event("view"),
      connectNative(name) {
        assert.equal(name, "org.rustpass.browser");
        return {onDisconnect:event("disconnect"), onMessage:event("message"), disconnect(){}};
      }
    },
    tabs:{onActivated:event("activate")}, windows:{onFocusChanged:event("focus")},
    alarms:{onAlarm:event("wake"), create(){}, clear(){}}
  };
  function rustPassChannel() {
    return {
      async start() { h.connections++; if (h.down) throw Error("offline"); },
      close(){},
      async call(action, args) {
        h.calls.push(action);
        if (action==="get-logins") h.siteArgs=args;
        if (h.paused === action) await new Promise(resolve => { h.release = resolve; });
        if (h.error) return {errorCode:h.error,error:h.detail};
        const id = "b".repeat(32);
        if (action === "associate" && h.wait) await h.wait;
        if (action === "test-associate") assert.equal(args.id,id);
        return {hash:h.hash, id, success:h.revoke && action === "test-associate" ? "false" : "true"};
      }
    };
  }
  vm.runInNewContext(fs.readFileSync(__dirname+"/addon/background.js","utf8"), {
    createVaultSearch:()=>({invalidate(){h.invalidated=true;},clear(){},fill(view,uuid,lookup,site){
      h.invalidated=false;
      return h.fill=lookup("https://example.test",()=>!h.invalidated,uuid,()=>{},site).then(async result=>{
        if (h.awaitWindow) await new Promise(resolve=>{h.resume=resolve;});
        return result;
      });
    },run(view,lookup){
      h.search=lookup("https://example.test",()=>true);
    }}),
    browser, nacl, indexedDB:{}, crypto, createPairingStore:()=>store, rustPassChannel,
    btoa, clearTimeout(){}, setTimeout(fn,ms){h.tick=fn; h.ms=ms;}
  });
  h.open=()=>h.view({sender:{id:"addon",url:"popup.html"}, name:"status", onMessage:event("click"),
    onDisconnect:event("close"), postMessage:state => h.states.push(state)});
  h.open();
  return h;
}

test("MV3 uses temporary tab access without persistent site access", () => {
  const m = require("./addon/manifest.json");
  assert.equal(m.manifest_version,3);
  assert.deepEqual(Object.keys(m.background), ["scripts"]);
  assert.ok(m.background.scripts.includes("background.js"));
  assert.deepEqual(m.permissions,["nativeMessaging","alarms","activeTab","scripting"]);
  assert.equal(m.content_scripts,undefined);
  assert.equal(m.host_permissions,undefined);
});

test("only explicit pairing persists, wake and event-page restart validate again",async()=>{
  const records = new Map();
  const h = start(records);
  await flush();
  assert.deepEqual(h.calls,["get-databasehash"]);
  h.click("pair"); await flush();
  assert.equal(h.states.at(-1),"connected");
  h.disconnect();
  assert.equal(h.ms,1000);
  h.wake({name:"rustpass-reconnect"}); await flush();
  assert.equal(h.connections,2);
  assert.equal(h.calls.at(-1),"test-associate");
  const next = start(records); await flush();
  assert.equal(next.states.at(-1),"connected");
  assert.deepEqual(next.calls,["get-databasehash","test-associate"]);
  next.revoke=true;
  next.activate(); await flush();
  assert.equal(next.states.at(-1),"revoked");
  assert.equal(records.size,0);
  next.tick(); await flush();
  assert.ok(!next.calls.includes("associate"));
});

test("Pair clicked while the popup is checking is not dropped",async()=>{
  const records=new Map(), h=start(records);
  await flush();
  assert.equal(h.states.at(-1),"unpaired");
  h.paused="get-databasehash";
  h.activate(); await flush();
  h.click("pair"); await flush();
  assert.equal(h.calls.filter(c=>c==="associate").length,0);
  h.paused=null; h.release(); await flush();
  assert.equal(h.states.at(-1),"connected");
  assert.equal(records.size,1);
  assert.equal(h.calls.filter(c=>c==="associate").length,1);
});

test("Pair after revoked pairing starts immediately without waiting for the retry timer",async()=>{
  const hash="a".repeat(64);
  const records=new Map([[hash,{hash,id:"b".repeat(32),key:"k"}]]);
  const h=start(records);
  h.revoke=true; await flush();
  assert.equal(h.states.at(-1),"revoked");
  assert.equal(records.size,0);
  h.revoke=false;
  h.click("pair"); await flush();
  assert.equal(h.states.at(-1),"connected");
  assert.deepEqual(h.calls.slice(-2),["associate","test-associate"]);
  assert.equal(records.size,1);
});

test("loss, locked vault and refusal reset the channel with capped backoff",async()=>{
  const h=start(); await flush();
  h.error="1"; h.tick(); await flush();
  assert.equal(h.states.at(-1),"locked");
  h.error="15"; h.tick(); await flush();
  assert.equal(h.states.at(-1),"offline");
  h.down=true;
  for (const ms of [4000,8000,16000,32000,60000,60000]) {
    h.tick(); await flush(); assert.equal(h.ms,ms);
  }
  h.down=false; h.error=null; h.focus(2); await flush();
  assert.equal(h.states.at(-1),"unpaired");
  h.disconnect(); assert.equal(h.ms,1000);
});

test("losing a pending approval never replays or saves it",async()=>{
  const records=new Map(), h=start(records); await flush();
  let release;
  h.wait=new Promise(resolve=>{release=resolve});
  h.click("pair"); await flush();
  assert.equal(h.states.at(-1),"approving");
  h.disconnect(); h.tick(); release(); await flush();
  assert.equal(h.states.at(-1),"unpaired");
  assert.equal(records.size,0);
  assert.equal(h.calls.filter(c=>c==="associate").length,1);
});

for (const action of ["associate","get-logins"]) {
  test("transport timeout for " + action + " without a selected UUID", async () => {
    const timers = new Map();
    let disconnect, exchange;
    const event = {addListener(){}};
    const port = {
      onDisconnect:{addListener(fn){disconnect=fn;}},
      onMessage:event, postMessage(){}, disconnect(){}
    };
    const browser = {
      runtime:{connectNative:()=>port,onConnect:event},
      tabs:{onActivated:event}, windows:{onFocusChanged:event},
      alarms:{clear(){},create(){},onAlarm:event}
    };
    vm.runInNewContext(fs.readFileSync(__dirname+"/addon/background.js","utf8"), {
      createVaultSearch:()=>({invalidate(){},clear(){}}),
      browser, nacl, indexedDB:{}, crypto, createPairingStore:()=>({}),
      rustPassChannel(_,send) {
        exchange=send;
        return {start:()=>new Promise(()=>{}),close(){}};
      },
      setTimeout(fn,ms){timers.set(fn,ms); return fn;},
      clearTimeout(fn){timers.delete(fn);}
    });
    const pending = exchange({action});
    assert.deepEqual([...timers.values()],action === "associate" ? [] : [8000]);
    disconnect();
    await assert.rejects(pending,/Disconnected/);
    assert.deepEqual([...timers.values()],[1000]);
  });
}

test("site lookup and polling never request the full vault listing",async()=>{
  const h=start();
  await flush();
  h.click("pair");
  await flush();
  h.tick();
  await flush();
  assert.ok(!h.calls.includes("get-database-entries"));
  h.click("site");
  await h.search;
  assert.equal(h.siteArgs.url,"https://example.test");
  assert.equal(h.siteArgs.submitUrl,h.siteArgs.url);
  assert.ok(!h.calls.includes("get-database-entries"));
  h.click("search");
  await h.search;
  assert.equal(h.calls.filter(a=>a==="get-database-entries").length,1);
});

test("disabled vault search keeps the pairing online across scope changes", async()=>{
  const h=start();
  await flush();
  h.click("pair");
  await flush();
  h.error="15";
  h.detail="Search unavailable";
  const before=h.states.length;
  for (const action of ["site","search","site"]) {
    h.click(action);
    assert.equal((await h.search).error,h.detail);
    assert.equal(h.states.length,before);
    assert.equal(h.states.at(-1),"connected");
  }
  assert.deepEqual(h.calls.slice(-3),["get-logins","get-database-entries","get-logins"]);
  h.error=null;
  h.click("search");
  assert.equal((await h.search).success,"true");
  assert.equal(h.connections,1);
});

test("listing loss closes the channel without replaying a denied search", async()=>{
  for (const action of ["site","search"]) {
    for (const code of ["1","15"]) {
      const h=start();
      await flush();
      h.click("pair");
      await flush();
      h.error=code;
      h.click(action);
      await h.search;
      assert.equal(h.states.at(-1),code==="1" ? "locked" : "offline");
      h.error=null;
      h.tick();
      await flush();
      assert.equal(h.connections,2);
      assert.equal(h.states.at(-1),"connected");
      const before=h.calls.length;
      h.click("site");
      await h.search;
      if (code==="15") {
        assert.equal(h.calls.length,before);
        assert.equal(h.states.at(-1).reason,"disabled");
        h.click("site");
        await h.search;
      }
      assert.equal(h.calls.length,before+1);
    }
  }
});

test("reopened popup waits for desktop fill without listing or replaying", async()=>{
  const h=start();
  await flush();
  h.click("pair");
  await flush();
  for (const error of ["7",undefined]) {
    h.paused="get-logins";
    h.click({kind:"fill",uuid:"c".repeat(32)});
    await flush();
    const waiting=h.states.at(-1);
    assert.equal(waiting.kind,"waiting");
    assert.ok(waiting.request);
    h.close();
    h.open();
    const calls=h.calls.length;
    h.click("site");
    h.click("search");
    h.click("retry");
    await flush();
    assert.equal(h.states.at(-1).request,waiting.request);
    assert.equal(h.calls.length,calls);
    assert.equal(h.search,undefined);
    h.error=error;
    h.release();
    await h.fill;
    h.error=undefined;
    assert.equal(h.states.at(-1),"connected");
    assert.equal(h.connections,1);
  }
  assert.equal(h.calls.filter(a=>a==="get-logins").length,2);
});

test("cancel from a new popup releases only the current fill and reconnects", async()=>{
  const h=start();
  await flush();
  h.click("pair");
  await flush();
  h.paused="get-logins";
  const submitted=h.click({kind:"fill",uuid:"c".repeat(32)});
  await flush();
  h.close();
  h.open();
  const {request}=h.states.at(-1);
  assert.ok(request);
  h.click({kind:"cancelFill",request:"old"});
  assert.equal(h.invalidated,false);
  h.click({kind:"cancelFill",request});
  assert.equal(h.invalidated,true);
  assert.equal(h.states.at(-1),"connecting");
  h.paused=undefined;
  h.tick();
  await flush();
  assert.equal(h.connections,2);
  assert.equal(h.states.at(-1),"connected");
  h.release();
  await assert.rejects(submitted);
  assert.equal(h.calls.filter(a=>a==="get-logins").length,1);
  h.click("site");
  assert.equal((await h.search).success,"true");
  assert.equal(h.states.at(-1),"connected");
});

test("pending fill stays cancellable after approval until delivery", async()=>{
  const h=start();
  await flush();
  h.click("pair");
  await flush();
  h.awaitWindow=true;
  const submitted=h.click({kind:"fill",uuid:"c".repeat(32)});
  await flush();
  assert.equal(typeof h.resume,"function");
  h.close();
  h.open();
  const {kind,request}=h.states.at(-1);
  assert.equal(kind,"waiting");
  h.click({kind:"cancelFill",request});
  assert.equal(h.invalidated,true);
  h.resume();
  await submitted;
  assert.equal(h.states.at(-1),"connecting");
});

test("remembered site fill sends a site-scoped entry request and survives a refusal", async()=>{
  const h=start();
  await flush();
  h.click("pair");
  await flush();
  const uuid="c".repeat(32);
  const beforeStates=h.states.length;
  h.click({kind:"fill",uuid,site:true});
  await h.fill;
  await flush();
  assert.equal(h.states.at(-1),"connected");
  assert.ok(h.states.length>beforeStates,"silent fill publishes a fresh popup state after completion");
  assert.equal(h.siteArgs.url,"https://example.test");
  assert.equal(h.siteArgs.entry,uuid);
  assert.equal(h.siteArgs.submitUrl,"https://example.test");
  assert.equal(h.siteArgs.url.includes("by-uuid"),false);
  assert.equal(h.calls.at(-1),"get-logins");
  // Silent fills never enter the pending-approval popup state.
  assert.equal(typeof h.states.at(-1),"string");
  assert.equal(h.states.at(-1),"connected");

  h.error="7";
  h.detail="Approval required";
  const before=h.states.length;
  h.click({kind:"fill",uuid,site:true});
  const refused=await h.fill;
  assert.equal(refused.errorCode,"7");
  assert.equal(refused.error,"Approval required");
  assert.equal(h.states.at(-1),"connected");
  assert.ok(h.states.slice(before).every(s=>s==="connected"),"refused silent fill only publishes connected, never disconnects or waits");
  assert.equal(h.connections,1);

  // A refusal of the channel itself (search consent lost) still drops it.
  h.error="15";
  h.detail="Fill unavailable";
  h.click({kind:"fill",uuid,site:true});
  await h.fill;
  assert.equal(h.states.at(-1),"offline");
});

