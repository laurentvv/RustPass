const test = require("node:test");
const assert = require("node:assert/strict");
const createStore = require("./addon/pairings.js");
let IDBFactory;
try { ({IDBFactory} = require("fake-indexeddb")); }
catch (error) {
  if (error.code !== "MODULE_NOT_FOUND" || !error.message.startsWith("Cannot find module 'fake-indexeddb'")) throw error;
}

test("profile store uses Web Crypto and restores across independent opens", {skip: !IDBFactory && "Install fake-indexeddb as described in README.md"}, async()=>{
  const db=new IDBFactory();
  const a={hash:"a".repeat(64),id:"1".repeat(32),key:crypto.getRandomValues(Buffer.alloc(32)).toString("base64")};
  const b={...a,hash:"b".repeat(64),id:"2".repeat(32)};
  const first=createStore(db,crypto);
  await first.save(a);
  await first.save(b);
  const second=createStore(db,crypto);
  assert.deepEqual(await second.load(a.hash),a);
  assert.deepEqual(await second.load(b.hash),b);
  assert.equal(await createStore(new IDBFactory(),crypto).load(a.hash),undefined);
  const record=await new Promise((resolve,reject)=>{
    const open=db.open("rustpass-firefox-pairings");
    open.onerror=()=>reject(open.error);
    open.onsuccess=()=>{
      const tx=open.result.transaction("vaults","readonly");
      const get=tx.objectStore("vaults").get(a.hash);
      tx.oncomplete=()=>resolve(get.result);
      open.result.close();
    };
  });
  assert.equal(record.wrappingKey.extractable,false);
  assert.deepEqual(Object.keys(record).sort(),["ciphertext","iv","wrappingKey"]);
  await second.remove(a.hash);
  assert.equal(await first.load(a.hash),undefined);
  assert.deepEqual(await first.load(b.hash),b);
});
