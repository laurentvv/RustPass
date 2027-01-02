"use strict";

// Background-page only. Keep the profile-local wrapping key and ciphertext
// in one transaction. Neither is synced. This is not an OS keychain.
function createPairingStore(factory, webCrypto) {
  const database = "rustpass-firefox-pairings";
  const table = "vaults";
  function transaction(mode, operation) {
    return new Promise((resolve,reject)=>{
      const open = factory.open(database,1);
      open.onupgradeneeded = () => open.result.createObjectStore(table);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const db = open.result;
        try {
          const tx = db.transaction(table,mode);
          const request = operation(tx.objectStore(table));
          tx.oncomplete = () => resolve(request.result);
          tx.onabort = () => reject(tx.error);
        } catch (error) { reject(error); }
        finally { db.close(); }
      };
    });
  }
  const context = hash => new TextEncoder().encode("rustpass-firefox-v1:"+hash);
  async function save(pair) {
    const wrappingKey = await webCrypto.subtle.generateKey(
      {name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
    const iv = webCrypto.getRandomValues(new Uint8Array(12));
    const plain = new TextEncoder().encode(JSON.stringify({id:pair.id,key:pair.key}));
    try {
      const ciphertext = await webCrypto.subtle.encrypt(
        {name:"AES-GCM",iv,additionalData:context(pair.hash)},wrappingKey,plain);
      await transaction("readwrite",store=>store.put({wrappingKey,iv,ciphertext},pair.hash));
    } finally { plain.fill(0); }
  }
  async function load(hash) {
    const record = await transaction("readonly",store=>store.get(hash));
    if (record === undefined) return;
    const {wrappingKey,iv,ciphertext} = record;
    if (wrappingKey?.extractable !== false || iv?.length!==12 || !(ciphertext?.byteLength<=512))
      throw new Error("Invalid local pairing");
    const bytes = new Uint8Array(await webCrypto.subtle.decrypt(
      {name:"AES-GCM",iv,additionalData:context(hash)},wrappingKey,ciphertext));
    try {
      const {id,key} = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
      if (typeof id!=="string" || !/^[a-f0-9]{32}$/.test(id) ||
          typeof key!=="string" || !/^[A-Za-z0-9+/]{43}=$/.test(key) || btoa(atob(key))!==key)
        throw new Error("Invalid local pairing");
      return {hash,id,key};
    } finally { bytes.fill(0); }
  }
  const remove = hash => transaction("readwrite",store=>store.delete(hash));
  return {load,save,remove};
}
if (typeof module !== "undefined") module.exports = createPairingStore;
