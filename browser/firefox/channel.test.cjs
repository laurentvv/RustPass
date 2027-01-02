const test = require("node:test");
const assert = require("node:assert/strict");
const {spawn,execFileSync} = require("node:child_process");
const {mkdtempSync,rmSync} = require("node:fs");
const {join} = require("node:path");
const nacl = require("./addon/nacl-fast.js");
const channel = require("./addon/channel.js");

// The server returns the client nonce + 1 for key exchange, as in #99.
for (const [name,bytes,incremented] of [
  ["simple", [1,2], [2,2]],
  ["carry", [255,2], [0,3]],
  ["wrap", Array(24).fill(255), Array(24).fill(0)]
]) {
  test("key exchange accepts the incremented nonce ("+name+")", async () => {
    const nonce = new Uint8Array(24);
    nonce.set(bytes);
    const replyNonce = new Uint8Array(24);
    replyNonce.set(incremented);
    const server = nacl.box.keyPair();
    const c = channel({...nacl, randomBytes: n => {
      assert.equal(n,24);
      return nonce.slice();
    }}, async request => {
      assert.equal(request.action,"change-public-keys");
      assert.equal(request.nonce,Buffer.from(nonce).toString("base64"));
      return {action:request.action,nonce:Buffer.from(replyNonce).toString("base64"),
        success:"true",publicKey:Buffer.from(server.publicKey).toString("base64")};
    });
    await c.start();
    c.close();
  });
}

test("key exchange rejects echoed or unrelated reply nonces", async () => {
  const server = nacl.box.keyPair();
  for (const transform of [nonce => nonce, nonce => {
    const bytes = Buffer.from(nonce,"base64");
    bytes[0] = (bytes[0]+2)&255;
    return bytes.toString("base64");
  }]) {
    const c = channel(nacl, async request => ({action:request.action,
      nonce:transform(request.nonce),success:"true",
      publicKey:Buffer.from(server.publicKey).toString("base64")}));
    await assert.rejects(c.start(),/Invalid RustPass response/);
    c.close();
  }
});

test("channel interoperability with standalone protocol fixture", {skip: !process.env.RP_BIN}, async t => {
  const dir = mkdtempSync(join(require("node:os").tmpdir(),"rp-lab-"));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const db=join(dir,"test.kdbx"), key=join(dir,"test.key");
  execFileSync(join(process.env.RP_BIN,"rustpass-cli"),["db-create","-q","-t","100","--set-key-file",key,db]);
  const proc=spawn(join(process.env.RP_BIN,"rustpass-proxy"),["--database",db,"--key-file",key],
    {env:{PATH:process.env.PATH,RUSTPASS_ALLOW_PLAINTEXT_LOGINS:"0"}});
  t.after(()=>proc.kill());
  const stream=proc.stdout[Symbol.asyncIterator]();
  async function send(request) {
    const body=Buffer.from(JSON.stringify(request));
    const size=Buffer.alloc(4);
    size.writeUInt32LE(body.length);
    proc.stdin.write(Buffer.concat([size,body]));
    let response=Buffer.alloc(0);
    while(response.length<4 || response.length<4+response.readUInt32LE()) {
      const {value,done}=await stream.next();
      assert(!done);
      response=Buffer.concat([response,value]);
    }
    return JSON.parse(response.subarray(4));
  }
  let mutate = r=>r, last;
  const c=channel(nacl,async msg=>{const reply=await send(msg);last=reply;return mutate(reply)});
  await c.start();
  const hash=await c.call("get-databasehash");
  assert.equal(hash.hash.length,64);
  const secret=Buffer.from(nacl.randomBytes(32)).toString("base64");
  const {id}=await c.call("associate",{key:secret});
  assert(id);
  assert.equal((await c.call("test-associate",{id,key:secret})).success,"true");
  const old=last;
  for(const change of [()=>old, r=>({...r,action:"associate"}), r=>({...r,message:undefined,success:"true"}),
    r=>{const frame=Buffer.from(r.message,"base64");frame[30]^=1;return {...r,message:frame.toString("base64")}}]){
    mutate=change;
    await assert.rejects(c.call("get-databasehash"));
  }
  c.close();
  await assert.rejects(c.call("get-databasehash"));
});

test("only listing responses may exceed the small frame limit",async()=>{
  const server=nacl.box.keyPair();
  let shared, amount;
  const c=channel(nacl,async req=>{
    const nonce=new Uint8Array(Buffer.from(req.nonce,"base64"));
    for(let i=0;i<nonce.length;i++) if(++nonce[i]&255) break;
    const response={action:req.action,nonce:Buffer.from(nonce).toString("base64"),success:"true"};
    if(req.publicKey){
      shared=nacl.box.before(new Uint8Array(Buffer.from(req.publicKey,"base64")),server.secretKey);
      return {...response,publicKey:Buffer.from(server.publicKey).toString("base64")};
    }
    const body=JSON.stringify({...response,padding:""});
    const plain=Buffer.from(body.padEnd(amount," "));
    const box=nacl.box.after(plain,nonce,shared);
    return {...response,message:Buffer.concat([nonce,box]).toString("base64")};
  });
  await c.start();
  amount=480*1024;
  assert.equal((await c.call("get-database-entries")).success,"true");
  await assert.rejects(c.call("get-databasehash"));
  amount++;
  await assert.rejects(c.call("get-database-entries"));
  await assert.rejects(c.call("get-logins"));
  amount=512;
  assert.equal((await c.call("get-logins")).success,"true");
  c.close();
});
