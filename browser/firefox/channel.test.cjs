const test = require("node:test");
const assert = require("node:assert/strict");
const {spawn,execFileSync} = require("node:child_process");
const {mkdtempSync,rmSync} = require("node:fs");
const {join} = require("node:path");
const nacl = require("./addon/nacl-fast.js");
const channel = require("./addon/channel.js");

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
