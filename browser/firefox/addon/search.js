"use strict";

// Only the toolbar receives metadata. The page probe exchanges a random challenge only.
function createVaultSearch(api) {
  const probes = new Map();
  const active = new Map();

  function check(ok) {
    if (!ok) throw new Error("Unavailable");
  }

  function site(raw) {
    const u = new URL(raw);
    check(u.protocol === "https:" && !u.username && !u.password && !u.hostname.endsWith("."));
    return u.origin;
  }

  api.runtime.onMessage.addListener((message, sender) => {
    if (message?.kind !== "rustpass-document") return;
    const pending = probes.get(message.challenge);
    if (!pending || sender.id !== api.runtime.id || sender.tab?.id !== pending.tab ||
        sender.frameId !== 0 || typeof sender.documentId !== "string" || !sender.documentId ||
        sender.url !== pending.url || message.origin !== pending.origin ||
        (sender.origin !== undefined && sender.origin !== pending.origin)) return;
    pending.document = sender.documentId;
    return Promise.resolve(true);
  });

  async function documentFor(tab) {
    const challenge = crypto.randomUUID();
    const pending = {tab:tab.id, url:tab.url, origin:site(tab.url)};
    probes.set(challenge, pending);
    try {
      const result = await api.scripting.executeScript({
        target:{tabId:tab.id, frameIds:[0]},
        args:[challenge],
        func: token => {
          if (window !== window.top || window.origin !== location.origin) return false;
          return browser.runtime.sendMessage({
            kind:"rustpass-document", challenge:token, origin:window.origin
          });
        }
      });
      check(result.length === 1 && result[0].frameId === 0 && result[0].result === true &&
        pending.document && result[0].documentId === pending.document);
      return pending;
    } finally {
      probes.delete(challenge);
    }
  }

  function clear(view) {
    active.delete(view);
  }
  function invalidate(tabId) {
    for (const [view, job] of active) {
      if (tabId !== undefined && job.tab !== undefined && job.tab !== tabId) continue;
      clear(view);
      try { view.postMessage({kind:"clear"}); } catch {}
    }
  }
  api.tabs.onActivated.addListener(() => invalidate());
  api.tabs.onRemoved.addListener(id => invalidate(id));
  api.tabs.onUpdated.addListener((id, change) => {
    if (change.url || change.status === "loading" || change.discarded) invalidate(id);
  });
  api.windows.onFocusChanged.addListener(() => invalidate());

  async function run(view, lookup) {
    const job = {};
    active.set(view, job);
    const live = () => active.get(view) === job;
    async function inspect() {
      const [tab] = await api.tabs.query({active:true, lastFocusedWindow:true});
      check(live() && Number.isInteger(tab?.id) && tab.id >= 0);
      if (job.tab === undefined) job.tab = tab.id;
      check(tab.id === job.tab);
      const verified = await documentFor(tab);
      check(live());
      return verified;
    }
    try {
      const before = await inspect();
      check(live());
      const reply = await lookup(before.origin, live);
      if (!live()) return;
      if (reply.errorCode) {
        const reason = reply.error === "Listing too large" ? "limit" :
          reply.errorCode === "15" ? "disabled" : "unavailable";
        view.postMessage({kind:"failed", reason});
        return;
      }
      check(reply.success === "true" && Array.isArray(reply.entries) && reply.entries.length <= 5000);
      const seen = new Set();
      const rows = reply.entries.map(row => {
        check(row && Object.keys(row).sort().join(",") === "title,url,uuid");
        const {title,url,uuid} = row;
        check(typeof title === "string" && title.trim() && [...title].length <= 256 &&
          typeof uuid === "string" && /^[a-f0-9]{32}$/.test(uuid) && !seen.has(uuid));
        seen.add(uuid);
        if (url !== "") {
          const saved = new URL(url);
          check(["https:", "http:"].includes(saved.protocol) && saved.origin === url &&
            !saved.hostname.endsWith("."));
        }
        return {title,url,uuid};
      });
      const after = await inspect();
      check(live() && after.document === before.document && after.url === before.url);
      view.postMessage({kind:"listing", rows, origin:before.origin});
    } catch {
      if (live()) view.postMessage({kind:"failed", reason:"unavailable"});
    }
  }
  return {run, clear, invalidate};
}
if (typeof module !== "undefined") module.exports = createVaultSearch;
