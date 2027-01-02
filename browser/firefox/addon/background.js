"use strict";

const store = createPairingStore(indexedDB, crypto);
const search = createVaultSearch(browser, typeof prepareLogin === "function" ? prepareLogin : undefined);
const views = new Set();
// Consume one automatic site refresh after a denied listing. A reconnect
// must not loop on a valid pairing with search disabled.
const denied = new WeakMap();
const alarm = "rustpass-reconnect";
let current, timer, retry = 1000, state = "connecting", pairPending = false;

function update(next) {
  if (next !== "connected") search.invalidate();
  state = next;
  publish();
}

// A popup can close and reopen while the desktop is minimized. The native
// channel is serialized, so a listing cannot run until this request ends.
function popupStatus() {
  return current?.filling ? {kind:"waiting",request:current.filling} : state;
}

function publish() {
  for (const view of views) {
    try { view.postMessage(popupStatus()); } catch { views.delete(view); }
  }
}

function schedule(ms) {
  // The timer covers short delays. An alarm wakes a suspended MV3 event page.
  clearTimeout(timer);
  timer = setTimeout(() => poll(), ms);
  browser.alarms.create(alarm, {when: Date.now() + ms});
}

function drop(c, reason = "offline") {
  if (current !== c) return;
  current = undefined;
  pairPending = false;
  c?.channel.close();
  c?.reject?.(new Error("Disconnected"));
  c?.port.disconnect();
  update(reason);
  schedule(retry);
  retry = Math.min(60000, retry * 2);
}

function connect() {
  const port = browser.runtime.connectNative("org.rustpass.browser");
  const c = {port};
  c.channel = rustPassChannel(nacl, request => new Promise((resolve, reject) => {
    if (c !== current || c.reject) return reject(new Error("Invalid session"));
    // Only the desktop knows when a queued approval prompt becomes visible.
    const interactive = request.action === "associate" || (request.action === "get-logins" && c.filling);
    const deadline = interactive ? undefined : setTimeout(() => drop(c), 8000);
    function finish(fn, value) {
      clearTimeout(deadline);
      c.resolve = c.reject = undefined;
      fn(value);
    }
    c.resolve = value => finish(resolve, value);
    c.reject = error => finish(reject, error);
    try { port.postMessage(request); } catch (error) { c.reject(error); }
  }));
  port.onDisconnect.addListener(() => drop(c));
  port.onMessage.addListener(msg => c.resolve ? c.resolve(msg) : drop(c));
  return c;
}

async function poll(pair = false) {
  if (pair) pairPending = true;
  if (current?.busy || current?.filling) return;
  clearTimeout(timer);
  browser.alarms.clear(alarm);
  let c = current;
  try {
    const fresh = !c;
    if (fresh) current = c = connect();
    c.busy = true;
    c.checking = new Promise(resolve => { c.checked = resolve; });
    if (fresh) await c.channel.start();
    const info = await c.channel.call("get-databasehash");
    if (current !== c) return;
    if (info.errorCode === "1") return drop(c, "locked");
    const hash = info.hash;
    if (info.success !== "true" || typeof hash !== "string" || !/^[a-f0-9]{64}$/.test(hash)
        || (c.hash && c.hash !== hash)) return drop(c);
    c.hash = hash;
    let saved;
    try { saved = await store.load(hash); }
    catch { return drop(c, "storage"); }
    if (current !== c) return;
    if (!saved && pairPending) {
      pairPending = false;
      update("approving");
      const key = btoa(String.fromCharCode(...nacl.randomBytes(32)));
      const result = await c.channel.call("associate", {key});
      if (current !== c) return;
      if (result.errorCode === "7") return update("unpaired");
      if (result.success !== "true" || result.hash !== hash ||
          typeof result.id !== "string" || !/^[a-f0-9]{32}$/.test(result.id)) return drop(c);
      // Approval may trigger a desktop autosave that temporarily takes the vault offline.
      saved = {hash, id: result.id, key};
      try { await store.save(saved); }
      catch { return drop(c, "storage"); }
      if (current !== c) return;
    }
    if (!saved) {
      pairPending = false;
      if (state !== "revoked") update("unpaired");
      return;
    }
    pairPending = false;
    const {id, key} = saved;
    const result = await c.channel.call("test-associate", {id, key});
    if (current !== c) return;
    if (result.errorCode === "1") return drop(c, "locked");
    if (result.errorCode || result.error || result.hash !== hash || result.id !== id) return drop(c);
    if (result.success === "false") {
      await store.remove(hash);
      return drop(c, "revoked");
    }
    if (result.success !== "true") return drop(c);
    if (current === c) update("connected");
  } catch {
    drop(c);
  } finally {
    c?.checked?.();
    if (c && current === c) {
      c.busy = false;
      retry = 1000;
      schedule(pairPending ? 0 : 15000);
    }
  }
}

async function fill(view, uuid, site = false) {
  const c = current;
  const request = crypto.randomUUID();
  let silent = false;
  try {
    await search.fill(view, uuid, (origin, live, id, onCancel, grant) => {
      silent = Boolean(grant);
      return lookup(origin, live, {uuid:id, onCancel, request, grant});
    }, site);
    // A silent fill posts no approval state and never sets c.filling; refresh the
    // popup explicitly after delivery (or failure) instead of waiting for the poll.
    if (silent && current === c && state === "connected") publish();
  } finally {
    // Approval may precede delivery while Firefox waits for the original window.
    if (c && current === c && c.filling === request) {
      c.filling = undefined;
      publish();
      schedule(15000);
    }
  }
}

async function lookup(origin, live, {uuid, onCancel, siteOnly, view, request, grant = false}) {
  const c = current;
  if (!c || state !== "connected") throw Error("Disconnected");
  await c.checking;
  if (!live() || current !== c || state !== "connected" || c.busy) throw Error("Busy");
  c.busy = true;
  try {
    const hash = c.hash;
    const saved = await store.load(hash);
    if (!saved || !live() || current !== c) throw Error("Cancelled");
    const {id, key} = saved;
    const byUuid = Boolean(uuid) && !grant;
    if (byUuid) {
      if (onCancel) onCancel(() => { if (current === c) drop(c); });
      // Only by-uuid fills can sit on a desktop approval prompt. A remembered
      // fill is answered immediately and keeps the standard request timeout.
      c.filling = request;
      for (const view of views) search.clear(view);
      publish();
    }
    const args = {hash, submitUrl:origin, keys:[{id,key}]};
    if (grant) {
      args.url = origin;
      args.entry = uuid;
    } else if (byUuid) {
      args.url = "keepassxc://by-uuid/" + uuid;
    } else if (siteOnly) {
      args.url = origin;
    }
    const result = await c.channel.call(byUuid || siteOnly || grant ? "get-logins" : "get-database-entries", args);
    if (current !== c || (!result.errorCode && result.hash !== hash)) throw Error("Wrong vault");
    if (byUuid && onCancel) onCancel(undefined);
    if (result.errorCode === "1") drop(c,"locked");
    // A refused silent fill is a valid desktop reply (grant missing or revoked).
    // Keep the channel connected so the popup can refresh its labels.
    if (grant && result.errorCode === "7") return result;
    // A refused metadata listing is a valid desktop reply. Let search.run
    // clear the result and report the permission hint without disconnecting.
    if (!uuid && result.errorCode === "15" && result.error === "Search unavailable") return result;
    if (result.errorCode === "15") {
      if (view && live()) denied.set(view,result.error === "Listing too large" ? "limit" : "disabled");
      drop(c);
    }
    return result;
  } catch (error) {
    if (current === c) drop(c);
    throw error;
  } finally {
    c.busy = false;
    if (current === c && !c.filling) schedule(15000);
  }
}

browser.runtime.onConnect.addListener(view => {
  if (view.name?.startsWith("fill:")) return search.attach(view);
  if (view.name !== "status" || view.sender?.id !== browser.runtime.id ||
      view.sender.url !== browser.runtime.getURL("popup.html")) return view.disconnect();
  views.add(view);
  view.onDisconnect.addListener(() => { search.clear(view); views.delete(view); });
  view.onMessage.addListener(action => {
    if (!views.has(view)) return;
    if (current?.filling) {
      // Retire the whole channel so a late approval cannot satisfy a later call.
      if (action?.kind === "cancelFill" && action.request === current.filling) {
        drop(current,"connecting");
      }
      return;
    }
    if (action?.kind === "fill" && state === "connected") {
      return fill(view, action.uuid, action.site === true);
    }
    if (state === "connected") {
      if (action === "site" || action === "search") {
        const siteOnly = action === "site";
        const reason = denied.get(view);
        denied.delete(view);
        if (siteOnly && reason) return view.postMessage({kind:"failed",reason});
        search.run(view, (origin, live) => lookup(origin, live, {siteOnly, view}), siteOnly);
      }
    }
    if (action === "pair" && ["unpaired", "revoked"].includes(state)) poll(true);
    if (action === "retry") poll();
  });
  view.postMessage(popupStatus());
  poll();
});
browser.alarms.onAlarm.addListener(a => { if (a.name === alarm) poll(); });
browser.tabs.onActivated.addListener(() => poll());
browser.windows.onFocusChanged.addListener(id => {
  if (id !== browser.windows.WINDOW_ID_NONE) poll();
});
poll();
