"use strict";

// Only the toolbar receives metadata. The page probe exchanges a random challenge only.
function createVaultSearch(api, prepare = globalThis.prepareLogin) {
  let pendingFill;
  // Internal stop reason only. Never record page or vault data.
  let lastFailure;
  function takeFailure() {
    const code = lastFailure;
    lastFailure = undefined;
    return code;
  }
  const probes = new Map();
  const active = new Map();
  // Last verified site listing per view. Kept separate from `active` so an
  // All logins listing can be browsed without losing the site listing that
  // justified a "Fill" label when the popup returns to This site.
  const siteJobs = new Map();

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
      return {...pending, window:tab.windowId};
    } finally {
      probes.delete(challenge);
    }
  }

  function clear(view) {
    active.delete(view);
    siteJobs.delete(view);
  }
  function invalidate(tabId, reason = "connection") {
    if (pendingFill && (tabId === undefined || pendingFill.tab === tabId)) pendingFill.stop(reason);
    clearListings(tabId);
  }
  function clearListings(tabId) {
    for (const [view, job] of active) {
      if (tabId !== undefined && job.tab !== undefined && job.tab !== tabId) continue;
      clear(view);
      try { view.postMessage({kind:"clear"}); } catch {}
    }
  }
  async function confirmSelection(job, reportedSwitch) {
    try {
      const [tabs, original] = await Promise.all([
        api.tabs.query({active:true,windowId:job.window}),
        reportedSwitch ? api.tabs.get(job.tab) : undefined
      ]);
      if (reportedSwitch && (!original?.active || original.id !== job.tab ||
          original.windowId !== job.window || original.url !== job.url)) {
        return job.stop("original tab deactivated");
      }
      if (tabs.length !== 1 || tabs[0].id !== job.tab || tabs[0].windowId !== job.window ||
          tabs[0].url !== job.url) job.stop("active tab changed");
    } catch {
      job.stop("tab change unverified");
    } finally {
      job.activation = undefined;
    }
  }
  api.tabs.onActivated.addListener(info => {
    const job = pendingFill;
    if (job && info?.tabId === job.tab && info.windowId === job.window) {
      // A switch away and back can finish before the asynchronous snapshot.
      if (job.activation || (job.departure !== undefined && info.previousTabId === job.departure)) {
        invalidate(undefined, "original tab deactivated");
      }
      return;
    }
    if (job?.reviewing && info?.windowId === job.window) {
      const reportedSwitch = info.previousTabId === job.tab;
      if (reportedSwitch) job.departure = info.tabId;
      if (!Number.isInteger(info.tabId) || info.tabId < 0 || job.activation ||
          !Number.isInteger(info.previousTabId) || info.previousTabId < 0) {
        return invalidate(undefined, "tab change unverified");
      }
      // Check the requesting window directly, even when Firefox is not focused.
      // Do not deliver while either snapshot is outstanding.
      clearListings();
      job.activation = Promise.resolve().then(() => confirmSelection(job, reportedSwitch));
      return;
    }
    // A different window has its own active tab. Its activation says nothing
    // about the selected tab in the window that requested desktop approval.
    if (job?.reviewing && Number.isInteger(info?.windowId) && info.windowId >= 0 &&
        info.windowId !== job.window && Number.isInteger(info.tabId) && info.tabId >= 0 &&
        info.tabId !== job.tab) {
      clearListings();
      return;
    }
    invalidate(undefined, job && info?.windowId === job.window ? "tab in original window" : "tab");
  });
  api.tabs.onDetached.addListener(id => invalidate(id, "tab moved"));
  api.tabs.onRemoved.addListener(id => invalidate(id, "closed"));
  api.tabs.onUpdated.addListener((id, change) => {
    if (change.url || change.status === "loading" || change.discarded || change.frozen) invalidate(id, "navigation");
  });
  api.windows.onFocusChanged.addListener(id => {
    // Spaces can briefly focus another Firefox window on the way to RustPass.
    // Never retarget a fill. Require a return to the original window if this happens.
    const job = pendingFill;
    if (job && id === (api.windows.WINDOW_ID_NONE ?? -1)) return;
    if (job && id === job.window) {
      job.away = false;
      job.resume?.();
      return;
    }
    if (job?.reviewing) {
      job.away = true;
      clearListings();
      return;
    }
    invalidate(undefined, "window");
  });

  async function run(view, lookup, siteOnly = false) {
    const job = {};
    active.set(view, job);
    if (siteOnly) siteJobs.delete(view);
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
        if (siteOnly) check(url === before.origin);
        seen.add(uuid);
        if (url !== "") {
          const saved = new URL(url);
          check(["https:", "http:"].includes(saved.protocol) && saved.origin === url &&
            !saved.hostname.endsWith("."));
        }
        return {title,url,uuid};
      });
      // The desktop reports which exact-origin rows carry a vault-stored grant.
      // The popup uses this only to label buttons; every grant is re-enforced on the desktop.
      const granted = new Set();
      if (siteOnly && reply.grants !== undefined) {
        check(Array.isArray(reply.grants));
        for (const id of reply.grants) {
          check(typeof id === "string" && seen.has(id));
          granted.add(id);
        }
      }
      const after = await inspect();
      check(live() && after.document === before.document && after.url === before.url);
      job.ids = seen;
      job.siteOnly = siteOnly;
      job.grants = granted;
      job.target = after;
      if (siteOnly) siteJobs.set(view, job);
      view.postMessage({kind:"listing", rows, origin:before.origin, ...(siteOnly ? {grants:[...granted]} : {})});
    } catch {
      if (live()) view.postMessage({kind:"failed", reason:"unavailable"});
    }
  }
  function attach(port) {
    const job = pendingFill, sender = port.sender;
    if (!job || job.port || port.name !== "fill:" + job.token ||
        sender?.id !== api.runtime.id || sender.tab?.id !== job.tab || sender.frameId !== 0 ||
        sender.documentId !== job.document || sender.url !== job.url ||
        (sender.origin !== undefined && sender.origin !== job.origin)) return port.disconnect();
    job.port = port;
    port.onDisconnect.addListener(() => job.stop("form"));
    port.onMessage.addListener(msg => {
      if (pendingFill !== job || msg !== job.expected) return job.stop("protocol");
      job.expected = null;
      job.signal(true);
    });
  }

  async function fill(view, uuid, lookup, site = false) {
    // A site-scoped click only uses the last verified site listing, never the
    // active all-logins listing. Popup labels come from that same site listing.
    const listing = site ? siteJobs.get(view) : active.get(view);
    const fail = () => { try { view.postMessage({kind:"fillFailed"}); } catch {} };
    if (pendingFill || !listing?.ids?.has(uuid)) return fail();
    const useGrant = site && listing.siteOnly === true && listing.grants instanceof Set &&
      listing.grants.has(uuid);
    clear(view);
    const job = {...listing.target, token:crypto.randomUUID()};
    pendingFill = job;
    lastFailure = undefined;
    let stage = "document";
    const live = () => pendingFill === job;
    job.stop = reason => {
      if (!live()) return;
      lastFailure = reason;
      pendingFill = undefined;
      job.signal?.(false);
      job.resume?.();
      job.abort?.();
      try { job.port?.disconnect(); } catch {}
    };
    function waitFor(expected, timeout = 4000) {
      job.expected = expected;
      return new Promise(resolve => {
        const timer = setTimeout(() => resolve(false), timeout);
        job.signal = ok => { clearTimeout(timer); resolve(ok); };
      });
    }
    async function verify() {
      const [tab] = await api.tabs.query({active:true,lastFocusedWindow:true});
      check(live() && tab?.id === job.tab && tab.url === job.url);
      check(Number.isInteger(job.window) && tab.windowId === job.window);
      const verified = await documentFor(tab);
      check(live() && verified.document === job.document && verified.origin === job.origin);
    }
    try {
      await verify();
      const prepared = waitFor("prepared");
      const result = await api.scripting.executeScript({
        target:{tabId:job.tab,documentIds:[job.document]}, func:prepare,
        args:[job.token,job.origin,job.url]
      });
      check(result.length === 1 && result[0].documentId === job.document &&
        result[0].frameId === 0 && result[0].result === true && await prepared && live());
      await verify();
      if (!useGrant) {
        try { view.postMessage({kind:"approval"}); } catch {}
        job.reviewing = true;
      }
      stage = "desktop";
      const reply = await lookup(job.origin, live, uuid,
        useGrant ? undefined : abort => { job.abort = abort; }, useGrant);
      if (reply.errorCode === "7") {
        stage = reply.error === "Approval expired" ? "approval expired (60 s)" :
          (useGrant ? "grant unavailable" : "cancelled");
      }
      check(live() && reply.success === "true" && Array.isArray(reply.entries) &&
        reply.entries.length === 1);
      const row = reply.entries[0];
      check(row?.uuid === uuid && typeof row.login === "string" && typeof row.password === "string" &&
        Object.keys(row).sort().join(",") === "login,password,uuid");
      job.reviewing = false;
      const until = Date.now() + 12000;
      if (job.activation) {
        stage = "tab change unverified";
        let timer;
        const timeout = new Promise(resolve => {
          timer = setTimeout(resolve, 12000);
        });
        await Promise.race([job.activation, timeout]);
        clearTimeout(timer);
        check(live() && !job.activation && Date.now() < until);
      }
      if (job.away) {
        stage = "window";
        await new Promise(resolve => {
          const timer = setTimeout(resolve, until - Date.now());
          job.resume = () => { clearTimeout(timer); resolve(); };
        });
        job.resume = undefined;
        check(live() && !job.away && Date.now() < until);
      }
      stage = "visibility";
      const ready = waitFor("ready", until - Date.now());
      job.port.postMessage({kind:"check"});
      check(await ready && live() && Date.now() < until);
      stage = "recheck";
      await verify();
      check(live() && Date.now() < until);
      // Consume before delivery. A disconnected port cannot be replaced or retried.
      pendingFill = undefined;
      job.port.postMessage({kind:"insert",login:row.login,password:row.password});
    } catch {
      job.stop(stage);
      fail();
    }
  }
  return {run, clear, invalidate, attach, fill, takeFailure};
}
if (typeof module !== "undefined") module.exports = createVaultSearch;
