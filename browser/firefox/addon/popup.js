"use strict";
const messages = {
  connecting:["Checking","Connecting to RustPass…","Checking the local desktop connection."],
  offline:["Offline","Proxy cannot reach RustPass","Open RustPass and enable browser integration.","Reconnect"],
  locked:["Locked","Vault locked","Unlock your vault in RustPass.","Check again"],
  unpaired:["Unpaired","Pair Firefox","Connect this Firefox profile to the active vault. Vault search can be enabled per pairing in RustPass under Vault settings → Browser.","Pair"],
  revoked:["Unpaired","Pairing expired","Pair again to use the active vault.","Pair"],
  waiting:["Waiting","Fill pending","Open RustPass to review the request, or cancel it here to resume searching."],
  approving:["Waiting","Waiting for approval","Review the pairing request in RustPass."],
  connected:["Connected","",""],
  storage:["Offline","Pairing unavailable","Check local storage permissions in Firefox.","Retry"]
};
const port = browser.runtime.connect({name:"status"});
const node = id => document.querySelector("#" + id);
const section = node("search"), field = node("query"), list = node("results");
const summary = node("matches"), hint = node("notice"), site = node("site");
const home = node("home"), badge = node("badge"), settings = node("settings");
const gear = node("settings-toggle"), retry = node("retry"), pair = node("pair");
let revision = 0;
function showSettings(open) {
  home.hidden = open;
  settings.hidden = !open;
  gear.setAttribute("aria-expanded", String(open));
  if (open) node("back").focus();
  else if (!section.hidden) field.focus();
  else gear.focus();
}
gear.onclick = () => showSettings(settings.hidden);
node("back").onclick = () => showSettings(false);
const cancelFill = node("cancel-fill");
let waiting;
cancelFill.onclick = () => {
  if (waiting) port.postMessage({kind:"cancelFill",request:waiting});
};
pair.onclick = () => port.postMessage("pair");
retry.onclick = () => port.postMessage("retry");
node("check").onclick = () => { showSettings(false); retry.onclick(); };

// A display hint only. The background verifies the document independently.
async function displaySite(version) {
  try {
    const [tab] = await browser.tabs.query({active:true,currentWindow:true});
    if (version !== revision || site.textContent) return;
    const url = new URL(tab.url);
    if (url.protocol === "https:" && !url.username && !url.password && !url.hostname.endsWith(".")) {
      site.textContent = url.origin;
    } else site.textContent = "Open a secure HTTPS page";
  } catch {
    if (version === revision) site.textContent = "Open a secure HTTPS page";
  }
}
const favorites = new Set();
const scopes = ["here","all","fav"];
let rows = null, pending = null, origin = "", scope = "here", full = false, grants = new Set();
function selectScope(next) {
  scope = next;
  for (const id of scopes) node(id).setAttribute("aria-pressed",String(id === next));
}
function requestListing() {
  if (pending || full || scope === "fav" || (scope === "here" && rows)) return;
  pending = scope === "here" ? "site" : "search";
  hint.textContent = "";
  port.postMessage(pending);
}
function choose(next) {
  if (section.hidden) return;
  if (next === "here") field.value = "";
  selectScope(next);
  hint.textContent = "";
  if (next !== "fav") requestListing();
  filter();
  field.focus();
}
for (const id of scopes) node(id).onclick = () => choose(id);
node("widen").onclick = () => choose("all");
function reset() {
  favorites.clear();
  origin = "";
  full = false;
  grants = new Set();
  selectScope("here");
  rows = null;
  pending = null;
  field.value = "";
  list.replaceChildren();
  section.hidden = true;
  summary.textContent = "";
  revision++;
  site.textContent = "";
  hint.textContent = "";
}
// Same default key as Icon::Key in src/ui/vectors.rs (Lucide).
const keyPath = "M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z M16.5 7.5h.01";
const starPath = "M12 2l3 6 7 1-5 5 1 7-6-3-6 3 1-7-5-5 7-1z";
function entryIcon(name, outline) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", name);
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", outline);
  svg.append(path);
  return svg;
}

function filter() {
  const q = field.value.trim().toLowerCase();
  list.replaceChildren();
  node("widen").hidden = scope === "all" || pending !== null;
  summary.textContent = pending ? "Searching…" : "";
  const empty = node("empty");
  empty.textContent = "";
  if (pending || hint.textContent) return;
  if (scope === "fav" && !favorites.size) {
    empty.textContent = "Select an account icon to star it until this popup closes.";
    return;
  }
  if (!rows) return;
  const matches = rows.filter(r => {
    if (scope === "here" && r.url !== origin) return false;
    if (scope === "fav" && !favorites.has(r.uuid)) return false;
    return (r.title + " " + r.url).toLowerCase().includes(q);
  });
  summary.textContent = matches.length > 100 ? "100 of " + matches.length : String(matches.length);
  if (!matches.length) empty.textContent = scope === "here" ? "No logins for this site" : "No matching accounts";
  if (scope === "fav" && matches.length) empty.textContent = "Favorites last until this popup closes.";
  for (const row of matches.slice(0,100)) {
    const item = document.createElement("div");
    item.className = "row";
    const avatar = document.createElement("button");
    avatar.className = "avatar";
    avatar.append(entryIcon("key", keyPath), entryIcon("star", starPath));
    function mark() {
      const starred = favorites.has(row.uuid);
      avatar.setAttribute("aria-pressed",String(starred));
      avatar.setAttribute("aria-label","Favorite " + row.title + " " + row.uuid.slice(0,8));
      avatar.title = starred ? "Remove from favorites" : "Favorite until popup closes";
    }
    mark();
    avatar.onclick = () => {
      if (!favorites.delete(row.uuid)) favorites.add(row.uuid);
      if (scope === "fav") filter();
      else mark();
    };
    const copy = document.createElement("div");
    const name = document.createElement("bdi");
    const detail = document.createElement("span");
    const address = document.createElement("em");
    const id = document.createElement("code");
    name.textContent = row.title;
    address.textContent = row.url || "No saved address";
    id.textContent = "· " + row.uuid.slice(0,8);
    detail.append(address, id);
    copy.title = row.title + "\n" + address.textContent + " " + id.textContent;
    const fill = document.createElement("button");
    const remembered = scope === "here" && row.url === origin && grants.has(row.uuid);
    fill.className = "fill";
    fill.setAttribute("aria-label",(remembered ? "Fill: " : "Fill once: ") + row.title + " " + row.uuid.slice(0,8));
    fill.textContent = remembered ? "Fill" : "Fill once…";
    fill.onclick = () => {
      port.postMessage(remembered ? {kind:"fill",uuid:row.uuid,site:true} : {kind:"fill",uuid:row.uuid});
      reset();
      hint.textContent = "Checking the login form…";
    };
    copy.append(name, detail);
    item.append(avatar, copy, fill);
    list.append(item);
  }
}
field.addEventListener("input", () => {
  if (section.hidden) return;
  selectScope(field.value.trim() ? "all" : "here");
  hint.textContent = "";
  requestListing();
  filter();
});
function render(state) {
  if (state?.kind === "approval") {
    hint.textContent = "Review this request in RustPass.";
    return;
  }
  if (state?.kind === "fillFailed") {
    if (badge.dataset.state !== "connected" || !section.hidden) return;
    reset();
    render("connected");
    return;
  }
  if (state?.kind === "listing" && pending) {
    const isSite = pending === "site";
    full = !isSite;
    pending = null;
    rows = state.rows.sort((a,b) => Number(b.url === state.origin) - Number(a.url === state.origin));
    // Only a site listing carries authoritative grants; an All logins response
    // has none and must not erase the remembered labels used back in This site.
    if (isSite) {
      grants = new Set(Array.isArray(state.grants) ? state.grants.filter(g => typeof g === "string") : []);
    }
    revision++;
    origin = state.origin;
    site.textContent = origin;
    section.hidden = false;
    // A keystroke during the site request waits for the single native channel.
    requestListing();
    filter();
    return;
  }
  if (state?.kind === "failed" && pending) {
    const changed = (pending === "site" && scope === "all") || (pending === "search" && scope === "here");
    pending = null;
    rows = null;
    if (changed) { requestListing(); filter(); return; }
    summary.textContent = "";
    hint.textContent = state.reason === "disabled" ? "Enable Vault search in Vault settings → Browser." :
      state.reason === "limit" ? "Listing too large." : "Search unavailable. Check the HTTPS tab and try again.";
    return;
  }
  if (state?.kind === "waiting") {
    waiting = state.request;
    state = "waiting";
  }
  if (state?.kind === "clear") { reset(); state = "connected"; }
  if (!Object.hasOwn(messages,state) || (state === "connected" && section.hidden === false)) return;
  reset();
  const [label,title,detail,action] = messages[state];
  badge.dataset.state = home.dataset.state = state;
  badge.textContent = label;
  node("title").textContent = title;
  node("detail").textContent = detail;
  node("title").hidden = node("detail").hidden = state === "connected";
  cancelFill.hidden = state !== "waiting";
  if (cancelFill.hidden) waiting = undefined;
  pair.hidden = action !== "Pair";
  retry.hidden = state !== "connected" && (!action || action === "Pair");
  retry.textContent = action || "Check connection";
  if (state === "connected") {
    section.hidden = false;
    requestListing();
    filter();
    displaySite(revision);
    if (!home.hidden) field.focus();
  }
}
port.onMessage.addListener(render);
port.onDisconnect.addListener(() => {
  render("offline");
  retry.onclick = () => location.reload();
});
