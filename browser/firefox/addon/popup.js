"use strict";
const messages = {
  connecting:["Checking","Connecting to RustPass…","Checking the local desktop connection."],
  offline:["Offline","Proxy cannot reach RustPass","Open RustPass and enable browser integration.","Reconnect"],
  locked:["Locked","Vault locked","Unlock your vault in RustPass.","Check again"],
  unpaired:["Unpaired","Pair a disposable test vault","Use synthetic data only. Approve pairing in RustPass, then enable Vault search under Vault settings → Browser.","Pair"],
  revoked:["Unpaired","Pairing expired","Pair again to use the active vault.","Pair"],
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
  } catch { /* Restricted browser pages may have no accessible URL. */ }
}
let rows = null, pending = false;
function reset() {
  rows = null;
  pending = false;
  field.value = "";
  list.replaceChildren();
  section.hidden = true;
  summary.textContent = "";
  revision++;
  site.textContent = "";
  hint.textContent = "";
}
function filter() {
  const q = field.value.trim().toLowerCase();
  if (!q || !rows) {
    list.replaceChildren();
    summary.textContent = q && pending ? "Searching…" : "";
    return;
  }
  const matches = rows.filter(r => (r.title + " " + r.url).toLowerCase().includes(q));
  summary.textContent = matches.length > 100 ? "Showing 100 of " + matches.length :
    matches.length ? "Vault results · " + matches.length : "No matching accounts";
  list.replaceChildren();
  for (const row of matches.slice(0,100)) {
    const item = document.createElement("button");
    const name = document.createElement("bdi");
    const detail = document.createElement("span");
    const address = document.createElement("em");
    const id = document.createElement("code");
    name.textContent = row.title;
    address.textContent = row.url || "No saved address";
    id.textContent = "· " + row.uuid.slice(0,8);
    detail.append(address, id);
    item.title = row.title + "\n" + address.textContent + " " + id.textContent;
    const fill = document.createElement("b");
    fill.textContent = "Fill once…";
    item.onclick = () => {
      port.postMessage({kind:"fill",uuid:row.uuid});
      reset();
      hint.textContent = "Checking the login form…";
    };
    item.append(name, detail, fill);
    list.append(item);
  }
}
field.addEventListener("input", () => {
  if (section.hidden) return;
  // Focus and status updates never request metadata. Filter subsequent edits locally.
  if (field.value.trim() && !pending && !rows) {
    pending = true;
    hint.textContent = "";
    port.postMessage("search");
  }
  filter();
});
function render(state) {
  if (state?.kind === "approval") {
    hint.textContent = "Review this request in RustPass.";
    return;
  }
  if (state?.kind === "fillFailed") {
    if (badge.dataset.state !== "connected") return;
    reset();
    render("connected");
    hint.textContent = "Nothing filled. Check the login form and try again.";
    return;
  }
  if (state?.kind === "listing" && pending) {
    pending = false;
    rows = state.rows.sort((a,b) => Number(b.url === state.origin) - Number(a.url === state.origin));
    revision++;
    site.textContent = state.origin;
    section.hidden = false;
    filter();
    return;
  }
  if (state?.kind === "failed" && pending) {
    pending = false;
    summary.textContent = "";
    hint.textContent = state.reason === "disabled" ? "Enable Vault search in Vault settings → Browser." :
      state.reason === "limit" ? "Listing too large." : "Search unavailable. Check the HTTPS tab and try again.";
    return;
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
  pair.hidden = action !== "Pair";
  retry.hidden = !action || action === "Pair";
  retry.textContent = action || "";
  if (state === "connected") {
    section.hidden = false;
    displaySite(revision);
    if (!home.hidden) field.focus();
  }
}
port.onMessage.addListener(render);
port.onDisconnect.addListener(() => {
  render("offline");
  retry.onclick = () => location.reload();
});
