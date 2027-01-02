"use strict";
const messages = {
  connecting: ["Connecting…", "Checking the active vault."],
  offline: ["Disconnected", "Open RustPass and enable browser integration.", "Reconnect"],
  locked: ["Vault locked", "Unlock your vault in RustPass.", "Check again"],
  unpaired: ["Pair Firefox", "Connect this Firefox profile to the active vault.", "Pair"],
  revoked: ["Pairing expired", "Pair again to use the active vault.", "Pair"],
  approving: ["Waiting for approval", "Review the pairing request in RustPass."],
  connected: ["Connected", "Search on a secure HTTPS page.", "Search vault"],
  storage: ["Pairing unavailable", "Check local storage permissions in Firefox.", "Retry"]
};
const port = browser.runtime.connect({name:"status"});
const button = document.querySelector("button");
const section = document.querySelector("section");
const field = document.querySelector("input");
const list = document.querySelector("ul");
const summary = document.querySelector("#summary");
const hint = document.querySelector("p");
let rows = [], searching = false;
function reset() {
  rows = [];
  searching = false;
  field.value = "";
  list.replaceChildren();
  section.hidden = true;
  summary.textContent = "";
  button.disabled = false;
}
function filter() {
  const q = field.value.trim().toLowerCase();
  const matches = rows.filter(r => (r.title + " " + r.url).toLowerCase().includes(q));
  summary.textContent = matches.length > 100 ? "Showing 100 of " + matches.length :
    matches.length ? "Vault results · " + matches.length : "No matching accounts";
  list.replaceChildren();
  for (const row of matches.slice(0,100)) {
    const item = document.createElement("li");
    const name = document.createElement("bdi");
    const detail = document.createElement("small");
    name.textContent = row.title;
    detail.textContent = (row.url || "No saved address") + " · " + row.uuid.slice(0,8);
    const fill = document.createElement("button");
    fill.textContent = "Fill once…";
    fill.onclick = () => {
      port.postMessage({kind:"fill",uuid:row.uuid});
      reset();
      hint.textContent = "Checking the login form…";
    };
    item.append(name, detail, fill);
    list.append(item);
  }
}
field.addEventListener("input", filter);
function render(state) {
  if (state?.kind === "approval") {
    hint.textContent = "Review this request in RustPass.";
    return;
  }
  if (state?.kind === "fillFailed") {
    render("connected");
    hint.textContent = "Nothing filled. Check the login form and try again.";
    return;
  }
  if (state?.kind === "listing" && searching) {
    rows = state.rows.sort((a,b) => Number(b.url === state.origin) - Number(a.url === state.origin));
    hint.textContent = state.origin;
    button.hidden = true;
    section.hidden = false;
    filter();
    field.focus();
    return;
  }
  if (state?.kind === "failed" && searching) {
    reset();
    hint.textContent = state.reason === "disabled" ? "Enable Vault search in Vault settings → Browser." :
      state.reason === "limit" ? "Listing too large." : "Search unavailable. Check the HTTPS tab and try again.";
    return;
  }
  if (state?.kind === "clear") { reset(); state = "connected"; }
  if (!Object.hasOwn(messages,state) || (state === "connected" && searching)) return;
  reset();
  const [title, text, action] = messages[state];
  const status = document.querySelector("strong");
  status.dataset.state = state;
  status.textContent = title;
  document.querySelector("p").textContent = text;
  button.hidden = !action;
  button.textContent = action || "";
  button.onclick = () => {
    if (state !== "connected") return port.postMessage(action === "Pair" ? "pair" : "retry");
    searching = true;
    button.disabled = true;
    hint.textContent = "Searching…";
    port.postMessage("search");
  };
}
port.onMessage.addListener(render);
port.onDisconnect.addListener(() => {
  render("offline");
  button.onclick = () => location.reload();
});
