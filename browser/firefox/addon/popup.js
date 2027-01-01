"use strict";
const messages = {
  connecting: ["Connecting…", "Checking the active vault."],
  offline: ["Disconnected", "Open RustPass and enable browser integration.", "Reconnect"],
  locked: ["Vault locked", "Unlock your vault in RustPass.", "Check again"],
  unpaired: ["Pair Firefox", "Connect this Firefox profile to the active vault.", "Pair"],
  revoked: ["Pairing expired", "Pair again to use the active vault.", "Pair"],
  approving: ["Waiting for approval", "Review the pairing request in RustPass."],
  connected: ["Connected", "Firefox is paired with your active vault."],
  storage: ["Pairing unavailable", "Check local storage permissions in Firefox.", "Retry"]
};
const port = browser.runtime.connect({name:"status"});
const button = document.querySelector("button");
function render(state) {
  const [title, text, action] = messages[state];
  const status = document.querySelector("strong");
  status.dataset.state = state;
  status.textContent = title;
  document.querySelector("p").textContent = text;
  button.hidden = !action;
  button.textContent = action || "";
  button.onclick = () => port.postMessage(action === "Pair" ? "pair" : "retry");
}
port.onMessage.addListener(render);
port.onDisconnect.addListener(() => {
  render("offline");
  button.onclick = () => location.reload();
});
