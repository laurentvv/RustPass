"use strict";

// Injected into the isolated world of one already verified HTTPS document.
// No credential is passed in script arguments. The channel exists for one choice.
function prepareLogin(token, page, href) {
  const visible = field => !field.matches(":disabled, [readonly]") &&
    field.checkVisibility({opacityProperty:true, visibilityProperty:true}) &&
    field.getClientRects().length > 0;
  function inspect() {
    if (window !== window.top || window.origin !== page || location.href !== href) return;
    const passwords = [...document.querySelectorAll('input[type="password"]')].filter(visible);
    if (passwords.length !== 1) return;
    const password = passwords[0];
    const form = password.form;
    if (!form || password.autocomplete === "new-password") return;
    const action = new URL(form.getAttribute("action") || href, document.baseURI);
    if (action.origin !== page || action.protocol !== "https:" || action.username ||
        action.password || form.querySelector("[formaction]")) return;
    // Submit controls can belong to this form via the form attribute even
    // when they are outside its subtree.
    for (const control of document.querySelectorAll("[formaction]")) {
      if (control.form === form) return;
    }
    const inputs = [...document.querySelectorAll("input")].filter(input =>
      input.form === form && ["email","text"].includes(input.type) && visible(input));
    if (inputs.length !== 1) return;
    return {form,login:inputs[0],password,action:action.href};
  }
  const start = inspect();
  if (!start || document.visibilityState !== "visible") return false;
  const port = browser.runtime.connect({name:"fill:" + token});
  let done = false, awaitingVisibility = false;
  function cancel() {
    if (done) return;
    done = true;
    observer.disconnect();
    document.removeEventListener("freeze", cancel, true);
    window.removeEventListener("pagehide", cancel, true);
    window.removeEventListener("pageshow", restore, true);
    document.removeEventListener("visibilitychange", visibility, true);
    document.removeEventListener("input", edited, true);
    port.disconnect();
  }
  function restore(e) { if (e.persisted) cancel(); }
  // A desktop approval window can temporarily cover Firefox. A hidden form
  // cannot receive a fill. Navigation, suspension and tab changes still cancel.
  function visibility() {
    if (done || !awaitingVisibility || document.visibilityState !== "visible") return;
    if (!valid()) return cancel();
    awaitingVisibility = false;
    port.postMessage("ready");
  }
  function edited(e) { if (e.target === start.login || e.target === start.password) cancel(); }
  function valid() {
    const now = inspect();
    return now && now.form === start.form && now.login === start.login &&
      now.password === start.password && now.action === start.action;
  }
  const observer = new MutationObserver(changes => {
    if (changes.some(c => c.target === start.form || c.target === start.login ||
        c.target === start.password || [...c.removedNodes].some(n =>
          n.contains(start.form) || n.contains(start.login) || n.contains(start.password))) ||
        !valid()) cancel();
  });
  observer.observe(document, {subtree:true,childList:true,attributes:true,
    attributeFilter:["action","formaction","form","type","disabled","readonly","href","id"]});
  document.addEventListener("freeze", cancel, true);
  window.addEventListener("pagehide", cancel, true);
  window.addEventListener("pageshow", restore, true);
  document.addEventListener("visibilitychange", visibility, true);
  document.addEventListener("input", edited, true);
  port.onDisconnect.addListener(cancel);
  port.onMessage.addListener(message => {
    if (done) return;
    if (message.kind === "check") {
      if (!valid()) return cancel();
      awaitingVisibility = true;
      visibility();
      return;
    }
    cancel();
    if (message.kind !== "insert" || document.visibilityState !== "visible" || !valid()) return;
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set;
    set.call(start.login, message.login);
    set.call(start.password, message.password);
    for (const field of [start.login,start.password]) {
      field.dispatchEvent(new Event("input",{bubbles:true}));
      field.dispatchEvent(new Event("change",{bubbles:true}));
    }
  });
  port.postMessage("prepared");
  return true;
}
if (typeof module !== "undefined") module.exports = prepareLogin;
