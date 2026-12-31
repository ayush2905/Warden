/**
 * The dashboard's only script and stylesheet, served from our origin so the Content
 * Security Policy can forbid inline code. The script does the WebAuthn ceremonies:
 * passkey creation (invitation), login, and step-up for sensitive forms.
 */
export const APP_JS = String.raw`"use strict";
(function () {
  function toBytes(b64url) {
    var b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) b64 += "=";
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function toB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function showError(message) {
    var box = document.getElementById("error");
    if (!box) { alert(message); return; }
    box.textContent = message;
    box.hidden = false;
  }
  async function postJson(url, body) {
    var response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body || {}),
      credentials: "same-origin",
    });
    var data = await response.json().catch(function () { return {}; });
    if (!response.ok) throw new Error((data.error && data.error.message) || "Request failed.");
    return data;
  }
  function requestOptions(options) {
    var publicKey = Object.assign({}, options, { challenge: toBytes(options.challenge) });
    if (options.allowCredentials) {
      publicKey.allowCredentials = options.allowCredentials.map(function (c) {
        return Object.assign({}, c, { id: toBytes(c.id) });
      });
    }
    return publicKey;
  }
  function assertionJson(credential) {
    return {
      id: credential.id,
      rawId: toB64url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: toB64url(credential.response.clientDataJSON),
        authenticatorData: toB64url(credential.response.authenticatorData),
        signature: toB64url(credential.response.signature),
        userHandle: credential.response.userHandle ? toB64url(credential.response.userHandle) : undefined,
      },
      clientExtensionResults: credential.getClientExtensionResults(),
      authenticatorAttachment: credential.authenticatorAttachment || undefined,
    };
  }
  function supported() {
    if (window.PublicKeyCredential && navigator.credentials) return true;
    showError("This browser does not support passkeys.");
    return false;
  }

  async function register(button) {
    if (!supported()) return;
    button.disabled = true;
    try {
      var base = window.location.pathname;
      var options = await postJson(base + "/options");
      var publicKey = Object.assign({}, options, {
        challenge: toBytes(options.challenge),
        user: Object.assign({}, options.user, { id: toBytes(options.user.id) }),
        excludeCredentials: (options.excludeCredentials || []).map(function (c) {
          return Object.assign({}, c, { id: toBytes(c.id) });
        }),
      });
      var credential = await navigator.credentials.create({ publicKey: publicKey });
      await postJson(base + "/finish", {
        id: credential.id,
        rawId: toB64url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: toB64url(credential.response.clientDataJSON),
          attestationObject: toB64url(credential.response.attestationObject),
          transports: credential.response.getTransports ? credential.response.getTransports() : [],
        },
        clientExtensionResults: credential.getClientExtensionResults(),
        authenticatorAttachment: credential.authenticatorAttachment || undefined,
      });
      window.location.assign("/dashboard");
    } catch (error) {
      showError(error && error.message ? error.message : "Passkey creation failed.");
      button.disabled = false;
    }
  }

  async function login(button) {
    if (!supported()) return;
    button.disabled = true;
    try {
      var options = await postJson("/dashboard/login/options");
      var credential = await navigator.credentials.get({ publicKey: requestOptions(options) });
      await postJson("/dashboard/login/finish", assertionJson(credential));
      window.location.assign("/dashboard");
    } catch (error) {
      showError(error && error.message ? error.message : "Sign-in failed.");
      button.disabled = false;
    }
  }

  // Sensitive forms: ask the server for a challenge bound to this exact form's action,
  // confirm with the passkey, then submit the form with the assertion attached.
  async function stepUp(form) {
    if (!supported()) return;
    var button = form.querySelector("button[type=submit]");
    if (button) button.disabled = true;
    try {
      var data = new URLSearchParams(new FormData(form));
      data.set("_stage", "options");
      var response = await fetch(form.action, {
        method: "POST",
        headers: { accept: "application/json" },
        body: data,
        credentials: "same-origin",
      });
      var options = await response.json().catch(function () { return {}; });
      if (!response.ok) throw new Error((options.error && options.error.message) || "Request failed.");
      var credential = await navigator.credentials.get({ publicKey: requestOptions(options) });
      form.querySelector("input[name=assertion]").value = JSON.stringify(assertionJson(credential));
      form.submit();
    } catch (error) {
      showError(error && error.message ? error.message : "Passkey confirmation failed.");
      if (button) button.disabled = false;
    }
  }

  // Agent setup: a key held in a browser wallet signs the message shown on the page. The
  // server verifies the signature, so nothing here is trusted.
  async function walletSign(button) {
    if (!window.ethereum) { showError("No browser wallet found. Sign the message elsewhere and paste the signature."); return; }
    button.disabled = true;
    try {
      var signer = button.getAttribute("data-wallet-signer");
      var message = document.getElementById(button.getAttribute("data-wallet-message")).value;
      var accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
      if (!accounts.some(function (a) { return a.toLowerCase() === signer; })) {
        throw new Error("Connect the wallet account " + signer + " and try again.");
      }
      // Wallets refuse typed data for a chain other than the active one.
      var chainId = "0x" + Number(JSON.parse(message).domain.chainId).toString(16);
      await window.ethereum.request({ method: "wallet_switchEthereumChain", params: [{ chainId: chainId }] });
      document.getElementById(button.getAttribute("data-wallet-target")).value =
        await window.ethereum.request({ method: "eth_signTypedData_v4", params: [signer, message] });
    } catch (error) {
      showError(error && error.message ? error.message : "The wallet did not sign.");
    }
    button.disabled = false;
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("button[data-wallet-message]").forEach(function (button) {
      button.addEventListener("click", function () { walletSign(button); });
    });
    var registerButton = document.getElementById("register-passkey");
    if (registerButton) registerButton.addEventListener("click", function () { register(registerButton); });
    var loginButton = document.getElementById("login-passkey");
    if (loginButton) loginButton.addEventListener("click", function () { login(loginButton); });
    document.querySelectorAll("form[data-step-up]").forEach(function (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        stepUp(form);
      });
    });
    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
      form.addEventListener("submit", function (event) {
        if (!window.confirm(form.getAttribute("data-confirm"))) event.preventDefault();
      });
    });
  });
})();
`;

export const APP_CSS = `
:root { --ink: #1b1f24; --muted: #5b6470; --line: #d9dee4; --bg: #f6f7f9; --card: #fff; --accent: #1f5fbf;
  --ok: #1d7a46; --warn: #9a6200; --bad: #b42318; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--ink); }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); line-height: 1.45; }
header { background: var(--card); border-bottom: 1px solid var(--line); padding: 0.75rem 1.5rem; display: flex; gap: 1.25rem; align-items: center; flex-wrap: wrap; }
header .brand { font-weight: 700; margin-right: 0.5rem; }
header nav { display: flex; gap: 1rem; flex-wrap: wrap; }
header nav a { color: var(--muted); text-decoration: none; }
header nav a[aria-current=page] { color: var(--ink); font-weight: 600; }
header .who { margin-left: auto; color: var(--muted); font-size: 0.9rem; display: flex; gap: 0.75rem; align-items: center; }
main { max-width: 1100px; margin: 1.5rem auto; padding: 0 1.5rem; }
h1 { font-size: 1.4rem; margin: 0 0 1rem; }
h2 { font-size: 1.1rem; margin: 1.5rem 0 0.5rem; }
h3 { font-size: 0.95rem; margin: 1rem 0 0.3rem; }
h3::first-letter { text-transform: uppercase; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 0.92rem; }
th { background: #eef1f4; font-weight: 600; }
tr:last-child td { border-bottom: none; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; word-break: break-all; }
pre { background: #0f1720; color: #e6edf3; padding: 0.75rem; border-radius: 6px; overflow-x: auto; font-size: 0.8rem; white-space: pre-wrap; word-break: break-all; }
.muted { color: var(--muted); }
.badge { display: inline-block; padding: 0.1rem 0.5rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; background: #e8ecf1; }
.badge.executed, .badge.applied, .badge.sent, .badge.active, .badge.signed { background: #dcf3e5; color: var(--ok); }
.badge.held, .badge.pending, .badge.awaiting_signature, .badge.broadcasting, .badge.invited, .badge.awaiting_proofs, .badge.deploying { background: #fdf0d5; color: var(--warn); }
.badge.rejected, .badge.cancelled, .badge.failed, .badge.lapsed, .badge.superseded, .badge.expired { background: #fde4e1; color: var(--bad); }
.flash { background: #dcf3e5; border: 1px solid #b4e2c6; color: var(--ok); padding: 0.6rem 0.9rem; border-radius: 6px; margin-bottom: 1rem; }
.error { background: #fde4e1; border: 1px solid #f5bdb6; color: var(--bad); padding: 0.6rem 0.9rem; border-radius: 6px; margin-bottom: 1rem; }
.actions { display: flex; gap: 0.5rem; flex-wrap: wrap; }
.spaced { margin-top: 0.75rem; }
form.inline { display: inline; margin: 0; }
button { font: inherit; padding: 0.4rem 0.9rem; border-radius: 6px; border: 1px solid var(--line); background: var(--card); cursor: pointer; }
button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
button.danger { color: var(--bad); }
button:disabled { opacity: 0.6; cursor: wait; }
label { display: block; font-weight: 600; font-size: 0.9rem; margin: 0.6rem 0 0.2rem; }
input[type=text], input[type=email], textarea { width: 100%; max-width: 32rem; font: inherit; padding: 0.4rem 0.5rem; border: 1px solid var(--line); border-radius: 6px; }
textarea { min-height: 6rem; font-family: ui-monospace, Menlo, monospace; font-size: 0.85rem; }
.checks label { display: inline-flex; gap: 0.3rem; font-weight: 400; margin-right: 1rem; }
.hint { color: var(--muted); font-size: 0.85rem; margin: 0.2rem 0 0; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.3rem 1rem; margin: 0; }
dt { color: var(--muted); }
dd { margin: 0; }
.center { max-width: 28rem; margin: 4rem auto; text-align: center; }
`;
