// Self-contained enrollment page for WebAuthn/passkey device enrollment and
// the "hey it's me" approval test. Served by the HTTP adapter at GET /enroll.
// Zero external assets: inline CSS/JS only, no fonts, no CDN. The unlock
// token lives in a JS variable (memory only) — never localStorage, never a
// cookie. The page is static HTML; it contains no identity data and every
// action still goes through the authenticated /v1 and /v5 endpoints.
//
// WebAuthn requires a secure context (HTTPS, or localhost for development)
// and an RP ID that matches the serving domain; the page derives both from
// location and says so plainly when the context cannot work.
export const ENROLL_PAGE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>withME — Enroll this device</title>
<style>
  :root{
    --ivory:#faf6ec; --paper:#fffdf7; --ink:#171410; --charcoal:#26221b;
    --gold:#b8860b; --gold-bright:#d4a017; --gold-soft:#f3e5bd;
    --muted:#6f675a; --line:#e5dcc4; --bad:#9c2b1b; --good:#2e6b34;
  }
  *{box-sizing:border-box}
  html{-webkit-text-size-adjust:100%}
  body{
    margin:0; background:var(--ivory); color:var(--ink);
    font-family:Georgia,"Times New Roman",serif; line-height:1.55;
    background-image:radial-gradient(circle at 85% -10%, rgba(212,160,23,.18), transparent 55%);
  }
  main{max-width:34rem; margin:0 auto; padding:1.25rem 1rem 3rem}
  header{text-align:center; padding:1.5rem 0 .5rem}
  .bee{width:44px;height:44px;margin:0 auto .35rem;display:block}
  h1{font-size:2rem; margin:.1rem 0; letter-spacing:.01em}
  h1 .me{color:var(--gold)}
  .tag{font-style:italic; color:var(--muted); margin:.15rem 0 0}
  .lede{margin:1rem 0 0; font-size:1.02rem}
  section{
    background:var(--paper); border:1px solid var(--line); border-radius:14px;
    padding:1.1rem 1.1rem 1.2rem; margin-top:1rem;
    box-shadow:0 1px 3px rgba(23,20,16,.06);
  }
  section[hidden]{display:none}
  h2{font-size:1.15rem; margin:.1rem 0 .4rem}
  h2 .step{color:var(--gold); font-size:.85rem; letter-spacing:.14em; text-transform:uppercase; display:block; margin-bottom:.15rem}
  p{margin:.45rem 0}
  .small{font-size:.9rem; color:var(--muted)}
  label{display:block; font-size:.92rem; margin:.8rem 0 .25rem}
  input[type=text],input[type=password]{
    width:100%; padding:.8rem .85rem; font-size:1.05rem; font-family:inherit;
    border:1px solid var(--line); border-radius:10px; background:#fff; color:var(--ink);
  }
  input:focus{outline:2px solid var(--gold-bright); outline-offset:1px; border-color:var(--gold)}
  button{
    appearance:none; border:0; border-radius:999px; cursor:pointer;
    font-family:inherit; font-size:1.02rem; padding:.85rem 1.4rem; margin-top:1rem;
    background:var(--ink); color:var(--ivory); width:100%;
  }
  button.gold{background:linear-gradient(180deg,var(--gold-bright),var(--gold)); color:#fff}
  button.ghost{background:transparent; color:var(--ink); border:1px solid var(--line)}
  button.small-btn{width:auto; padding:.45rem 1rem; font-size:.9rem; margin-top:0}
  button:disabled{opacity:.45; cursor:wait}
  .status{margin-top:.9rem; padding:.7rem .85rem; border-radius:10px; font-size:.95rem; display:none}
  .status.show{display:block}
  .status.err{background:#fbeae6; color:var(--bad); border:1px solid #efc4ba}
  .status.ok{background:#eaf3ea; color:var(--good); border:1px solid #c4dcc6}
  .status.info{background:var(--gold-soft); color:var(--charcoal); border:1px solid var(--line)}
  ul.creds{list-style:none; margin:.6rem 0 0; padding:0}
  ul.creds li{
    border:1px solid var(--line); border-radius:10px; padding:.7rem .85rem; margin-top:.55rem;
    display:flex; justify-content:space-between; align-items:center; gap:.8rem; flex-wrap:wrap;
  }
  .cred-meta{font-size:.88rem; color:var(--muted)}
  .cred-id{font-family:ui-monospace,Menlo,Consolas,monospace; font-size:.85rem; word-break:break-all}
  .pill{display:inline-block; font-size:.75rem; letter-spacing:.08em; text-transform:uppercase;
    padding:.12rem .55rem; border-radius:999px; border:1px solid var(--line); color:var(--muted)}
  .pill.active{color:var(--good); border-color:#c4dcc6}
  .pill.revoked{color:var(--bad); border-color:#efc4ba}
  footer{margin-top:1.6rem; text-align:center; color:var(--muted); font-size:.88rem}
  .rule{height:1px; background:linear-gradient(90deg,transparent,var(--gold),transparent); margin:1.2rem 0 0; border:0}
</style>
</head>
<body>
<main>
  <header>
    <svg class="bee" viewBox="0 0 48 48" aria-hidden="true">
      <polygon points="24,4 41,14 41,34 24,44 7,34 7,14" fill="none" stroke="#b8860b" stroke-width="2"/>
      <ellipse cx="24" cy="27" rx="7" ry="9" fill="#d4a017"/>
      <path d="M18 22h12M17.5 27h13M18.5 32h11" stroke="#171410" stroke-width="2.4"/>
      <ellipse cx="16" cy="16" rx="6" ry="3.6" fill="#f3e5bd" transform="rotate(-28 16 16)"/>
      <ellipse cx="32" cy="16" rx="6" ry="3.6" fill="#f3e5bd" transform="rotate(28 32 16)"/>
    </svg>
    <h1>with<span class="me">ME</span></h1>
    <p class="tag">Wherever I Travel, Have My Everything.</p>
    <p class="lede">Enroll this device so a brand-new account can ask it,
    <em>&ldquo;hey, it&rsquo;s me&rdquo;</em> — and only unlock when you approve.</p>
  </header>

  <div id="context-warning" class="status err" role="alert"></div>

  <section id="step-unlock">
    <h2><span class="step">Step 1</span>Unlock with your passphrase</h2>
    <p class="small">Enrollment only happens from an already-unlocked session.
    That is deliberate: someone holding only your passphrase on a new account
    cannot enroll their own device.</p>
    <label for="handle">Handle</label>
    <input id="handle" type="text" autocomplete="username" autocapitalize="none" spellcheck="false">
    <label for="passphrase">Passphrase</label>
    <input id="passphrase" type="password" autocomplete="current-password">
    <button id="unlock-btn" class="gold" type="button">Unlock</button>
    <div id="unlock-status" class="status" role="status"></div>
  </section>

  <section id="step-enroll" hidden>
    <h2><span class="step">Step 2</span>Enroll this device</h2>
    <p class="small">Your phone will ask for fingerprint, face, or device PIN.
    withME stores only the credential <strong>public key</strong> — never a
    biometric template, sample, or private key. Those never leave this device.</p>
    <button id="enroll-btn" class="gold" type="button">Enroll this device</button>
    <div id="enroll-status" class="status" role="status"></div>

    <h2 style="margin-top:1.4rem">Enrolled devices</h2>
    <ul id="cred-list" class="creds"></ul>
    <p id="cred-empty" class="small">No devices enrolled yet.</p>
    <button id="refresh-btn" class="ghost" type="button">Refresh list</button>
  </section>

  <section id="step-test" hidden>
    <h2><span class="step">Step 3</span>Test &ldquo;hey, it&rsquo;s me&rdquo;</h2>
    <p class="small">This locks your session, then runs the real cold-start flow:
    passphrase first — <strong>no session issued</strong> — then this enrolled
    device approves, and only then does anything unlock. Recognition is a
    signal, never a credential; the passphrase and your approval are the proof.</p>
    <label for="test-passphrase">Passphrase (again, as a new account would)</label>
    <input id="test-passphrase" type="password" autocomplete="current-password">
    <button id="test-btn" class="gold" type="button">Lock &amp; test approval</button>
    <div id="test-status" class="status" role="status"></div>
    <button id="lock-btn" class="ghost" type="button">Lock session</button>
  </section>

  <hr class="rule">
  <footer>
    <p>Passphrase + enrolled-device approval. Biometric alone never unlocks.<br>
    Built by Stephanie Coombs, founder of Beecome.</p>
  </footer>
</main>
<script>
"use strict";
// Token lives in memory only — never persisted to browser storage or cookies.
var sessionToken = null;
var currentHandle = "";

function $(id) { return document.getElementById(id); }

function b64uToBuf(s) {
  var b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4) b64 += "=";
  var bin = atob(b64);
  var buf = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
function bufToB64u(buf) {
  var bytes = new Uint8Array(buf);
  var bin = "";
  var chunk = 0x8000;
  for (var i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
}

function setStatus(id, kind, msg) {
  var el = $(id);
  el.className = "status show " + kind;
  el.textContent = msg;
}
function clearStatus(id) { $(id).className = "status"; $(id).textContent = ""; }

function humanError(e) {
  if (e && e.name === "NotAllowedError") {
    return "The device prompt was cancelled or timed out. Nothing changed — try again when ready.";
  }
  if (e && e.name === "InvalidStateError") {
    return "This device already has a credential for this account. It may already be enrolled — check the list below.";
  }
  if (e && e.name === "SecurityError") {
    return "The browser refused: WebAuthn needs HTTPS (or localhost) and a domain that matches this page. Check how this page is hosted.";
  }
  if (e && e.message) return e.message;
  return "Something went wrong. Nothing was changed.";
}

async function api(path, options) {
  options = options || {};
  var headers = { "content-type": "application/json" };
  if (options.token) headers["authorization"] = "Bearer " + options.token;
  var res = await fetch(path, {
    method: options.method || "POST",
    headers: headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  var data = null;
  try { data = await res.json(); } catch (e) { /* non-JSON */ }
  if (!res.ok) {
    var msg = data && data.error && data.error.message
      ? data.error.message
      : "Request failed (" + res.status + ").";
    throw new Error(msg);
  }
  return data;
}

function rp() {
  return { rpId: location.hostname, expectedOrigins: [location.origin] };
}

function checkContext() {
  var warn = $("context-warning");
  if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) {
    warn.className = "status show err";
    warn.textContent = "This browser context cannot do passkey enrollment. " +
      "Open this page over HTTPS on the device you want to enroll " +
      "(localhost works for development). Until then, the buttons below will fail honestly rather than pretend.";
    return false;
  }
  return true;
}

async function refreshCredentials() {
  var data = await api("/v5/webauthn/credentials", { method: "GET", token: sessionToken });
  var list = $("cred-list");
  list.innerHTML = "";
  var creds = data.credentials || [];
  $("cred-empty").style.display = creds.length ? "none" : "";
  creds.forEach(function (c) {
    var li = document.createElement("li");
    var left = document.createElement("div");
    var idEl = document.createElement("div");
    idEl.className = "cred-id";
    idEl.textContent = c.credentialId.slice(0, 18) + "…";
    var meta = document.createElement("div");
    meta.className = "cred-meta";
    meta.textContent = "Enrolled " + new Date(c.enrolledAt).toLocaleString() +
      (c.lastUsedAt ? " · last used " + new Date(c.lastUsedAt).toLocaleString() : " · never used");
    var pill = document.createElement("span");
    pill.className = "pill " + (c.revokedAt ? "revoked" : "active");
    pill.textContent = c.revokedAt ? "Revoked" : "Active";
    left.appendChild(idEl); left.appendChild(meta); left.appendChild(pill);
    li.appendChild(left);
    if (!c.revokedAt) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "ghost small-btn";
      btn.textContent = "Revoke";
      btn.addEventListener("click", async function () {
        if (!confirm("Revoke this device? It will no longer be able to approve unlocks.")) return;
        btn.disabled = true;
        try {
          await api("/v5/webauthn/credentials/revoke", { token: sessionToken, body: { credentialId: c.id } });
          setStatus("enroll-status", "ok", "Device revoked. It can no longer approve unlocks.");
          await refreshCredentials();
        } catch (e) {
          setStatus("enroll-status", "err", humanError(e));
          btn.disabled = false;
        }
      });
      li.appendChild(btn);
    }
    list.appendChild(li);
  });
}

function showUnlocked() {
  $("step-enroll").hidden = false;
  $("step-test").hidden = false;
}

$("unlock-btn").addEventListener("click", async function () {
  clearStatus("unlock-status");
  var handle = $("handle").value.trim();
  var passphrase = $("passphrase").value;
  if (!handle || !passphrase) {
    setStatus("unlock-status", "err", "Enter your handle and passphrase.");
    return;
  }
  this.disabled = true;
  try {
    var data = await api("/v1/unlock", { body: { handle: handle, passphrase: passphrase } });
    sessionToken = data.token.token;
    currentHandle = handle;
    $("passphrase").value = "";
    setStatus("unlock-status", "ok", "Unlocked. Now enroll this device below.");
    showUnlocked();
    await refreshCredentials();
  } catch (e) {
    setStatus("unlock-status", "err", humanError(e));
  } finally {
    this.disabled = false;
  }
});

$("enroll-btn").addEventListener("click", async function () {
  clearStatus("enroll-status");
  if (!sessionToken) { setStatus("enroll-status", "err", "Unlock first (Step 1)."); return; }
  if (!checkContext()) return;
  this.disabled = true;
  try {
    var begin = await api("/v5/webauthn/register/begin", {
      token: sessionToken,
      body: Object.assign(rp(), {
        rpName: "withME",
        userName: currentHandle,
        authenticatorAttachment: "platform",
      }),
    });
    var pk = begin.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.user.id = b64uToBuf(pk.user.id);
    pk.excludeCredentials = (pk.excludeCredentials || []).map(function (c) {
      return { type: c.type, id: b64uToBuf(c.id), transports: c.transports };
    });
    setStatus("enroll-status", "info", "Approve on this device — fingerprint, face, or PIN…");
    var cred = await navigator.credentials.create({ publicKey: pk });
    if (!cred) throw new Error("No credential was created.");
    var transports = [];
    try { transports = cred.response.getTransports ? cred.response.getTransports() : []; } catch (e) { transports = []; }
    await api("/v5/webauthn/register/complete", {
      token: sessionToken,
      body: {
        registrationId: begin.registrationId,
        credential: {
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment || undefined,
          response: {
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
            attestationObject: bufToB64u(cred.response.attestationObject),
            transports: transports,
          },
        },
      },
    });
    setStatus("enroll-status", "ok", "This device is enrolled. It can now approve “hey, it’s me” unlocks.");
    await refreshCredentials();
  } catch (e) {
    setStatus("enroll-status", "err", humanError(e));
  } finally {
    this.disabled = false;
  }
});

$("refresh-btn").addEventListener("click", async function () {
  this.disabled = true;
  try { await refreshCredentials(); }
  catch (e) { setStatus("enroll-status", "err", humanError(e)); }
  finally { this.disabled = false; }
});

$("lock-btn").addEventListener("click", async function () {
  this.disabled = true;
  try {
    if (sessionToken) await api("/v1/lock", { token: sessionToken, body: {} });
  } catch (e) { /* locking locally regardless */ }
  sessionToken = null;
  $("step-enroll").hidden = true;
  $("step-test").hidden = true;
  setStatus("unlock-status", "info", "Locked. Unlock again whenever you are ready.");
  this.disabled = false;
});

$("test-btn").addEventListener("click", async function () {
  clearStatus("test-status");
  var passphrase = $("test-passphrase").value;
  if (!currentHandle) { setStatus("test-status", "err", "Unlock in Step 1 first so we know your handle."); return; }
  if (!passphrase) { setStatus("test-status", "err", "Enter your passphrase for the test."); return; }
  if (!checkContext()) return;
  this.disabled = true;
  var approvalId = null;
  try {
    // Real cold-start: drop the live session first.
    if (sessionToken) {
      try { await api("/v1/lock", { token: sessionToken, body: {} }); } catch (e) { /* already locked */ }
      sessionToken = null;
    }
    var begin = await api("/v5/hey-its-me/begin", {
      body: Object.assign(rp(), {
        handle: currentHandle,
        passphrase: passphrase,
        context: "New account sign-in — enrollment page test",
      }),
    });
    approvalId = begin.approvalId;
    $("test-passphrase").value = "";
    setStatus("test-status", "info",
      "Passphrase accepted — no session yet. Approve on this enrolled device: " +
      (begin.context || "hey, it’s me"));
    var pk = begin.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.allowCredentials = (pk.allowCredentials || []).map(function (c) {
      return { type: c.type, id: b64uToBuf(c.id), transports: c.transports };
    });
    var assertion = await navigator.credentials.get({ publicKey: pk });
    if (!assertion) throw new Error("No approval was returned.");
    var done = await api("/v5/hey-its-me/complete", {
      body: {
        approvalId: approvalId,
        assertion: {
          id: assertion.id,
          rawId: bufToB64u(assertion.rawId),
          type: assertion.type,
          authenticatorAttachment: assertion.authenticatorAttachment || undefined,
          response: {
            clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
            authenticatorData: bufToB64u(assertion.response.authenticatorData),
            signature: bufToB64u(assertion.response.signature),
            userHandle: assertion.response.userHandle ? bufToB64u(assertion.response.userHandle) : null,
          },
        },
      },
    });
    sessionToken = done.token.token;
    approvalId = null;
    setStatus("test-status", "ok", "Hey, it’s you. Approval verified and a fresh session issued — the full flow works.");
    showUnlocked();
    await refreshCredentials();
  } catch (e) {
    if (approvalId) {
      try { await api("/v5/hey-its-me/cancel", { body: { approvalId: approvalId } }); } catch (e2) { /* consumed/expired */ }
    }
    setStatus("test-status", "err", humanError(e));
  } finally {
    this.disabled = false;
  }
});

checkContext();
</script>
</body>
</html>
`;
