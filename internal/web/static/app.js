// Passkey sign-in and enrollment. Served from 'self' so the CSP needs no inline script.
(function () {
  "use strict";
  function b64uToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function say(text) { var el = document.getElementById("msg"); if (el) el.textContent = text; }
  function post(path, body) {
    return fetch(path, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: body === undefined ? "" : JSON.stringify(body)
    }).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
        return j;
      });
    });
  }
  function encode(cred) {
    var r = cred.response, out = { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type, response: {} };
    out.response.clientDataJSON = bufToB64u(r.clientDataJSON);
    if (r.attestationObject) out.response.attestationObject = bufToB64u(r.attestationObject);
    if (r.authenticatorData) out.response.authenticatorData = bufToB64u(r.authenticatorData);
    if (r.signature) out.response.signature = bufToB64u(r.signature);
    if (r.userHandle) out.response.userHandle = bufToB64u(r.userHandle);
    if (r.getTransports) out.response.transports = r.getTransports();
    return out;
  }

  var login = document.getElementById("login");
  if (login) login.addEventListener("click", function () {
    login.disabled = true;
    say("Waiting for your passkey…");
    post("/auth/login/begin").then(function (opts) {
      var pk = opts.publicKey;
      pk.challenge = b64uToBuf(pk.challenge);
      (pk.allowCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
      return navigator.credentials.get({ publicKey: pk });
    }).then(function (cred) {
      return post("/auth/login/finish", encode(cred));
    }).then(function () { location.href = "/"; })
      .catch(function (e) { login.disabled = false; say("Sign-in failed: " + e.message); });
  });

  var enroll = document.getElementById("enroll");
  if (enroll) enroll.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var submit = enroll.querySelector("button");
    if (submit.disabled) return;
    submit.disabled = true;
    say("Creating a passkey…");
    post("/auth/enroll/begin", { code: document.getElementById("code").value.trim() }).then(function (opts) {
      var pk = opts.publicKey;
      pk.challenge = b64uToBuf(pk.challenge);
      pk.user.id = b64uToBuf(pk.user.id);
      (pk.excludeCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
      return navigator.credentials.create({ publicKey: pk });
    }).then(function (cred) {
      return post("/auth/enroll/finish", encode(cred));
    }).then(function () { location.href = "/"; })
      .catch(function (e) { submit.disabled = false; say("Enrollment failed: " + e.message); });
  });
})();
