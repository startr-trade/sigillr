// Sigillr: the passkey ceremonies (FTR-010). One same-origin script, no dependency, no build
// step. It binds by data attributes only:
//   form[data-passkey="create"|"get"] with its options in data-passkey-options (JSON);
//   [data-passkey-only] elements, hidden until the browser has passkeys;
//   [data-passkey-error], which receives messages as text.
// The answer goes in input[name=passkey], base64url without padding, and the form is
// submitted. If the person cancels or the call fails, nothing is submitted, so nothing counts.
(function () {
  "use strict";
  if (!window.PublicKeyCredential || !navigator.credentials) {
    return;
  }

  function toBuf(s) {
    var b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) {
      b64 += "=";
    }
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  function toB64(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function descriptors(list) {
    return (list || []).map(function (c) {
      return { type: c.type, id: toBuf(c.id) };
    });
  }

  function creationOptions(o) {
    var p = Object.assign({}, o);
    p.challenge = toBuf(o.challenge);
    p.user = Object.assign({}, o.user, { id: toBuf(o.user.id) });
    p.excludeCredentials = descriptors(o.excludeCredentials);
    return p;
  }

  function requestOptions(o) {
    var p = Object.assign({}, o);
    p.challenge = toBuf(o.challenge);
    p.allowCredentials = descriptors(o.allowCredentials);
    return p;
  }

  function encode(cred, create) {
    var r = cred.response;
    var response = { clientDataJSON: toB64(r.clientDataJSON) };
    if (create) {
      response.attestationObject = toB64(r.attestationObject);
    } else {
      response.authenticatorData = toB64(r.authenticatorData);
      response.signature = toB64(r.signature);
      if (r.userHandle) {
        response.userHandle = toB64(r.userHandle);
      }
    }
    return JSON.stringify({
      id: cred.id,
      rawId: toB64(cred.rawId),
      type: cred.type,
      response: response
    });
  }

  function say(form, text) {
    var el = form.querySelector("[data-passkey-error]");
    if (el) {
      el.textContent = text;
      el.hidden = false;
    }
  }

  function factor(form) {
    var checked = form.querySelector('input[name="factor"]:checked');
    return checked ? checked.value : "";
  }

  function bind(form) {
    var mode = form.getAttribute("data-passkey");
    var opts;
    try {
      opts = JSON.parse(form.getAttribute("data-passkey-options"));
    } catch (e) {
      return;
    }
    var field = form.querySelector('input[name="passkey"]');
    if (!opts || !field) {
      return;
    }
    if (mode === "get") {
      // A code is required only when a code is the factor.
      var code = form.querySelector('input[name="code"]');
      var sync = function () {
        if (code) {
          code.required = factor(form) !== "passkey";
        }
      };
      form.querySelectorAll('input[name="factor"]').forEach(function (r) {
        r.addEventListener("change", sync);
      });
      sync();
    }
    if (mode === "create" && typeof PublicKeyCredential.signalAllAcceptedCredentials === "function") {
      // Best effort: passkeys removed here disappear from the person's authenticator.
      PublicKeyCredential.signalAllAcceptedCredentials({
        rpId: opts.rp.id,
        userId: opts.user.id,
        allAcceptedCredentialIds: (opts.excludeCredentials || []).map(function (c) {
          return c.id;
        })
      }).catch(function () {});
    }
    var busy = false;
    form.addEventListener("submit", function (ev) {
      if (mode === "get" && factor(form) !== "passkey") {
        return;
      }
      ev.preventDefault();
      if (busy) {
        return;
      }
      busy = true;
      var call = mode === "create"
        ? navigator.credentials.create({ publicKey: creationOptions(opts) })
        : navigator.credentials.get({ publicKey: requestOptions(opts) });
      call.then(function (cred) {
        if (!cred) {
          throw new Error("no credential");
        }
        field.value = encode(cred, mode === "create");
        form.submit();
      }).catch(function () {
        busy = false;
        say(form, mode === "create"
          ? "The passkey was not added. You can try again."
          : "The passkey was not used. You can try again, or use a code.");
      });
    });
  }

  document.querySelectorAll("[data-passkey-only]").forEach(function (el) {
    el.hidden = false;
  });
  document.querySelectorAll("form[data-passkey]").forEach(bind);
})();
