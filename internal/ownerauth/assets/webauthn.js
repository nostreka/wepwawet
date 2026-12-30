// Owner passkey flows for the Wepwawet cockpit. The browser's own JSON
// serialization carries the ceremony, so nothing here re-encodes a challenge
// or credential material by hand. Loaded from <head>, so the theme is settled
// before the first paint and the buttons are wired once the page exists.
(function () {
  "use strict";

  try {
    document.documentElement.dataset.theme = localStorage.getItem("wepwawet-theme") ||
      (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  } catch {}

  function problem() {
    return document.getElementById("owner-problem");
  }

  function show(message) {
    var target = problem();
    target.textContent = message;
    target.hidden = false;
  }

  function supported() {
    return window.PublicKeyCredential &&
      typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
      typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function";
  }

  function csrf() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  }

  async function post(path, payload) {
    var headers = { "Content-Type": "application/json", "Accept": "application/json" };
    var token = csrf();
    if (token) {
      headers["X-Wepwawet-CSRF"] = token;
    }
    var response = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: JSON.stringify(payload || {})
    });
    var result = await response.json().catch(function () { return {}; });
    if (!response.ok) {
      throw new Error(result.error || "the server refused this step");
    }
    return result;
  }

  async function login() {
    var options = await post("/session/login/begin");
    var assertion = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)
    });
    var result = await post("/session/login/finish", {
      credential: assertion.toJSON(),
      next: document.body.dataset.next || "/"
    });
    window.location.assign(result.next || "/");
  }

  async function enroll() {
    var label = document.getElementById("owner-label");
    var options = await post("/session/enroll/begin");
    var credential = await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey)
    });
    var result = await post("/session/enroll/finish", {
      credential: credential.toJSON(),
      label: label ? label.value : ""
    });
    window.location.assign(result.next || "/session/passkeys");
  }

  function wire(id, run) {
    var button = document.getElementById(id);
    if (!button) {
      return;
    }
    button.addEventListener("click", async function () {
      problem().hidden = true;
      button.disabled = true;
      try {
        if (!supported()) {
          throw new Error("this browser does not support passkeys");
        }
        await run();
      } catch (error) {
        show(error && error.message ? error.message : String(error));
        button.disabled = false;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    wire("owner-login", login);
    wire("owner-enroll", enroll);
  });
})();
