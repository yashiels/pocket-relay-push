(function () {
  var registry = window.__HERMES_PLUGINS__;
  var sdk = window.__HERMES_PLUGIN_SDK__;
  if (!registry || !sdk) return;
  var React = sdk.React;
  var h = React.createElement;
  var qrScriptURL = new URL("qrcode.js", document.currentScript.src).href;
  var encoderPromise;

  function loadEncoder() {
    if (!encoderPromise) {
      encoderPromise = new Promise(function (resolve, reject) {
        var script = document.createElement("script");
        script.src = qrScriptURL;
        script.onload = function () { resolve(window.qrcode); };
        script.onerror = function () { reject(new Error("QR encoder unavailable")); };
        document.head.appendChild(script);
      });
    }
    return encoderPromise;
  }

  function PocketRelay() {
    var fields = React.useRef(null);
    var canvas = React.useRef(null);
    var encoder = React.useRef(null);
    var resultState = React.useState(null);
    var result = resultState[0], setResult = resultState[1];
    var readyState = React.useState(false);
    var ready = readyState[0], setReady = readyState[1];
    var messageState = React.useState("");
    var message = messageState[0], setMessage = messageState[1];

    React.useEffect(function () {
      var active = true;
      var form = fields.current;
      loadEncoder().then(function (factory) {
        if (active) { encoder.current = factory; setReady(true); }
      }).catch(function () {
        if (active) setMessage("Could not load the QR encoder. Reload this tab to try again.");
      });
      function prefill(name, value) {
        if (active && value && !form.elements[name].dataset.edited) form.elements[name].value = value;
      }
      sdk.fetchJSON("/api/config").then(function (config) {
        prefill("dashboardURL", config.dashboard && config.dashboard.public_url);
      }).catch(function () {});
      sdk.fetchJSON("/api/system/stats").then(function (stats) {
        prefill("name", stats.hostname);
      }).catch(function () {});
      sdk.fetchJSON("/api/auth/me").then(function (session) {
        prefill("username", session.username || (session.provider === "basic" ? session.user_id : ""));
      }).catch(function () {});
      function hide() {
        setResult(null);
        setMessage("");
        form.elements.password.value = "";
        form.elements.webuiPassword.value = "";
      }
      function visibilityChanged() { if (document.hidden) hide(); }
      document.addEventListener("visibilitychange", visibilityChanged);
      window.addEventListener("pagehide", hide);
      return function () {
        active = false;
        encoder.current = null;
        form.reset();
        document.removeEventListener("visibilitychange", visibilityChanged);
        window.removeEventListener("pagehide", hide);
      };
    }, []);

    React.useEffect(function () {
      if (!result) return;
      var qr = result.qr;
      var count = qr.getModuleCount();
      var scale = Math.max(4, Math.ceil(360 / (count + 8)));
      var size = (count + 8) * scale;
      var surface = canvas.current;
      surface.width = size;
      surface.height = size;
      var context = surface.getContext("2d");
      context.fillStyle = "#fff";
      context.fillRect(0, 0, size, size);
      context.fillStyle = "#000";
      for (var row = 0; row < count; row++) {
        for (var col = 0; col < count; col++) {
          if (qr.isDark(row, col)) context.fillRect((col + 4) * scale, (row + 4) * scale, scale, scale);
        }
      }
      var timer = window.setTimeout(function () {
        setResult(null);
        setMessage("Code expired. Generate a new Pocket Relay code to continue.");
        fields.current.elements.password.value = "";
        fields.current.elements.webuiPassword.value = "";
      }, 120000);
      return function () { window.clearTimeout(timer); };
    }, [result]);

    function generate(event) {
      event.preventDefault();
      setResult(null);
      setMessage("");
      var values = fields.current.elements;
      var payload = {
        v: 1,
        name: values.name.value.trim(),
        dashboard: {
          url: values.dashboardURL.value.trim(),
          username: values.username.value,
          password: values.password.value
        },
        push: true
      };
      if (values.webuiURL.value.trim()) {
        payload.webui = { url: values.webuiURL.value.trim(), password: values.webuiPassword.value };
      }
      try {
        [payload.dashboard.url, payload.webui && payload.webui.url].filter(Boolean).forEach(function (value) {
          var url = new URL(value);
          if (!/^https?:$/.test(url.protocol) || url.username || url.password) throw new Error("Invalid URL");
        });
      } catch (_) {
        setMessage("Enter an HTTP or HTTPS server URL without embedded credentials.");
        return;
      }
      try {
        var bytes = new TextEncoder().encode(JSON.stringify(payload));
        var encoded = btoa(Array.from(bytes, function (byte) { return String.fromCharCode(byte); }).join(""))
          .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        var url = "pocketrelay://connect#" + encoded;
        var qr = encoder.current(0, "L");
        qr.addData(url);
        qr.make();
        setResult({ url: url, qr: qr });
      } catch (_) {
        setMessage("These details are too long for a QR code. Shorten the name or URLs and try again.");
      }
    }

    function field(name, label, type, value, required) {
      return h("div", { key: name, style: { marginBottom: 16 } },
        h("label", { htmlFor: "pocket-relay-" + name, style: { display: "block", marginBottom: 6 } }, label),
        h(sdk.components.Input, {
          id: "pocket-relay-" + name, name: name, type: type, defaultValue: value,
          required: required, autoComplete: "off", style: { width: "100%" }
        }));
    }

    return h("section", { style: { maxWidth: 620, padding: 24, margin: "0 auto" } },
      h("h1", { style: { fontSize: 24, fontWeight: 600, marginBottom: 8 } }, "Pocket Relay"),
      h("p", { style: { marginBottom: 24 } }, "Add this server to Pocket Relay and pair push notifications with one scan."),
      h("form", {
        ref: fields, onSubmit: generate, autoComplete: "off",
        onChange: function (event) { event.target.dataset.edited = "true"; setResult(null); setMessage(""); }
      },
      field("name", "Name", "text", window.location.hostname, true),
      field("dashboardURL", "Dashboard URL", "url", window.location.origin, true),
      field("username", "Username", "text", "", false),
      field("password", "Password", "password", "", true),
      field("webuiURL", "Web UI URL (optional)", "url", "", false),
      field("webuiPassword", "Web UI password (optional)", "password", "", false),
      h(sdk.components.Button, { type: "submit", disabled: !ready }, ready ? "Generate" : "Loading QR encoder…")),
      h("p", { style: { marginTop: 16 } }, "The code and link contain your credentials. Keep them private. They hide after 2 minutes or when you leave this tab."),
      result && h("div", { style: { marginTop: 24 } },
        h("canvas", { ref: canvas, role: "img", "aria-label": "Scan to connect Pocket Relay", style: { display: "block", maxWidth: "100%", height: "auto", marginBottom: 16 } }),
        h("a", { href: result.url, style: { textDecoration: "underline", marginRight: 16 } }, "Open in Pocket Relay"),
        h(sdk.components.Button, {
          type: "button", onClick: async function () {
            try {
              await navigator.clipboard.writeText(result.url);
              setMessage("Pocket Relay link copied.");
            } catch (_) {
              setMessage("Could not copy. Use the Open in Pocket Relay link.");
            }
          }
        }, "Copy Pocket Relay link")),
      h("p", { role: "status", style: { marginTop: 16 } }, message));
  }

  registry.register("hermex-push", PocketRelay);
})();
