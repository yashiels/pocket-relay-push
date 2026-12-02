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
    var canvas = React.useRef(null);
    var encoder = React.useRef(null);
    var resultState = React.useState(null);
    var result = resultState[0], setResult = resultState[1];
    var devicesState = React.useState([]);
    var devices = devicesState[0], setDevices = devicesState[1];
    var readyState = React.useState(false);
    var ready = readyState[0], setReady = readyState[1];
    var busyState = React.useState(false);
    var busy = busyState[0], setBusy = busyState[1];
    var secondsState = React.useState(0);
    var seconds = secondsState[0], setSeconds = secondsState[1];
    var messageState = React.useState("");
    var message = messageState[0], setMessage = messageState[1];
    var base = "/api/plugins/hermex-push/tunnel";

    function refresh() {
      return sdk.fetchJSON(base + "/devices").then(function (response) {
        setDevices(response.devices || []);
      }).catch(function () { setMessage("Tunnel unavailable. Enable it and check the listener's public URL and authentication."); });
    }

    React.useEffect(function () {
      var active = true;
      loadEncoder().then(function (factory) {
        if (active) { encoder.current = factory; setReady(true); }
      }).catch(function () { if (active) setMessage("Could not load the QR encoder. Reload this tab to try again."); });
      refresh();
      function hide() { setResult(null); }
      function visibilityChanged() { if (document.hidden) hide(); }
      document.addEventListener("visibilitychange", visibilityChanged);
      window.addEventListener("pagehide", hide);
      return function () {
        active = false;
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
      function tick() {
        var remaining = Math.max(0, Math.ceil((result.expires - Date.now()) / 1000));
        setSeconds(remaining);
        if (!remaining) { setResult(null); setMessage("Code expired. Pair a device to generate a new code."); }
      }
      tick();
      var timer = window.setInterval(tick, 1000);
      return function () { window.clearInterval(timer); };
    }, [result]);

    async function pair() {
      setBusy(true);
      setResult(null);
      setMessage("");
      try {
        var response = await sdk.fetchJSON(base + "/pair", { method: "POST" });
        var qr = encoder.current(0, "L");
        qr.addData(response.url);
        qr.make();
        setResult({ url: response.url, code: response.code, qr: qr, expires: Date.now() + response.expires_in * 1000 });
      } catch (_) { setMessage("Could not create a code. Check that the tunnel is connected."); }
      finally { setBusy(false); }
    }

    async function revoke(device) {
      setBusy(true);
      try {
        await sdk.fetchJSON(base + "/revoke", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ keyHash: device.keyHash }) });
        await refresh();
        setMessage("Device revoked. Its open connections have closed.");
      } catch (_) { setMessage("Could not revoke this device. Try again."); }
      finally { setBusy(false); }
    }

    return h("section", { style: { maxWidth: 620, padding: 24, margin: "0 auto" } },
      h("h1", { style: { fontSize: 24, fontWeight: 600, marginBottom: 8 } }, "Pocket Relay"),
      h("p", { style: { marginBottom: 24 } }, "Pair a device to reach this Hermes host through Pocket Relay. You will sign in to Hermes on the device."),
      h(sdk.components.Button, { type: "button", onClick: pair, disabled: !ready || busy }, ready ? "Pair a device" : "Loading QR encoder…"),
      result && h("div", { style: { marginTop: 24 } },
        h("canvas", { ref: canvas, role: "img", "aria-label": "Scan to pair Pocket Relay", style: { display: "block", maxWidth: "100%", height: "auto", marginBottom: 16 } }),
        h("p", null, "Code: ", h("code", null, result.code)),
        h("p", { role: "timer" }, "Expires in " + Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0")),
        h("a", { href: result.url, style: { textDecoration: "underline", marginRight: 16 } }, "Open in Pocket Relay"),
        h(sdk.components.Button, { type: "button", onClick: async function () {
          try { await navigator.clipboard.writeText(result.url); setMessage("Pairing link copied."); }
          catch (_) { setMessage("Could not copy. Use the Open in Pocket Relay link."); }
        } }, "Copy link")),
      h("h2", { style: { fontSize: 18, marginTop: 32 } }, "Devices"),
      h(sdk.components.Button, { type: "button", onClick: refresh, disabled: busy }, "Refresh devices"),
      devices.length ? h("ul", null, devices.map(function (device) {
        return h("li", { key: device.keyHash, style: { marginTop: 12 } },
          h("span", { style: { marginRight: 16 } }, device.label),
          h(sdk.components.Button, { type: "button", disabled: busy, "aria-label": "Revoke " + device.label, onClick: function () { revoke(device); } }, "Revoke"));
      })) : h("p", null, "No paired devices."),
      h("p", { role: "status", style: { marginTop: 16 } }, message));
  }

  registry.register("hermex-push", PocketRelay);
})();
