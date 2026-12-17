// Loads the Webprint page bundle into the classic dashboard's HTML panel.
// The bundle is loaded from the app's versioned static folder (/static/@<splunk build>-<app build>/
// app/webprint/), so browsers fetch the new files after an upgrade.
(function () {
  "use strict";
  window.WEBPRINT_MANUAL = true;
  var C = window.$C || {};
  var seg = location.pathname.split("/").filter(Boolean);
  var locale = C.LOCALE || seg[0] || "en-US";
  var root = C.MRSPARKLE_ROOT_PATH || "";
  // The versioned app folder, from this script's own URL or, since Simple XML may run this script
  // without a <script> tag, from the app's dashboard.css link that Splunk adds to every dashboard.
  var base = "", re = /^(.*\/static\/@[^\/]+\/app\/webprint\/)/, m;
  var cands = [document.currentScript && document.currentScript.src];
  var els = document.querySelectorAll('script[src*="/app/webprint/"], link[href*="/app/webprint/"]');
  for (var i = 0; i < els.length; i++) cands.push(els[i].src || els[i].href);
  for (var j = 0; j < cands.length && !base; j++) if (cands[j] && (m = re.exec(cands[j]))) base = m[1];
  if (!base) base = root + "/" + locale + "/static/app/webprint/";
  var host = document.getElementById("webprint-classic-root");
  var script = document.createElement("script");
  script.src = base + "pages/webprint.js";
  script.onload = function () {
    var tries = 0;
    (function wait() {
      var el = document.getElementById("webprint-classic-root");
      if (el && window.Webprint) { window.Webprint.mount(el); return; }
      if (tries++ < 100) setTimeout(wait, 100);
      else if (el) el.textContent = "Webprint did not start: its page script loaded but did not initialise.";
    })();
  };
  script.onerror = function () {
    var el = host || document.getElementById("webprint-classic-root");
    if (el) el.textContent = "Webprint could not load " + script.src + ". Check that the app is installed and enabled.";
  };
  document.head.appendChild(script);
})();
