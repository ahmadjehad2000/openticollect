// openTIcollect console behaviour. No framework; delegated listeners only, so
// everything keeps working after htmx swaps content in. CSP-safe: no inline
// code, no eval, no style attributes.
(function () {
  "use strict";

  function panel() { return document.getElementById("finding-panel"); }
  function drawerOpen() { var p = panel(); return !!(p && p.firstElementChild); }

  function closeDrawer() {
    var p = panel();
    if (p) p.innerHTML = "";
    var sel = document.querySelector("tr.clickable.selected");
    if (sel) sel.focus({ preventScroll: true });
  }

  function rows() { return Array.prototype.slice.call(document.querySelectorAll("tr.clickable")); }

  function markSelected(row) {
    rows().forEach(function (r) { r.classList.toggle("selected", r === row); });
  }

  // ---- toasts ----
  function toast(message, kind) {
    var host = document.getElementById("toasts");
    if (!host || !message) return;
    var el = document.createElement("div");
    el.className = "toast" + (kind === "error" ? " toast-error" : "");
    el.textContent = message;
    host.appendChild(el);
    setTimeout(function () {
      el.classList.add("leaving");
      setTimeout(function () { el.remove(); }, 220);
    }, kind === "error" ? 6000 : 3200);
  }

  // ---- bulk selection ----
  function updateBulk(form) {
    if (!form) return;
    var n = form.querySelectorAll(".finding-check:checked").length;
    form.classList.toggle("has-selection", n > 0);
    var c = form.querySelector(".bulk-count");
    if (c) c.textContent = n + " selected";
  }

  // A click on a checkbox must not also open the detail panel. Capture phase
  // runs before the row's htmx click handler.
  document.addEventListener("click", function (e) {
    var t = e.target;
    if (t && t.tagName === "INPUT" && t.type === "checkbox" &&
        (t.classList.contains("finding-check") || t.id === "select-all")) {
      e.stopPropagation();
      return;
    }
    if (t && t.closest && t.closest(".check-col")) {
      e.stopPropagation(); // clicking the cell padding around the checkbox
      return;
    }
    if (t && t.closest && t.closest("[data-close-drawer]")) {
      closeDrawer();
    }
    // close an open popover when clicking elsewhere
    document.querySelectorAll("details.popover[open]").forEach(function (d) {
      if (!d.contains(t)) d.removeAttribute("open");
    });
  }, true);

  document.addEventListener("change", function (e) {
    var t = e.target;
    if (!t) return;
    if (t.id === "select-all") {
      var form = t.closest("form");
      form.querySelectorAll(".finding-check").forEach(function (b) { b.checked = t.checked; });
      updateBulk(form);
      return;
    }
    if (t.classList.contains("finding-check")) {
      updateBulk(t.closest("form"));
      return;
    }
    // Filters apply immediately, except source checkboxes, which are picked
    // together in the popover and applied with its button.
    var auto = t.closest("form[data-autosubmit]");
    if (auto && !t.closest(".popover") && t.type !== "search") {
      auto.requestSubmit();
    }
  });

  // ---- keyboard: Enter opens a row, j/k move, Esc closes ----
  document.addEventListener("keydown", function (e) {
    var t = e.target;
    var typing = t && (t.tagName === "INPUT" || t.tagName === "SELECT" || t.tagName === "TEXTAREA");
    if (e.key === "Escape") {
      if (drawerOpen()) { e.preventDefault(); closeDrawer(); return; }
      var pop = document.querySelector("details.popover[open]");
      if (pop) { pop.removeAttribute("open"); pop.querySelector("summary").focus(); }
      return;
    }
    if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === "Enter" && t && t.matches && t.matches("tr.clickable")) {
      e.preventDefault();
      t.click();
      return;
    }
    if (e.key === "j" || e.key === "k") {
      var list = rows();
      if (!list.length) return;
      var cur = document.querySelector("tr.clickable.selected") ||
                (t && t.matches && t.matches("tr.clickable") ? t : null);
      var i = cur ? list.indexOf(cur) : -1;
      var next = list[Math.max(0, Math.min(list.length - 1, i + (e.key === "j" ? 1 : -1)))];
      if (!next) return;
      e.preventDefault();
      next.focus();
      if (drawerOpen()) next.click(); else markSelected(next);
    }
  });

  // ---- htmx integration ----
  document.addEventListener("htmx:beforeRequest", function (e) {
    var el = e.detail && e.detail.elt;
    if (el && el.matches && el.matches("tr.clickable")) markSelected(el);
  });

  // Bulk actions: re-fetch the current view in place, then confirm.
  document.body.addEventListener("findingsChanged", function (e) {
    var main = document.getElementById("main");
    if (main && window.htmx) {
      htmx.ajax("GET", window.location.pathname + window.location.search,
        { target: "#main", select: "#main", swap: "outerHTML" });
    }
    toast(e.detail && e.detail.message);
  });
  document.body.addEventListener("toast", function (e) {
    toast(e.detail && e.detail.message);
  });

  document.addEventListener("htmx:responseError", function (e) {
    var x = e.detail && e.detail.xhr;
    var msg = x && x.responseText && x.responseText.length < 200 ? x.responseText.trim() : "";
    toast("Request failed" + (x ? " (" + x.status + ")" : "") + (msg ? ": " + msg : ""), "error");
  });
  document.addEventListener("htmx:sendError", function () {
    toast("Could not reach openTIcollect. Check that it is still running.", "error");
  });

  // ---- live updates ----
  // Every 30s, while live: refresh the sidebar pulse (running collectors and
  // the new-findings badge), and re-fetch the page body on pages marked
  // data-autorefresh. A cycle is skipped whenever a refresh would get in the
  // way: the drawer is open, rows are ticked, a field has focus, a popover is
  // open, a request is in flight, a test result just arrived, the user just
  // interacted, or the tab is hidden. Paused is remembered per browser.
  var LIVE_KEY = "otc-live", POLL_MS = 30000, QUIET_MS = 4000, RESULT_MS = 60000;
  var lastInput = 0, lastResult = 0, lastPoll = Date.now();

  function liveOn() {
    try { return localStorage.getItem(LIVE_KEY) !== "off"; } catch (e) { return true; }
  }

  function paintLive() {
    var on = liveOn();
    document.querySelectorAll("[data-live-toggle]").forEach(function (b) {
      b.setAttribute("aria-pressed", on ? "true" : "false");
      b.title = on ? "Pause automatic updates" : "Resume automatic updates";
      var dot = b.querySelector(".live-dot");
      if (dot) dot.classList.toggle("live", on);
      var label = b.querySelector(".pulse-state");
      if (label) label.textContent = on ? "Live" : "Paused";
    });
  }

  function busy() {
    var now = Date.now();
    if (now - lastInput < QUIET_MS || now - lastResult < RESULT_MS) return true;
    if (drawerOpen()) return true;
    if (document.querySelector(".finding-check:checked, details.popover[open], .htmx-request")) return true;
    var a = document.activeElement;
    if (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) return true;
    return false;
  }

  function poll() {
    if (!window.htmx || !liveOn() || document.hidden) return;
    lastPoll = Date.now();
    // Decide before sending anything: our own pulse request would otherwise
    // count as "a request in flight" and block the page refresh.
    var main = document.getElementById("main");
    var refreshMain = main && main.hasAttribute("data-autorefresh") && !busy();
    var src = document.getElementById("poll-source");
    var opts = { source: src || undefined, swap: "outerHTML transition:false" };
    if (document.getElementById("pulse-detail")) {
      htmx.ajax("GET", "/pulse", Object.assign({ target: "#pulse-detail" }, opts));
    }
    if (refreshMain) {
      htmx.ajax("GET", window.location.pathname + window.location.search,
        Object.assign({ target: "#main", select: "#main" }, opts));
    }
  }

  setInterval(poll, POLL_MS);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && Date.now() - lastPoll >= POLL_MS) poll();
  });
  ["pointerdown", "keydown", "wheel"].forEach(function (t) {
    document.addEventListener(t, function () { lastInput = Date.now(); }, { passive: true, capture: true });
  });
  document.addEventListener("htmx:afterSwap", function (e) {
    var t = e.detail && e.detail.target;
    if (t && t.classList && t.classList.contains("inline-result")) lastResult = Date.now();
  });
  document.addEventListener("click", function (e) {
    var b = e.target && e.target.closest && e.target.closest("[data-live-toggle]");
    if (!b) return;
    var on = !liveOn();
    try { localStorage.setItem(LIVE_KEY, on ? "on" : "off"); } catch (err) { /* private mode */ }
    paintLive();
    toast(on ? "Live updates on: refreshing every 30 seconds" : "Live updates paused");
    if (on) poll();
  });
  paintLive();

  // After a page swap, reset per-view UI state.
  document.addEventListener("htmx:afterSettle", function () {
    paintLive();
    document.querySelectorAll(".findings-form").forEach(updateBulk);
    var p = panel();
    if (p && p.firstElementChild) {
      var close = p.querySelector(".sheet [data-close-drawer]");
      if (close && !p.contains(document.activeElement)) close.focus({ preventScroll: true });
    }
  });
})();
