// PurpleForge UI glue. No inline scripts anywhere (CSP script-src 'self').
(function () {
  "use strict";

  // Console autoscroll: follow new SSE lines only if the user is already at the bottom.
  function nearBottom(el) {
    return el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  }
  document.addEventListener("htmx:sseBeforeMessage", function (evt) {
    var log = document.getElementById("console-log");
    if (log) log.dataset.follow = nearBottom(log) ? "1" : "0";
  });
  document.addEventListener("htmx:sseMessage", function () {
    var log = document.getElementById("console-log");
    if (log && log.dataset.follow !== "0") log.scrollTop = log.scrollHeight;
  });
  document.addEventListener("DOMContentLoaded", function () {
    var log = document.getElementById("console-log");
    if (log) log.scrollTop = log.scrollHeight;
  });

  // Live console closed (run ended): mark it so the blinking cursor stops.
  document.addEventListener("htmx:sseClose", function () {
    var tail = document.getElementById("console-tail");
    if (tail) tail.classList.remove("cursor");
  });

  // Pause LABS table polling while the user is typing a teardown confirmation name.
  document.addEventListener("htmx:beforeRequest", function (evt) {
    var elt = evt.detail && evt.detail.elt;
    if (elt && elt.id === "lab-rows" && elt.querySelector("details[open], input:focus")) {
      evt.preventDefault();
    }
  });

  // /labs/new creation mode toggle (Prompt vs Import Spec File) — CSP-compliant (no inline handlers).
  function syncLabCreationMode() {
    var selected = document.querySelector('input[name="creation_mode"]:checked');
    if (!selected) return;
    var isUpload = selected.value === "upload";
    var uploadBox = document.getElementById("pf-spec-upload-box");
    var promptBox = document.getElementById("pf-prompt-box");
    var desc = document.getElementById("description");
    var fileInput = document.getElementById("spec_file");
    var telHint = document.getElementById("pf-telemetry-hint");
    if (uploadBox) uploadBox.classList.toggle("hidden", !isUpload);
    if (promptBox) promptBox.classList.toggle("hidden", isUpload);
    if (desc) desc.required = !isUpload;
    if (fileInput) fileInput.required = isUpload;
    if (telHint) {
      telHint.textContent = isUpload
        ? "(locked — defined in the uploaded spec)"
        : "(optional — also detected from prompt)";
    }
    document.querySelectorAll(".pf-tel-input").forEach(function (el) {
      el.disabled = isUpload;
      if (isUpload) el.checked = false;
    });
    document.querySelectorAll(".pf-tel-opt").forEach(function (el) {
      el.classList.toggle("opacity-50", isUpload);
      el.classList.toggle("cursor-not-allowed", isUpload);
      el.classList.toggle("cursor-pointer", !isUpload);
    });
  }
  document.addEventListener("change", function (evt) {
    if (evt.target && evt.target.name === "creation_mode") {
      syncLabCreationMode();
    }
  });
  document.addEventListener("DOMContentLoaded", syncLabCreationMode);
})();
