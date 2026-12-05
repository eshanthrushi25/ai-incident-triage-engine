/*
 * Incident Triage page script.
 *
 * Security: every value from the server, including AI-written text, is put on
 * the page with textContent, never parsed as HTML, so it can never run as code.
 * The strict Content-Security-Policy blocks inline scripts as a second wall.
 */
(function () {
  "use strict";

  var SEVERITY_LABELS = {
    SEV1: "Critical: act now",
    SEV2: "Major: page on-call",
    SEV3: "Minor: fix in working hours",
    SEV4: "Low: no clear impact yet"
  };
  var FIELD_LABELS = {
    title: "Title",
    description: "Description",
    service: "Service",
    environment: "Environment",
    users_affected: "Users affected",
    recent_deploy: "Recent deploy",
    reporter_role: "Reported by"
  };
  var SOURCE_LABELS = { rules: "Rules only", "ai+rules": "AI + rules" };
  var AI_PREFIX = "AI: ";
  var EXAMPLE = {
    title: "Checkout returns 500 errors",
    description: "Since about 14:05 customers get HTTP 500 errors when they press Pay. " +
      "Error rate on the checkout service jumped from 0.1% to 35% right after the 14:00 deploy.",
    service: "checkout",
    environment: "production",
    reporter_role: "monitoring_alert",
    users_affected: "2500",
    recent_deploy: true
  };

  var form = document.getElementById("report-form");
  var result = document.getElementById("result");
  var submitButton = document.getElementById("submit-button");
  var exampleButton = document.getElementById("example-button");
  var busy = false;

  /** Make an element with optional class and text. Text always goes in as textContent. */
  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function field(name) {
    return document.getElementById(name);
  }

  /** The report as JSON fields. Empty optional fields are left out. */
  function readForm() {
    var data = {
      title: field("title").value.trim(),
      description: field("description").value.trim(),
      environment: field("environment").value,
      reporter_role: field("reporter_role").value,
      recent_deploy: field("recent_deploy").checked
    };
    var service = field("service").value.trim();
    if (service) data.service = service;
    var users = field("users_affected").value.trim();
    if (users !== "") data.users_affected = Number(users);
    return data;
  }

  function clearInvalid() {
    Object.keys(FIELD_LABELS).forEach(function (name) {
      var input = field(name);
      if (input) input.removeAttribute("aria-invalid");
    });
  }

  function show(nodes) {
    result.replaceChildren.apply(result, nodes);
  }

  function setBusy(isBusy) {
    busy = isBusy;
    result.setAttribute("aria-busy", isBusy ? "true" : "false");
    submitButton.setAttribute("aria-disabled", isBusy ? "true" : "false");
    submitButton.textContent = isBusy ? "Triaging…" : "Triage incident";
  }

  function showMessage(text) {
    var box = make("div", "error-box");
    box.appendChild(make("p", null, text));
    show([box]);
  }

  /** 422: list each problem by its field label and mark the fields invalid. */
  function showValidationErrors(detail) {
    var box = make("div", "error-box");
    box.appendChild(make("p", null, "Please fix these fields and try again:"));
    var list = make("ul");
    var first = null;
    (Array.isArray(detail) ? detail : []).forEach(function (error) {
      var loc = Array.isArray(error.loc) ? error.loc : [];
      var name = loc.length > 1 ? String(loc[1]) : "";
      var label = FIELD_LABELS[name] || "Report";
      list.appendChild(make("li", null, label + ": " + String(error.msg || "Invalid value.")));
      var input = FIELD_LABELS[name] ? field(name) : null;
      if (input) {
        input.setAttribute("aria-invalid", "true");
        if (!first) first = input;
      }
    });
    box.appendChild(list);
    show([box]);
    if (first) first.focus();
  }

  function yesNo(label, value) {
    var item = make("li");
    item.appendChild(document.createTextNode(label + ": "));
    item.appendChild(make("span", value ? "flag-yes" : "flag-no", value ? "Yes" : "No"));
    return item;
  }

  function fact(list, term, value) {
    list.appendChild(make("dt", null, term));
    list.appendChild(make("dd", null, value));
  }

  /** Draw a TriageResult. Only known severity values become CSS classes. */
  function showResult(data) {
    var nodes = [];
    var severity = SEVERITY_LABELS[data.severity] ? data.severity : "SEV4";

    var summary = make("p", "summary");
    summary.appendChild(make("span", "badge " + severity.toLowerCase(), data.severity));
    summary.appendChild(make("span", null, SEVERITY_LABELS[severity] + ". Owner: " + data.owning_team + "."));
    nodes.push(summary);

    if (data.needs_human_review) {
      nodes.push(make("p", "review", "A human should check this triage before acting on it."));
    }

    var facts = make("dl", "facts");
    fact(facts, "Owning team", data.owning_team);
    fact(facts, "Category", String(data.category).replace(/_/g, " "));
    fact(facts, "Confidence", Math.round(Number(data.confidence) * 100) + "%");
    fact(facts, "Source", SOURCE_LABELS[data.source] || data.source);
    nodes.push(facts);

    nodes.push(make("h3", null, "Escalation"));
    var flags = make("ul", "flags");
    flags.appendChild(yesNo("Page on-call", data.page_oncall));
    flags.appendChild(yesNo("Notify stakeholders", data.notify_stakeholders));
    flags.appendChild(yesNo("Update status page", data.update_status_page));
    nodes.push(flags);

    nodes.push(make("h3", null, "First actions, in order"));
    var steps = make("ol", "steps");
    (data.first_actions || []).forEach(function (action) {
      var text = String(action);
      var item = make("li");
      if (text.indexOf(AI_PREFIX) === 0) {
        item.appendChild(make("span", "tag", "AI suggestion"));
        text = text.slice(AI_PREFIX.length);
      }
      item.appendChild(document.createTextNode(text));
      steps.appendChild(item);
    });
    nodes.push(steps);

    nodes.push(make("h3", null, "Why"));
    var reasons = make("ul", "reasons");
    (data.reasons || []).forEach(function (reason) {
      reasons.appendChild(make("li", null, reason));
    });
    nodes.push(reasons);

    show(nodes);
  }

  function retryMessage(response) {
    var seconds = parseInt(response.headers.get("Retry-After") || "", 10);
    var wait = seconds > 0 ? "in " + seconds + " second" + (seconds === 1 ? "" : "s") : "in a minute";
    return "Too many requests from this address. Try again " + wait + ".";
  }

  function handleResponse(response) {
    if (response.status === 429) return showMessage(retryMessage(response));
    if (response.status === 413) return showMessage("The report is too large. Shorten the description and try again.");
    return response.json().then(
      function (body) {
        if (response.ok) return showResult(body);
        if (response.status === 422) return showValidationErrors(body && body.detail);
        return showMessage("Something went wrong (error " + response.status + "). Try again.");
      },
      function () {
        showMessage("The server sent an answer this page could not read. Try again.");
      }
    );
  }

  function submitReport(event) {
    event.preventDefault();
    if (busy) return;
    clearInvalid();
    if (!form.reportValidity()) return;
    setBusy(true);
    show([make("p", "placeholder", "Triaging the report…")]);
    fetch("/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(readForm()),
      credentials: "same-origin",
      cache: "no-store"
    })
      .then(handleResponse, function () {
        showMessage("Could not reach the server. Check your connection and try again.");
      })
      .then(function () {
        setBusy(false);
        if (window.matchMedia("(max-width: 59.99rem)").matches) {
          document.getElementById("result-card").scrollIntoView({ block: "start" });
        }
      });
  }

  function fillExample() {
    Object.keys(EXAMPLE).forEach(function (name) {
      var input = field(name);
      if (input.type === "checkbox") input.checked = EXAMPLE[name];
      else input.value = EXAMPLE[name];
    });
    clearInvalid();
    field("title").focus();
  }

  form.addEventListener("submit", submitReport);
  exampleButton.addEventListener("click", fillExample);
})();
