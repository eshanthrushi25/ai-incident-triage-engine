/*
 * AI Incident Triage Engine page script.
 *
 * Security: every value from the server, including AI-written text and log
 * excerpts, is put on the page with textContent, never parsed as HTML, so it
 * can never run as code. The strict Content-Security-Policy blocks inline
 * scripts as a second wall. Runbook links are built from IDs the server
 * checked against its library, and only ever point at /runbooks/.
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
    logs: "Raw logs",
    service: "Service",
    environment: "Environment",
    users_affected: "Users affected",
    recent_deploy: "Recent deploy"
  };
  var SOURCE_LABELS = { rules: "Rules and runbooks only", "ai+rules": "AI + rules, checked against runbooks" };
  var RUNBOOK_ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

  var form = document.getElementById("analyze-form");
  var result = document.getElementById("result");
  var resultHeading = document.getElementById("result-heading");
  var statusLine = document.getElementById("status");
  var submitButton = document.getElementById("submit-button");
  var sampleButton = document.getElementById("sample-button");
  var runbookList = document.getElementById("runbooks");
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

  /** A link to a runbook. It opens in a new tab, so checking a citation never loses the report. */
  function runbookLink(runbookId, text) {
    var link = make("a", "citation", text);
    if (RUNBOOK_ID.test(String(runbookId))) {
      link.href = "/runbooks/" + runbookId;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.appendChild(make("span", "visually-hidden", " (opens in a new tab)"));
    }
    return link;
  }

  /** One short line for screen readers. The full report is not announced: it is reached by focus. */
  function announce(text) {
    statusLine.textContent = text;
  }

  /** The request as JSON fields. Empty optional fields are left out. */
  function readForm() {
    var data = {
      logs: field("logs").value,
      environment: field("environment").value,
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
    submitButton.textContent = isBusy ? "Analyzing…" : "Analyze logs";
    if (isBusy) announce("Analyzing the logs…");
  }

  function showMessage(text) {
    var box = make("div", "error-box");
    box.appendChild(make("p", null, text));
    show([box]);
    announce(text);
    resultHeading.focus();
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
      var label = FIELD_LABELS[name] || "Request";
      list.appendChild(make("li", null, label + ": " + String(error.msg || "Invalid value.")));
      var input = FIELD_LABELS[name] ? field(name) : null;
      if (input) {
        input.setAttribute("aria-invalid", "true");
        if (!first) first = input;
      }
    });
    box.appendChild(list);
    show([box]);
    announce("The logs could not be analyzed. Please fix the fields listed under Incident report.");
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

  function rootCauseSection(rootCause) {
    var nodes = [make("h3", null, "Root cause"), make("p", "root-summary", rootCause.summary)];
    var facts = make("dl", "facts");
    if (rootCause.exception) fact(facts, "Exception", rootCause.exception);
    if (rootCause.first_seen) fact(facts, "First seen", rootCause.first_seen);
    fact(facts, "Confidence", Math.round(Number(rootCause.confidence) * 100) + "%");
    if (rootCause.preceding_change) fact(facts, "Change just before", rootCause.preceding_change);
    nodes.push(facts);
    if ((rootCause.evidence || []).length) {
      nodes.push(make("h4", null, "Evidence from the logs"));
      var list = make("ul", "evidence");
      rootCause.evidence.forEach(function (item) {
        var entry = make("li");
        entry.appendChild(make("span", "tag", item.anomaly_id + " · line " + item.line + " · " + item.level));
        entry.appendChild(make("code", "excerpt", item.excerpt));
        list.appendChild(entry);
      });
      nodes.push(list);
    }
    return nodes;
  }

  function checklistSection(items) {
    var nodes = [make("h3", null, "Remediation checklist")];
    if (!items.length) {
      nodes.push(make("p", "placeholder", "No remediation steps: nothing abnormal was found in the logs."));
      return nodes;
    }
    var list = make("ol", "steps checklist");
    items.forEach(function (item) {
      var entry = make("li");
      entry.appendChild(make("p", "action", item.action));
      var source = make("p", "source");
      source.appendChild(document.createTextNode("Source: "));
      source.appendChild(runbookLink(item.citation.runbook_id, item.citation.path + ", step " + item.citation.step));
      source.appendChild(document.createTextNode(" (" + item.citation.runbook_title + ")"));
      entry.appendChild(source);
      if (item.note) {
        var note = make("p", "note");
        note.appendChild(make("span", "tag", "AI note"));
        note.appendChild(document.createTextNode(item.note));
        entry.appendChild(note);
      }
      list.appendChild(entry);
    });
    nodes.push(list);
    return nodes;
  }

  function anomaliesSection(anomalies) {
    var nodes = [make("h3", null, "Anomalies after noise filtering")];
    if (!anomalies.length) {
      nodes.push(make("p", "placeholder", "None found."));
      return nodes;
    }
    var scroll = make("div", "table-scroll");
    scroll.setAttribute("tabindex", "0");
    scroll.setAttribute("role", "region");
    scroll.setAttribute("aria-label", "Anomalies table");
    var table = make("table", "anomalies");
    table.appendChild(make("caption", null, "Repeated log lines are grouped. Highest ranked first."));
    var head = make("tr");
    ["ID", "Level", "Count", "First line", "Message"].forEach(function (name) {
      var cell = make("th", null, name);
      cell.setAttribute("scope", "col");
      head.appendChild(cell);
    });
    var thead = make("thead");
    thead.appendChild(head);
    table.appendChild(thead);
    var body = make("tbody");
    anomalies.forEach(function (item) {
      var row = make("tr");
      var id = make("th", null, item.id);
      id.setAttribute("scope", "row");
      row.appendChild(id);
      row.appendChild(make("td", null, item.change ? "CHANGE" : item.level));
      row.appendChild(make("td", null, item.count));
      row.appendChild(make("td", null, item.first_line));
      row.appendChild(make("td", "message", item.exception_text || item.message));
      body.appendChild(row);
    });
    table.appendChild(body);
    scroll.appendChild(table);
    nodes.push(scroll);
    return nodes;
  }

  function noiseLine(noise) {
    return "Read " + noise.total_lines + " lines (" + noise.log_records + " records). Dropped " +
      noise.noise_records_dropped + " noise records and collapsed " + noise.duplicates_collapsed +
      " repeats, leaving " + noise.anomalies_found + " anomalies.";
  }

  function jsonSection(data) {
    var details = make("details", "json-report");
    details.appendChild(make("summary", null, "Full JSON report (schema " + data.schema_version + ")"));
    var text = JSON.stringify(data, null, 2);
    var copy = make("button", "secondary copy-button", "Copy JSON");
    copy.type = "button";
    var status = make("span", "copy-status");
    status.setAttribute("role", "status");
    copy.addEventListener("click", function () {
      if (!navigator.clipboard) {
        status.textContent = "Copying is not available here: select the text instead.";
        return;
      }
      navigator.clipboard.writeText(text).then(
        function () { status.textContent = "Copied."; },
        function () { status.textContent = "Could not copy: select the text instead."; }
      );
    });
    details.appendChild(copy);
    details.appendChild(status);
    var pre = make("pre", "json", text);
    pre.setAttribute("tabindex", "0");
    details.appendChild(pre);
    var link = make("a", null, "JSON Schema");
    link.href = "/schema/incident-analysis.json";
    var schema = make("p", "hint");
    schema.appendChild(document.createTextNode("Every report follows the "));
    schema.appendChild(link);
    schema.appendChild(document.createTextNode("."));
    details.appendChild(schema);
    return details;
  }

  /** Draw an IncidentAnalysis. Only known severity values become CSS classes. */
  function showResult(data) {
    var nodes = [];
    var severity = SEVERITY_LABELS[data.severity] ? data.severity : "SEV4";

    var summary = make("p", "summary");
    summary.appendChild(make("span", "badge " + severity.toLowerCase(), data.severity));
    summary.appendChild(make("span", null, SEVERITY_LABELS[severity] + ". Owner: " + data.owning_team + "."));
    nodes.push(summary);

    if (data.needs_human_review) {
      nodes.push(make("p", "review", "A human should check this report before acting on it."));
    }

    var facts = make("dl", "facts");
    fact(facts, "Incident ID", data.incident_id);
    fact(facts, "Category", String(data.category).replace(/_/g, " "));
    fact(facts, "Source", SOURCE_LABELS[data.source] || data.source);
    nodes.push(facts);

    nodes = nodes.concat(rootCauseSection(data.root_cause));
    nodes = nodes.concat(checklistSection(data.remediation_checklist || []));

    nodes.push(make("h3", null, "Escalation"));
    var flags = make("ul", "flags");
    flags.appendChild(yesNo("Page on-call", data.page_oncall));
    flags.appendChild(yesNo("Notify stakeholders", data.notify_stakeholders));
    flags.appendChild(yesNo("Update status page", data.update_status_page));
    nodes.push(flags);

    nodes = nodes.concat(anomaliesSection(data.anomalies || []));
    nodes.push(make("p", "hint", noiseLine(data.noise)));

    nodes.push(make("h3", null, "Why"));
    var reasons = make("ul", "reasons");
    (data.reasons || []).forEach(function (reason) {
      reasons.appendChild(make("li", null, reason));
    });
    nodes.push(reasons);

    nodes.push(jsonSection(data));
    show(nodes);
    var steps = (data.remediation_checklist || []).length;
    announce("Report ready: " + data.severity + ", " + String(data.category).replace(/_/g, " ") + ", " +
      steps + " cited step" + (steps === 1 ? "" : "s") + ".");
    resultHeading.focus();
  }

  function retryMessage(response) {
    var seconds = parseInt(response.headers.get("Retry-After") || "", 10);
    var wait = seconds > 0 ? "in " + seconds + " second" + (seconds === 1 ? "" : "s") : "in a minute";
    return "Too many requests from this address. Try again " + wait + ".";
  }

  function handleResponse(response) {
    if (response.status === 429) return showMessage(retryMessage(response));
    if (response.status === 413) return showMessage("The logs are too large. Paste up to 200,000 characters and try again.");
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

  function submitLogs(event) {
    event.preventDefault();
    if (busy) return;
    clearInvalid();
    if (!form.reportValidity()) return;
    setBusy(true);
    show([make("p", "placeholder", "Filtering noise, matching runbooks and building the report…")]);
    fetch("/analyze", {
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

  function loadSample() {
    fetch("/static/sample-logs.txt", { credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) throw new Error("sample");
        return response.text();
      })
      .then(function (text) {
        field("logs").value = text;
        field("service").value = "checkout";
        clearInvalid();
        field("logs").focus();
      })
      .catch(function () {
        showMessage("Could not load the sample logs. Try again.");
      });
  }

  function loadRunbooks() {
    fetch("/runbooks", { headers: { Accept: "application/json" }, credentials: "same-origin" })
      .then(function (response) {
        if (!response.ok) throw new Error("runbooks");
        return response.json();
      })
      .then(function (items) {
        var nodes = (Array.isArray(items) ? items : []).map(function (item) {
          var entry = make("li");
          entry.appendChild(runbookLink(item.id, item.title));
          entry.appendChild(document.createTextNode(" (" + String(item.category).replace(/_/g, " ") + ", " +
            item.steps + " steps)"));
          return entry;
        });
        runbookList.replaceChildren.apply(runbookList, nodes);
      })
      .catch(function () {
        runbookList.replaceChildren(make("li", "hint", "Could not load the runbook list."));
      });
  }

  form.addEventListener("submit", submitLogs);
  sampleButton.addEventListener("click", loadSample);
  loadRunbooks();
})();
