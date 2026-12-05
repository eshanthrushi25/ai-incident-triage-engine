"""Log analysis: raw logs plus the runbook repository in, a strict JSON incident report out.

For one request:
  1. Noise filtering (`app/logs`): records, levels and stack traces are read,
     noise is dropped, repeats collapse, anomalies are ranked.
  2. Correlation: the earliest top-ranked error is the root-cause candidate,
     later errors are its symptoms, and a deploy or config change logged just
     before it is linked to it.
  3. Rules (`app/triage/rules.py`): severity, category, owning team and
     escalation, with severity floors from the logs (fatal errors, error volume).
  4. Retrieval (`app/rag`): BM25 over the runbooks, root cause first.
  5. Safety: every anomaly is redacted before it can leave the process, and
     prompt-injection attempts in the logs are flagged.
  6. Generation (optional, Gemini): a structured prompt with the redacted
     anomalies and the retrieved runbook steps. The response schema limits
     step IDs to those steps.
  7. Grounding: invented citations are dropped, step text is copied verbatim
     from the runbook, AI notes lose anything command-like. Any AI failure
     returns the deterministic report with a plain reason.

Without an AI key every step except 6 still runs, and the same logs always
give the same report.
"""

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional, Protocol, Sequence, Tuple

from app.ai import AIAnalysis, AIUnavailable, analysis_schema, build_rca_prompt
from app.analysis.models import (
    ChecklistItem,
    Citation,
    Evidence,
    IncidentAnalysis,
    LogAnalysisRequest,
    LogAnomaly,
    NoiseReport,
    RootCause,
    RunbookMatch,
)
from app.logs import Anomaly, LogDigest, parse_logs, pick_root_cause, preceding_change, symptoms_of
from app.models import IncidentReport, ReporterRole, Severity, TriageResult, TriageSource
from app.rag import (
    AIStepChoice,
    GroundedStep,
    Retrieved,
    RunbookLibrary,
    RunbookRetriever,
    candidate_steps,
    default_library,
    default_retriever,
    default_steps,
    ground_steps,
)
from app.safety import InjectionCheck, detect_injection, redact
from app.safety.redact import merge_kinds
from app.triage.engine import AI_FAILED, AI_OFF, UNEXPECTED, default_client, safety_notes
from app.triage.rules import triage

MAX_REPORTED_ANOMALIES = 10
MAX_PROMPT_ANOMALIES = 8
MAX_PROMPT_TRACE_LINES = 8
TOP_RUNBOOKS = 3
MANY_ERRORS = 25
MAX_EVIDENCE = 6

# Who picked the checklist steps: the AI (grounded) or the rules (top runbook, in order).
ChosenBy = Literal["ai", "rules"]

NOTHING_FOUND = "No errors, warnings or change events were found after noise filtering."
NO_ANOMALIES_AI = "Nothing to analyse after noise filtering: no AI call was made."
AI_SUMMARY_USED = "AI root-cause summary used; every checklist step is checked against the runbooks."
# What the rules see when nothing survived noise filtering. Worded without impact
# words ('errors', 'failed'...), so clean logs cannot raise severity on their own.
ROUTINE_TITLE = "Logs: only routine lines"
ROUTINE_DESCRIPTION = "Only routine log lines remained after noise filtering."


class AnalysisClient(Protocol):
    """Anything that turns a prompt and schema into an `AIAnalysis` (Gemini, or a fake in tests)."""

    def analyze(self, prompt: str, schema: Dict[str, Any]) -> AIAnalysis:
        """Return an analysis, or raise `AIUnavailable`."""


# --- Small pure helpers ------------------------------------------------------------


def incident_id(logs: str) -> str:
    """Stable ID: the same logs always get the same incident ID."""
    return "inc-" + hashlib.sha256(logs.encode("utf-8")).hexdigest()[:12]


def describe(anomaly: Anomaly) -> str:
    """One line for an anomaly: the exception line when there is one, else the message."""
    return anomaly.exception_text or anomaly.message


def log_floors(digest: LogDigest) -> List[Tuple[Severity, str]]:
    """Severity minimums that the error picture in the logs justifies on its own."""
    floors: List[Tuple[Severity, str]] = []
    fatal = digest.level_counts.get("FATAL", 0)
    errors = digest.error_records
    if fatal:
        floors.append((Severity.SEV2, "{} fatal or crash record(s) in the logs: at least SEV2.".format(fatal)))
    if errors >= MANY_ERRORS:
        floors.append(
            (Severity.SEV2, "{} error records in the logs ({} or more): at least SEV2.".format(errors, MANY_ERRORS))
        )
    elif errors:
        floors.append((Severity.SEV3, "{} error record(s) in the logs: at least SEV3.".format(errors)))
    return floors


def rules_report(
    request: LogAnalysisRequest, digest: LogDigest, root: Optional[Anomaly], recent_deploy: bool
) -> IncidentReport:
    """The anomalies written as an incident report, so the existing rules can triage them."""
    title = "Logs: " + describe(root) if root else ROUTINE_TITLE
    lines = [
        "{} x{}: {}".format(a.level.value, a.count, describe(a))
        for a in digest.anomalies[:MAX_PROMPT_ANOMALIES]
        if not a.change
    ]
    description = "\n".join(lines) or ROUTINE_DESCRIPTION
    return IncidentReport(
        title=title[:200],
        description=description[:5000],
        service=request.service,
        environment=request.environment,
        users_affected=request.users_affected,
        recent_deploy=recent_deploy,
        reporter_role=ReporterRole.MONITORING_ALERT,
    )


def retrieval_texts(root: Optional[Anomaly], digest: LogDigest) -> Tuple[str, str]:
    """(query, context) for retrieval: the root cause itself, then the other anomalies."""
    query = " ".join(filter(None, (root.exception, root.exception_text, root.message))) if root else ""
    context = " ".join(describe(a) for a in digest.anomalies[:MAX_PROMPT_ANOMALIES] if a is not root)
    return query, context


def retrieve(retriever: RunbookRetriever, digest: LogDigest, root: Optional[Anomaly]) -> List[Retrieved]:
    """The runbooks that best match this incident's root cause (and, less, its symptoms)."""
    if not digest.anomalies:
        return []
    query, context = retrieval_texts(root, digest)
    return retriever.search(query, top_k=TOP_RUNBOOKS, context=context)


def category_fallback(library: RunbookLibrary, rules: TriageResult) -> Tuple[List[Retrieved], List[str]]:
    """When no runbook matched the log text: the default runbook for the rules' category."""
    fallback = library.for_category(rules.category)
    if fallback is None:
        return [], ["No runbook matched the logs, and none exists for this category."]
    return [Retrieved(fallback, 0.0, ())], [
        "No runbook matched the log text: using the default runbook for '{}'.".format(rules.category.value)
    ]


def redact_anomaly(anomaly: Anomaly) -> Tuple[LogAnomaly, Tuple[str, ...], Tuple[str, ...]]:
    """The anomaly as it may leave the process: (output model, redacted trace, kinds of data removed)."""
    message = redact(anomaly.message)
    exception_text = redact(anomaly.exception_text) if anomaly.exception_text else None
    trace = [redact(line) for line in anomaly.trace[:MAX_PROMPT_TRACE_LINES]]
    kinds = merge_kinds(message.kinds, exception_text.kinds if exception_text else (), *(t.kinds for t in trace))
    model = LogAnomaly(
        id=anomaly.id,
        level=anomaly.level,
        message=message.text[:320],
        exception=anomaly.exception[:160] if anomaly.exception else None,
        exception_text=exception_text.text[:320] if exception_text else None,
        count=anomaly.count,
        first_line=anomaly.first_line,
        last_line=anomaly.last_line,
        first_seen=(anomaly.first_seen or None) and anomaly.first_seen[:40],
        last_seen=(anomaly.last_seen or None) and anomaly.last_seen[:40],
        stack_trace=anomaly.stack_trace,
        change=anomaly.change,
    )
    return model, tuple(t.text for t in trace), kinds


def evidence_for(anomaly_ids: Sequence[str], safe: Dict[str, LogAnomaly]) -> List[Evidence]:
    """Evidence entries for known anomaly IDs, in order, without repeats."""
    evidence: List[Evidence] = []
    for anomaly_id in dict.fromkeys(anomaly_ids):
        item = safe.get(anomaly_id)
        if item is not None and len(evidence) < MAX_EVIDENCE:
            evidence.append(
                Evidence(
                    anomaly_id=item.id,
                    line=item.first_line,
                    level=item.level,
                    excerpt=(item.exception_text or item.message)[:320],
                )
            )
    return evidence


def rules_summary(root: Optional[Anomaly], symptoms: Sequence[Anomaly], change: Optional[Anomaly]) -> str:
    """The deterministic root-cause sentence(s)."""
    if root is None:
        return NOTHING_FOUND
    times = "" if root.count == 1 else ", {} times".format(root.count)
    text = "First failure: {} (line {}{}).".format(describe(root), root.first_line, times)
    if symptoms:
        text += " Later anomalies {} look like its symptoms.".format(", ".join(a.id for a in symptoms))
    if change is not None:
        text += " A change was logged just before it (line {}): {}".format(change.first_line, change.message)
    return text[:500]


def rules_confidence(root: Optional[Anomaly], retrieved: Sequence[Retrieved]) -> float:
    """How sure the deterministic analysis is: stronger with a stack trace and a matching runbook."""
    if root is None:
        return 0.3
    score = 0.45
    if root.is_error:
        score += 0.15
    if root.stack_trace or root.exception:
        score += 0.15
    if retrieved and retrieved[0].score > 0:
        score += 0.1
    return round(min(score, 0.9), 2)


def checklist(steps: Sequence[GroundedStep], chosen_by: ChosenBy) -> List[ChecklistItem]:
    """Numbered checklist items with full citations."""
    return [
        ChecklistItem(
            order=index,
            action=item.step.text,
            commands=list(item.step.commands[:5]),
            citation=Citation(
                step_id=item.step.step_id,
                runbook_id=item.runbook.id,
                runbook_title=item.runbook.title,
                path=item.runbook.path,
                step=item.step.number,
            ),
            note=item.note,
            chosen_by=chosen_by,
        )
        for index, item in enumerate(steps, start=1)
    ]


@dataclass(frozen=True)
class RedactedLogs:
    """The anomalies as they may leave the process, and what the safety checks found in them."""

    safe: Dict[str, LogAnomaly]
    traces: Dict[str, Tuple[str, ...]]
    kinds: Tuple[str, ...]
    injection: InjectionCheck


def redact_all(digest: LogDigest) -> RedactedLogs:
    """Redact every anomaly, then check the text the AI would see for prompt injection."""
    redacted = [redact_anomaly(a) for a in digest.anomalies]
    prompt_text = "\n".join(
        part for model, trace, _ in redacted[:MAX_PROMPT_ANOMALIES] for part in (model.message, *trace)
    )
    return RedactedLogs(
        safe={model.id: model for model, _, _ in redacted},
        traces={model.id: trace for model, trace, _ in redacted},
        kinds=merge_kinds(*(k for _, _, k in redacted)),
        injection=detect_injection(prompt_text),
    )


def prompt_for(
    rules: TriageResult,
    root: Optional[Anomaly],
    digest: LogDigest,
    redacted: RedactedLogs,
    candidates: Dict[str, Any],
) -> str:
    """The structured prompt: verdict, redacted anomalies (fenced), citable runbook steps, task."""
    verdict = {
        "severity": rules.severity.value,
        "category": rules.category.value,
        "owning_team": rules.owning_team,
        "root_candidate": root.id if root else "none",
    }
    anomalies = []
    for anomaly_id in list(redacted.safe)[:MAX_PROMPT_ANOMALIES]:
        item = redacted.safe[anomaly_id]
        anomalies.append(
            {
                "id": item.id,
                "level": item.level.value,
                "count": item.count,
                "first_line": item.first_line,
                "first_seen": item.first_seen,
                "change_event": item.change,
                "exception": item.exception,
                "message": item.exception_text or item.message,
                "trace": list(redacted.traces.get(anomaly_id, ())),
            }
        )
    digest_data = {
        "total_lines": digest.total_lines,
        "noise_records_dropped": digest.noise_dropped,
        "anomalies": anomalies,
    }
    steps = [
        {"step_id": step_id, "runbook": runbook.title, "text": step.text}
        for step_id, (step, runbook) in candidates.items()
    ]
    return build_rca_prompt(verdict, digest_data, steps, redacted.injection.flagged)


def runbook_matches(retrieved: Sequence[Retrieved]) -> List[RunbookMatch]:
    """The runbooks consulted, best match first, as they appear in the report."""
    return [
        RunbookMatch(
            runbook_id=hit.runbook.id,
            title=hit.runbook.title,
            path=hit.runbook.path,
            score=hit.score,
            matched_terms=list(hit.matched[:12]),
        )
        for hit in retrieved
    ]


def noise_report(digest: LogDigest) -> NoiseReport:
    """How much of the input was noise, and what was left."""
    return NoiseReport(
        total_lines=digest.total_lines,
        lines_ignored=digest.lines_ignored,
        log_records=digest.records,
        noise_records_dropped=digest.noise_dropped,
        duplicates_collapsed=digest.duplicates_collapsed,
        anomalies_found=len(digest.anomalies),
        level_counts=digest.level_counts,
    )


# --- The pipeline ------------------------------------------------------------------


@dataclass
class Draft:
    """The report as it is built: deterministic values first, then whatever the AI may change."""

    rules: TriageResult
    summary: str
    root_id: Optional[str]
    evidence_ids: List[str]
    steps: List[GroundedStep]
    chosen_by: ChosenBy = "rules"
    confidence: float = 0.0
    source: TriageSource = TriageSource.RULES


def ask_ai(
    client: Optional[AnalysisClient],
    rules: TriageResult,
    root: Optional[Anomaly],
    digest: LogDigest,
    redacted: RedactedLogs,
    candidates: Dict[str, Any],
) -> Tuple[Optional[AIAnalysis], List[str]]:
    """Call the AI when there is something to analyse: (its answer or None, reasons).

    Any failure, expected or not, gives None and a plain reason, so the caller
    always has the deterministic report to fall back on.
    """
    if not digest.anomalies:
        return None, [NO_ANOMALIES_AI]
    if client is None:
        return None, [*safety_notes(redacted.kinds, redacted.injection, False), AI_OFF]
    reasons = list(safety_notes(redacted.kinds, redacted.injection, True))
    schema = analysis_schema(list(candidates) or ["none"], list(redacted.safe))
    try:
        return client.analyze(prompt_for(rules, root, digest, redacted, candidates), schema), reasons
    except AIUnavailable as exc:
        reasons.append(AI_FAILED.format(exc.reason))
    except Exception:  # noqa: BLE001 - any AI bug must still return the deterministic report.
        reasons.append(AI_FAILED.format(UNEXPECTED))
    return None, reasons


def apply_ai(
    draft: Draft, ai: AIAnalysis, safe: Dict[str, LogAnomaly], candidates: Dict[str, Any], trusted: bool
) -> List[str]:
    """Take into the draft what the AI is allowed to change, and say what was kept or dropped.

    The AI's root-cause summary is always used. Only when the logs held no
    instruction-like text (`trusted`) may it also pick the root anomaly, the
    evidence, the checklist steps (each must cite a retrieved runbook step) and
    the confidence.
    """
    draft.source = TriageSource.AI_RULES
    draft.summary = ai.root_cause
    if not trusted:
        return [
            "The logs contain instruction-like text: only the AI's root-cause summary was kept; the checklist "
            "and severity come from the rules and runbooks.",
            AI_SUMMARY_USED,
        ]
    reasons: List[str] = []
    if ai.root_cause_anomaly in safe and ai.root_cause_anomaly != draft.root_id:
        reasons.append(
            "The AI chose {} as the root cause (the rules' first guess was {}).".format(
                ai.root_cause_anomaly, draft.root_id or "none"
            )
        )
        draft.root_id = ai.root_cause_anomaly
    valid_evidence = [item for item in ai.evidence if item in safe]
    if valid_evidence:
        draft.evidence_ids = ([draft.root_id] if draft.root_id else []) + valid_evidence
    grounded, dropped = ground_steps([AIStepChoice(s.step_id, s.note) for s in ai.steps], candidates)
    if dropped:
        reasons.append("Dropped {} AI step(s) that did not cite a retrieved runbook step.".format(dropped))
    if grounded:
        draft.steps, draft.chosen_by = grounded, "ai"
    else:
        reasons.append("No AI step cited a retrieved runbook step: the checklist is the top runbook, in order.")
    draft.confidence = ai.confidence
    reasons.append(AI_SUMMARY_USED)
    return reasons


def root_cause_of(draft: Draft, digest: LogDigest, safe: Dict[str, LogAnomaly], change: Optional[Anomaly]) -> RootCause:
    """The report's root-cause block for the draft's chosen root anomaly."""
    root_model = safe.get(draft.root_id) if draft.root_id else None
    root_source = next((a for a in digest.anomalies if a.id == draft.root_id), None)
    return RootCause(
        summary=draft.summary,
        anomaly_id=draft.root_id,
        exception=root_model.exception if root_model else None,
        first_seen=root_model.first_seen if root_model else None,
        preceding_change=(
            "line {}: {}".format(change.first_line, safe[change.id].message)[:360] if change is not None else None
        ),
        symptoms=[a.id for a in symptoms_of(digest.anomalies, root_source)],
        evidence=evidence_for(draft.evidence_ids, safe),
        confidence=draft.confidence,
    )


def analyze_logs(
    request: LogAnalysisRequest,
    ai_client: Optional[AnalysisClient] = None,
    library: Optional[RunbookLibrary] = None,
    retriever: Optional[RunbookRetriever] = None,
) -> IncidentAnalysis:
    """Analyse raw logs into a cited, schema-valid incident report.

    `ai_client` defaults to the Gemini client from settings (None without a key).
    """
    library = library or default_library()
    retriever = retriever or default_retriever()
    reasons: List[str] = []

    # 1-2. Noise filtering and correlation.
    digest = parse_logs(request.logs)
    root = pick_root_cause(digest.anomalies)
    symptoms = symptoms_of(digest.anomalies, root)
    change = preceding_change(digest.anomalies, root)
    recent_deploy = request.recent_deploy or change is not None
    if change is not None and not request.recent_deploy:
        reasons.append("A change event at line {} came just before the first failure.".format(change.first_line))

    # 3-4. Retrieval, then the rules, which take the best runbook's category as evidence.
    retrieved = retrieve(retriever, digest, root)
    runbook_category = (retrieved[0].runbook.category, retrieved[0].runbook.title) if retrieved else None
    report = rules_report(request, digest, root, recent_deploy)
    floors = log_floors(digest)
    rules = triage(report, extra_floors=floors, runbook_category=runbook_category, runbook_checklist=True)
    if digest.anomalies and not retrieved:
        retrieved, retrieval_notes = category_fallback(library, rules)
        reasons += retrieval_notes
    candidates = candidate_steps(retrieved)

    # 5. Safety, then the deterministic defaults, used as they are without AI.
    redacted = redact_all(digest)
    draft = Draft(
        rules=rules,
        summary=rules_summary(root, symptoms, change),
        root_id=root.id if root else None,
        evidence_ids=[root.id] + [a.id for a in symptoms[:2]] if root else [],
        steps=default_steps(retrieved),
        confidence=rules_confidence(root, retrieved),
    )

    # 6-7. Generation and grounding. The AI may raise severity only when the logs look clean.
    client = ai_client if ai_client is not None else default_client()
    ai, ai_reasons = ask_ai(client, rules, root, digest, redacted, candidates)
    reasons += ai_reasons
    if ai is not None:
        trusted = not redacted.injection.flagged
        reasons += apply_ai(draft, ai, redacted.safe, candidates, trusted)
        if trusted:
            draft.rules = triage(
                report,
                ai_severity=ai.severity,
                ai_category=ai.category,
                extra_floors=floors,
                runbook_category=runbook_category,
                runbook_checklist=True,
            )

    return IncidentAnalysis(
        incident_id=incident_id(request.logs),
        severity=draft.rules.severity,
        category=draft.rules.category,
        owning_team=draft.rules.owning_team,
        root_cause=root_cause_of(draft, digest, redacted.safe, change),
        remediation_checklist=checklist(draft.steps, draft.chosen_by),
        anomalies=list(redacted.safe.values())[:MAX_REPORTED_ANOMALIES],
        runbooks_consulted=runbook_matches(retrieved),
        noise=noise_report(digest),
        page_oncall=draft.rules.page_oncall,
        notify_stakeholders=draft.rules.notify_stakeholders,
        update_status_page=draft.rules.update_status_page,
        needs_human_review=draft.rules.needs_human_review or redacted.injection.flagged,
        reasons=(reasons + draft.rules.reasons)[:40],
        source=draft.source,
    )
