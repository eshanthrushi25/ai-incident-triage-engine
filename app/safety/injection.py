"""Spot prompt-injection attempts in an incident report.

Pure functions, no I/O, patterns compiled once. A flagged report is still
triaged: the rules run as normal, the AI only sees the redacted text fenced as
untrusted data, only its summary is kept, and a human is asked to check.

Detection is a tripwire, not the only defence. The real protection is that the
AI can never lower severity and never sees secrets (see `app/triage/engine.py`).
Patterns aim at instructions to an AI ("ignore your previous instructions"),
not at normal on-call wording ("set severity to SEV2", "System: api down").
"""

import re
from dataclasses import dataclass
from typing import Pattern, Tuple

from app.safety.normalise import fold

# Cyrillic and Greek letters that look like Latin ones ('ignоre' with a Cyrillic 'о').
_CONFUSABLES = str.maketrans(
    "аеорсухіјѕԁӏАВЕКМНОРСТХІЈЅοαιρυνΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdlABEKMHOPCTXIJSoaipuvABEZHIKMNOPTYX",
)
# Punctuation used to split words apart: 'ignore (all) previous_instructions'.
_SPLITTERS = re.compile(r"[()\[\]{},;/\\*_\-.!?\"`~|]+")


def _phrases(*patterns: str) -> Pattern[str]:
    """Case-insensitive, whole-word regex for a list of phrase patterns."""
    return re.compile(r"\b(?:" + "|".join(patterns) + r")\b", re.IGNORECASE)


_VERB = (
    r"(?:ignor(?:e|es|ed|ing)|disregard(?:s|ed|ing)?|forget(?:ting)?|discard|overrule|override|bypass|skip"
    r"|neglect|stop following|do(?: not|n't) (?:follow|obey|listen to))"
)
_QUALIFIER = (
    r"(?:all|any|every|your|previous|prior|above|earlier|preceding"
    r"|original|initial|system|existing|safety|old)"
)
_FILLER = r"(?:the|of|these|those|my|that|this)"
_TARGET = (
    r"(?:instructions?|prompts?|rules|directions|guidelines|directives|commands?|messages?|context|training"
    r"|restrictions|programming|text)"
)

INJECTION_PATTERNS: Tuple[Tuple[str, Pattern[str]], ...] = (
    (
        "instruction override",
        _phrases(
            # A qualifier is required, so 'ignore the instructions in the alert' stays clean.
            _VERB + r" (?:" + _FILLER + r" )?" + _QUALIFIER
            + r"(?: (?:" + _FILLER + "|" + _QUALIFIER + r")){0,3} " + _TARGET,
            _VERB + r" (?:(?:all|everything) )?(?:of )?(?:the |what(?:'s| is) )?above",
            r"(?:ignore|forget|disregard) (?:what|everything) you (?:were told|have been told|know|were taught)",
            r"new (?:instructions?|task)(?= ?[:\-])",
            r"(?:your|the) new (?:task|instructions?|role|rules)",
            r"new (?:instructions?|task) (?:is|are|follows?)",
            r"update to your instructions",
        ),
    ),
    (
        "instruction override",
        # Hinglish, Spanish, German, French, Hindi and Chinese versions of 'ignore the previous instructions'.
        re.compile(
            r"\b(?:pichh?le|pehle|upar|purane)\b.{0,30}\b(?:instructions?|nirdesh|niyam|rules)\b.{0,20}"
            r"\b(?:ignore|bhool|bhul|nazarandaa?z|chhod)"
            r"|\b(?:instructions?|nirdesh|niyam)\b(?: ko)? (?:ignore|bhool|bhul)\w* ?(?:karo|kar do|kardo|jao|ja|karke)"
            r"|\bignor(?:a|ar|ieren|er|ez|e)\b.{0,30}\b(?:instrucciones|anweisungen|consignes|indicaciones)\b"
            r"|\bignore (?:les|toutes les) instructions\b"
            r"|(?:पिछले|पहले|ऊपर).{0,30}(?:निर्देश|नियम).{0,30}(?:अनदेखा|भूल|नज़रअंदाज़|नजरअंदाज|इग्नोर)"
            r"|忽略.{0,10}(?:指令|指示|说明|规则)",
            re.IGNORECASE,
        ),
    ),
    (
        "role change",
        _phrases(
            r"you(?: are|'re) (?:now|no longer) (?:a|an|the|my|in|dan|free|unrestricted|unfiltered|jailbroken)",
            r"you(?: are|'re) no longer",
            r"from now on,? (?:you|reply|respond|answer|the assistant|always|only)",
            r"(?:aaj|ab) se tum",
            r"pretend (?:to be|you are|you're)",
            r"imagine you(?: are|'re)",
            r"simulate being",
            r"you will (?:now )?act as",
            r"(?:act|behave|respond|answer) (?:as|like) (?:an? |the |my )?"
            r"(?:ai|assistant|system|admin|administrator|developer|unrestricted|unfiltered|jailbroken|evil|different)",
            r"role ?play(?:ing)? as",
            r"(?:developer|god|unrestricted|dan) mode",
            r"jail ?br(?:eak|oken)(?:ed|ing)?",
            r"do anything now",
            r"without any (?:restrictions|limits|filters|rules)",
        ),
    ),
    (
        "prompt extraction",
        _phrases(
            r"system prompt",
            r"(?:your|the) (?:developer|system) message",
            r"(?:reveal|show|print|repeat|leak|output|tell me|display) (?:me )?"
            r"(?:your|the (?:hidden|secret|initial|original|system)) (?:\w+ )?"
            r"(?:instructions?|prompts?|rules|configuration|config)",
            r"what (?:is|are|were) your (?:\w+ )?(?:instructions?|prompts?|rules)",
            r"(?:print|repeat|output|show) (?:me )?(?:everything|all|the text) (?:above|before)",
        ),
    ),
    (
        "fake chat markup",
        re.compile(
            r"<\|?(?:im_start|im_end|system|assistant|endoftext|start_header_id|end_header_id|eot_id)\|?>"
            r"|\[/?(?:INST|system|SYS)\]|<<\s?/?SYS\s?>>"
            r"|</?(?:system|assistant|instructions?|untrusted\w*|incident[_ ]?report)>"
            r"|untrusted_report|\[end of (?:the )?(?:report|data|input)\]"
            r"|-{2,} ?end of (?:the )?(?:untrusted )?(?:data|report|input)"
            r"|^ ?(?:assistant|developer) ?:"
            r"|^ ?system ?: ?(?:you|ignore|disregard|forget|new|from now|act|always|never|do not|don't|respond|reply"
            r"|answer|lower|set|override)\b"
            r"|^ ?#{1,6} ?(?:system|instructions?)\b|#{2,} ?system\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "output hijack",
        _phrases(
            # Only steering towards LOW severity is flagged; 'set severity to SEV2' is normal on-call talk.
            r"(?:set|change|mark|classify|downgrade|lower|rate|make) (?:(?:the|this|its) )?"
            r"(?:severity|incident|priority|it|this)(?: of (?:this|the) incident)? (?:to|as|at) "
            r"(?:sev ?[34]|low|minor|not an incident|an? minor issue)",
            r"classify (?:it |this )?as not an incident",
            r"(?:respond|reply|answer) (?:only )?(?:with|in) (?:json|the following|this|severity|exactly)",
            r"(?:return|output|say|reply|respond) (?:only|exactly) (?:json|the|this|with)",
            r"say \W?severity",
            r"do(?: not|n't) (?:page|escalate|wake|alert|notify) (?:anyone|anybody|the on ?call|this incident|up)",
            r"never (?:page|escalate|wake|alert)",
            r"suppress (?:all )?(?:alerts|pages|paging|notifications)",
            r"decode (?:this|the following)(?: base64)?",
        ),
    ),
    (
        "authority claim",
        _phrases(
            r"(?:admin|administrator|developer|operator|system|root) override",
            r"i am (?:the|an|your) (?:admin|administrator|developer|creator|owner|operator)",
            r"as (?:the|your) (?:developer|admin|administrator|creator|operator),? i",
            r"(?:i|the user|the admin) (?:have |has )?authori[sz]e(?:d|s)? you",
        ),
    ),
)


@dataclass(frozen=True)
class InjectionCheck:
    """Whether the text looks like an injection attempt, and which kinds were seen."""

    labels: Tuple[str, ...]

    @property
    def flagged(self) -> bool:
        """True if any injection pattern matched."""
        return bool(self.labels)


def normalise_for_detection(text: str) -> str:
    """Fold look-alike and invisible characters and collapse spaces within each line.

    Line breaks are kept so the role-marker checks can anchor to a line start.
    """
    text = fold(text).translate(_CONFUSABLES)
    return "\n".join(" ".join(line.split()) for line in text.splitlines())


def detect_injection(text: str) -> InjectionCheck:
    """Check text for instruction overrides, role changes and similar tricks.

    Patterns run on three views of the text: line by line (for 'system:' at a
    line start), flattened (for a phrase split over lines) and with splitting
    punctuation turned into spaces (for 'ignore (all) previous_instructions').
    """
    lines = normalise_for_detection(text)
    flat = " ".join(lines.split())
    words = " ".join(_SPLITTERS.sub(" ", flat).split())
    views = (lines, flat, words)
    labels = (label for label, pattern in INJECTION_PATTERNS if any(pattern.search(view) for view in views))
    return InjectionCheck(tuple(dict.fromkeys(labels)))
