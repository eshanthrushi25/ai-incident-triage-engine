"""Find the runbooks that best match the anomalies in the logs (the "R" in RAG).

BM25, the standard keyword-ranking formula, over each runbook's title,
keywords, "When to use" text and step text. Title and keywords count three
times, because they are written to match real log lines. Commands inside
backticks are not indexed: words like "kubectl" appear everywhere and say
nothing about the problem.

Local, deterministic and fast: the index is built once, a search is a few
dictionary lookups, there is no network call, and the same query always
returns the same runbooks in the same order.
"""

import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Tuple

from app.models import Category
from app.rag.runbooks import Runbook, RunbookLibrary, default_library

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN = re.compile(r"[a-z0-9]+")
_BACKTICKS = re.compile(r"`[^`\n]*`")
STOPWORDS = frozenset(
    "a an and are as at be by for from has have if in into is it its no not of on or so than that the "
    "then this to was were when which while will with you your after before only also any".split()
)
TITLE_WEIGHT = 3
CONTEXT_WEIGHT = 0.3  # symptoms count, but much less than the root cause itself
CATEGORY_BOOST = 1.25  # the rules engine's category agrees with the runbook


def tokenize(text: str) -> List[str]:
    """Lower-case word tokens. CamelCase is split, so 'OperationalError' also gives 'operational'."""
    words: List[str] = []
    for token in _TOKEN.findall(_CAMEL.sub(" ", text).lower()):
        if len(token) > 1 and token not in STOPWORDS:
            words.append(token)
    return words


@dataclass(frozen=True)
class Retrieved:
    """A runbook found for a query, with its score and the query words it matched."""

    runbook: Runbook
    score: float
    matched: Tuple[str, ...]


class RunbookRetriever:
    """A BM25 index over a runbook library."""

    def __init__(self, library: RunbookLibrary, k1: float = 1.5, b: float = 0.75) -> None:
        """Index every runbook. `k1` and `b` are the usual BM25 term-frequency and length weights."""
        self.library = library
        self.k1 = k1
        self.b = b
        self._docs: List[Tuple[Runbook, Counter[str]]] = []
        for runbook in library:
            heading = " ".join([runbook.title, *runbook.keywords])
            body = " ".join([runbook.summary, *(_BACKTICKS.sub(" ", s.text) for s in runbook.steps)])
            terms = tokenize(heading) * TITLE_WEIGHT + tokenize(body)
            self._docs.append((runbook, Counter(terms)))
        self._lengths = [sum(counts.values()) for _, counts in self._docs]
        self._average = sum(self._lengths) / max(len(self._lengths), 1)
        frequency: Counter[str] = Counter()
        for _, counts in self._docs:
            frequency.update(counts.keys())
        total = len(self._docs)
        self._idf: Dict[str, float] = {
            term: math.log(1 + (total - n + 0.5) / (n + 0.5)) for term, n in frequency.items()
        }

    def _score(self, terms: Sequence[str], counts: Counter[str], length: int) -> Tuple[float, Tuple[str, ...]]:
        score = 0.0
        matched: List[str] = []
        norm = self.k1 * (1 - self.b + self.b * length / self._average)
        for term in terms:
            tf = counts.get(term, 0)
            if tf:
                score += self._idf[term] * tf * (self.k1 + 1) / (tf + norm)
                matched.append(term)
        return score, tuple(matched)

    def search(
        self,
        query: str,
        top_k: int = 3,
        category: Optional[Category] = None,
        context: str = "",
    ) -> List[Retrieved]:
        """The `top_k` best runbooks for `query`, best first. Runbooks with no matching word are left out.

        `query` is the root cause; `context` (the symptoms) adds CONTEXT_WEIGHT
        of its own score, so a loud symptom cannot outrank the actual cause.
        A runbook in `category` (the rules engine's verdict) gets a small boost,
        so near-ties go to the runbook for the detected kind of failure.
        """
        terms = list(dict.fromkeys(tokenize(query)))
        context_terms = [t for t in dict.fromkeys(tokenize(context)) if t not in terms]
        results: List[Retrieved] = []
        for (runbook, counts), length in zip(self._docs, self._lengths):
            score, matched = self._score(terms, counts, length)
            extra, extra_matched = self._score(context_terms, counts, length)
            score += CONTEXT_WEIGHT * extra
            matched += extra_matched
            if not matched:
                continue
            if category is not None and runbook.category is category:
                score *= CATEGORY_BOOST
            results.append(Retrieved(runbook, round(score, 4), matched))
        results.sort(key=lambda r: (-r.score, r.runbook.id))
        return results[:top_k]


@lru_cache(maxsize=1)
def default_retriever() -> RunbookRetriever:
    """A retriever over the shipped runbooks, built once per process."""
    return RunbookRetriever(default_library())
