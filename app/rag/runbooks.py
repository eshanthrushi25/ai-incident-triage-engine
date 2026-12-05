"""Load the markdown runbook repository and split it into citable steps.

Each file in `runbooks/` starts with a small front matter block (id, title,
category, keywords), then a "## When to use" section and a "## Steps" section
of numbered steps. Every step gets a stable ID, `<runbook-id>#<number>`, which
is what a citation points at.

Parsing is strict on purpose: a malformed runbook fails loudly when the app
starts and in the tests, never silently in the middle of an incident.
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from app.models import Category

RUNBOOK_DIR = Path(__file__).resolve().parents[2] / "runbooks"
REQUIRED_KEYS = ("id", "title", "category", "keywords")
MAX_STEP_CHARS = 600

RUNBOOK_ID = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+){0,7}$")
STEP_ID = re.compile(r"^([a-z0-9]+(?:-[a-z0-9]+){0,7})#([1-9]\d?)$")
_STEP = re.compile(r"^(\d{1,2})\.\s+(\S.*)$")
_COMMAND = re.compile(r"`([^`\n]+)`")
_SECTION = re.compile(r"^##\s+(.+?)\s*$")


class RunbookError(ValueError):
    """A runbook file is malformed. The message names the file and the problem."""


@dataclass(frozen=True)
class RunbookStep:
    """One numbered step of a runbook, the unit a citation points at."""

    runbook_id: str
    number: int
    text: str

    @property
    def step_id(self) -> str:
        """Stable citation ID, for example 'db-connection-pool#2'."""
        return "{}#{}".format(self.runbook_id, self.number)

    @property
    def commands(self) -> Tuple[str, ...]:
        """The commands written in this step (the text inside backticks)."""
        return tuple(_COMMAND.findall(self.text))


@dataclass(frozen=True)
class Runbook:
    """One parsed runbook file."""

    id: str
    title: str
    category: Category
    keywords: Tuple[str, ...]
    summary: str
    steps: Tuple[RunbookStep, ...]
    path: str
    text: str


def _front_matter(text: str, name: str) -> Tuple[Dict[str, str], str]:
    """Split '---' front matter from the body and read its 'key: value' lines."""
    if not text.startswith("---\n"):
        raise RunbookError("{}: must start with a '---' front matter block".format(name))
    end = text.find("\n---\n", 4)
    if end == -1:
        raise RunbookError("{}: front matter is not closed with '---'".format(name))
    fields: Dict[str, str] = {}
    for line in text[4:end].splitlines():
        if not line.strip():
            continue
        key, sep, value = line.partition(":")
        if not sep or not value.strip():
            raise RunbookError("{}: front matter line needs 'key: value'".format(name))
        fields[key.strip().lower()] = value.strip()
    missing = [key for key in REQUIRED_KEYS if key not in fields]
    if missing:
        raise RunbookError("{}: front matter is missing {}".format(name, ", ".join(missing)))
    return fields, text[end + 5:]


def _sections(body: str) -> Dict[str, List[str]]:
    """The lines under each '## Heading', keyed by the lower-case heading."""
    sections: Dict[str, List[str]] = {}
    current: Optional[List[str]] = None
    for line in body.splitlines():
        heading = _SECTION.match(line)
        if heading:
            current = sections.setdefault(heading.group(1).lower(), [])
        elif current is not None:
            current.append(line)
    return sections


def _steps(runbook_id: str, lines: Sequence[str], name: str) -> Tuple[RunbookStep, ...]:
    """Numbered steps, which must run 1, 2, 3... with one step per line."""
    steps: List[RunbookStep] = []
    for line in lines:
        if not line.strip():
            continue
        match = _STEP.match(line.strip())
        if not match:
            raise RunbookError("{}: every line under '## Steps' must be a numbered step".format(name))
        number, text = int(match.group(1)), match.group(2).strip()
        if number != len(steps) + 1:
            raise RunbookError("{}: steps must be numbered 1, 2, 3... (found {})".format(name, number))
        if len(text) > MAX_STEP_CHARS:
            raise RunbookError("{}: step {} is longer than {} characters".format(name, number, MAX_STEP_CHARS))
        steps.append(RunbookStep(runbook_id, number, text))
    if not steps:
        raise RunbookError("{}: needs a '## Steps' section with at least one step".format(name))
    return tuple(steps)


def parse_runbook(text: str, name: str) -> Runbook:
    """Parse one runbook. `name` is its file name, used for the path and in errors."""
    fields, body = _front_matter(text.replace("\r\n", "\n"), name)
    runbook_id = fields["id"]
    if not RUNBOOK_ID.match(runbook_id):
        raise RunbookError("{}: id must be lower-case words joined by hyphens".format(name))
    if Path(name).stem != runbook_id:
        raise RunbookError("{}: file name must match the id '{}'".format(name, runbook_id))
    try:
        category = Category(fields["category"])
    except ValueError:
        raise RunbookError("{}: unknown category '{}'".format(name, fields["category"])) from None
    keywords = tuple(word.strip() for word in fields["keywords"].split(",") if word.strip())
    sections = _sections(body)
    summary = " ".join(" ".join(sections.get("when to use", [])).split())
    return Runbook(
        id=runbook_id,
        title=fields["title"],
        category=category,
        keywords=keywords,
        summary=summary,
        steps=_steps(runbook_id, sections.get("steps", []), name),
        path="runbooks/{}".format(name),
        text=text,
    )


class RunbookLibrary:
    """All runbooks, with lookups by runbook ID and by step ID."""

    def __init__(self, runbooks: Sequence[Runbook]) -> None:
        """Index the runbooks by ID and their steps by step ID. Raises RunbookError on a duplicate ID."""
        ordered = sorted(runbooks, key=lambda r: r.id)
        self._by_id: Dict[str, Runbook] = {}
        for runbook in ordered:
            if runbook.id in self._by_id:
                raise RunbookError("duplicate runbook id '{}'".format(runbook.id))
            self._by_id[runbook.id] = runbook
        self._steps: Dict[str, RunbookStep] = {
            step.step_id: step for runbook in ordered for step in runbook.steps
        }

    def __iter__(self) -> Iterator[Runbook]:
        """The runbooks in ID order."""
        return iter(self._by_id.values())

    def __len__(self) -> int:
        """How many runbooks the library holds."""
        return len(self._by_id)

    def get(self, runbook_id: str) -> Optional[Runbook]:
        """The runbook with this ID, or None."""
        return self._by_id.get(runbook_id)

    def step(self, step_id: str) -> Optional[RunbookStep]:
        """The step with this citation ID, or None."""
        return self._steps.get(step_id)

    def for_category(self, category: Category) -> Optional[Runbook]:
        """The first runbook (by ID) for a category, used when nothing matches the logs."""
        return next((r for r in self._by_id.values() if r.category is category), None)


def load_runbooks(directory: Path = RUNBOOK_DIR) -> RunbookLibrary:
    """Parse every `*.md` file in `directory` (except README.md) into a library."""
    files = sorted(p for p in directory.glob("*.md") if p.name.lower() != "readme.md")
    if not files:
        raise RunbookError("no runbooks found in {}".format(directory))
    return RunbookLibrary([parse_runbook(p.read_text(encoding="utf-8"), p.name) for p in files])


@lru_cache(maxsize=1)
def default_library() -> RunbookLibrary:
    """The runbooks shipped in the repository, loaded once per process."""
    return load_runbooks()
