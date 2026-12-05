"""The markdown runbook repository: every shipped runbook parses, and malformed ones fail loudly."""

import pytest

from app.models import Category
from app.rag import RunbookError, RunbookLibrary, default_library, load_runbooks, parse_runbook
from app.rag.runbooks import RUNBOOK_DIR, STEP_ID

GOOD = """---
id: sample-runbook
title: Sample runbook
category: database
keywords: alpha, beta,  gamma
---

# Sample runbook

## When to use

When the sample breaks.

## Steps

1. Look at the thing.
2. Restart it: `kubectl -n <namespace> rollout restart deployment/<deployment>`

## Escalate

Page someone.
"""


def test_every_shipped_runbook_parses():
    library = load_runbooks()
    assert len(library) >= 12
    for runbook in library:
        assert runbook.title and runbook.summary and runbook.keywords
        assert len(runbook.steps) >= 3
        assert runbook.path == "runbooks/{}.md".format(runbook.id)
        assert (RUNBOOK_DIR / "{}.md".format(runbook.id)).is_file()


def test_every_category_has_a_runbook():
    library = default_library()
    for category in Category:
        assert library.for_category(category) is not None, category


def test_step_ids_are_unique_and_resolve():
    library = default_library()
    ids = [step.step_id for runbook in library for step in runbook.steps]
    assert len(ids) == len(set(ids))
    for step_id in ids:
        assert STEP_ID.match(step_id)
        assert library.step(step_id).step_id == step_id
    assert library.step("nope#1") is None
    assert library.get("nope") is None


def test_parse_reads_front_matter_sections_and_commands():
    runbook = parse_runbook(GOOD, "sample-runbook.md")
    assert runbook.id == "sample-runbook"
    assert runbook.category is Category.DATABASE
    assert runbook.keywords == ("alpha", "beta", "gamma")
    assert runbook.summary == "When the sample breaks."
    assert [s.step_id for s in runbook.steps] == ["sample-runbook#1", "sample-runbook#2"]
    assert runbook.steps[0].commands == ()
    assert runbook.steps[1].commands == ("kubectl -n <namespace> rollout restart deployment/<deployment>",)
    assert runbook.text == GOOD


def test_windows_line_endings_are_accepted():
    assert parse_runbook(GOOD.replace("\n", "\r\n"), "sample-runbook.md").id == "sample-runbook"


@pytest.mark.parametrize(
    "text, name, problem",
    [
        (GOOD.replace("---\nid", "id", 1), "sample-runbook.md", "front matter"),
        (GOOD.replace("\n---\n\n# Sample", "\n\n# Sample", 1), "sample-runbook.md", "not closed"),
        (GOOD.replace("title: Sample runbook\n", ""), "sample-runbook.md", "missing title"),
        (GOOD.replace("title: Sample runbook", "title"), "sample-runbook.md", "key: value"),
        (GOOD.replace("category: database", "category: weather"), "sample-runbook.md", "unknown category"),
        (GOOD.replace("id: sample-runbook", "id: Sample_Runbook"), "Sample_Runbook.md", "lower-case"),
        (GOOD, "other-name.md", "file name"),
        (GOOD.replace("2. Restart", "Restart"), "sample-runbook.md", "numbered step"),
        (GOOD.replace("2. Restart", "3. Restart"), "sample-runbook.md", "numbered 1, 2, 3"),
        (GOOD.replace("## Steps", "## Notes"), "sample-runbook.md", "Steps"),
        (GOOD.replace("1. Look at the thing.", "1. " + "x" * 700), "sample-runbook.md", "longer than"),
    ],
)
def test_malformed_runbooks_raise_a_clear_error(text, name, problem):
    with pytest.raises(RunbookError, match=problem):
        parse_runbook(text, name)


def test_duplicate_ids_are_refused():
    runbook = parse_runbook(GOOD, "sample-runbook.md")
    with pytest.raises(RunbookError, match="duplicate"):
        RunbookLibrary([runbook, runbook])


def test_loader_skips_readme_and_refuses_an_empty_folder(tmp_path):
    with pytest.raises(RunbookError, match="no runbooks"):
        load_runbooks(tmp_path)
    (tmp_path / "README.md").write_text("# Not a runbook\n", encoding="utf-8")
    (tmp_path / "sample-runbook.md").write_text(GOOD, encoding="utf-8")
    library = load_runbooks(tmp_path)
    assert [r.id for r in library] == ["sample-runbook"]
