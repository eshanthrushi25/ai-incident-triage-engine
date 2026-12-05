"""BM25 retrieval over the runbooks: the right runbook for real log lines, deterministically."""

import pytest

from app.models import Category
from app.rag import RunbookRetriever, default_library, default_retriever, parse_runbook, tokenize
from app.rag.runbooks import RunbookLibrary


@pytest.mark.parametrize(
    "query, expected",
    [
        ("sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 0 reached", "db-connection-pool"),
        ("FATAL: remaining connection slots are reserved for non-replication superuser", "db-connection-pool"),
        ("ERROR: canceling statement due to statement timeout; deadlock detected", "db-slow-queries-locks"),
        ("Back-off restarting failed container; pod in CrashLoopBackOff after rollout", "bad-deploy-rollback"),
        ("Container killed: OOMKilled exit code 137 java.lang.OutOfMemoryError: Java heap space", "memory-oom"),
        ("write /var/lib/postgresql/data: No space left on device", "disk-full"),
        ("x509: certificate has expired or is not yet valid", "tls-certificate"),
        ("dial tcp: lookup orders.svc.cluster.local: no such host", "dns-network"),
        ("JWT signature verification failed: invalid token", "auth-token-failures"),
        ("Stripe API returned 429 Too Many Requests, circuit breaker open", "third-party-api"),
        ("RejectedExecutionException: thread pool exhausted, p99 latency 9s", "high-latency-cpu"),
        ("500 failed login attempts from one IP: possible brute force", "security-suspicious-access"),
        ("panic: runtime error: invalid memory address or nil pointer dereference", "app-crash-exceptions"),
    ],
)
def test_real_log_lines_find_the_right_runbook(query, expected):
    hits = default_retriever().search(query)
    assert hits and hits[0].runbook.id == expected, [(h.runbook.id, h.score) for h in hits]


def test_results_are_sorted_capped_and_explained():
    hits = default_retriever().search("connection timed out to database pool", top_k=2)
    assert len(hits) == 2
    assert hits[0].score >= hits[1].score
    assert all(hit.matched for hit in hits)


def test_search_is_deterministic():
    query = "upstream returned 503 Service Unavailable after timeout"
    first = default_retriever().search(query)
    assert first == default_retriever().search(query)
    assert first == RunbookRetriever(default_library()).search(query)


def test_no_matching_words_returns_nothing():
    assert default_retriever().search("") == []
    assert default_retriever().search("zzqx wibble frobnicate") == []


def test_commands_are_not_indexed():
    assert default_retriever().search("kubectl psql pg_stat_activity") == []


def test_root_cause_outweighs_loud_symptoms():
    retriever = default_retriever()
    symptoms = "upstream 503 Service Unavailable gateway timeout vendor provider read timeout " * 3
    hits = retriever.search("QueuePool limit reached too many connections", context=symptoms)
    assert hits[0].runbook.id == "db-connection-pool"


def _one_word_runbook(runbook_id, category):
    text = (
        "---\nid: {0}\ntitle: {0}\ncategory: {1}\nkeywords: widget\n---\n\n## When to use\n\nwidget\n\n"
        "## Steps\n\n1. Fix the widget.\n".format(runbook_id, category)
    )
    return parse_runbook(text, runbook_id + ".md")


def test_category_boost_breaks_a_tie():
    library = RunbookLibrary([_one_word_runbook("aaa-net", "network"), _one_word_runbook("bbb-db", "database")])
    retriever = RunbookRetriever(library)
    assert retriever.search("widget")[0].runbook.id == "aaa-net"  # tie: ID order
    assert retriever.search("widget", category=Category.DATABASE)[0].runbook.id == "bbb-db"


def test_tokenize_splits_camel_case_and_drops_stopwords():
    assert tokenize("The OperationalError is in HikariPool") == ["operational", "error", "hikari", "pool"]
    assert tokenize("a I x") == []
