"""Noise filtering and anomaly grouping on raw logs. Pure functions, no I/O."""

from pathlib import Path

import pytest

from app.logs import parse_logs, pick_root_cause, preceding_change, symptoms_of
from app.logs.parser import MAX_LINE_CHARS, MAX_LINES, find_level, find_timestamp, signature, split_records
from app.models import LogLevel

SAMPLE = (Path(__file__).resolve().parents[1] / "app" / "static" / "sample-logs.txt").read_text(encoding="utf-8")

PYTHON_TRACE = """2026-12-05T14:03:11Z ERROR checkout Unhandled exception
Traceback (most recent call last):
  File "/srv/db.py", line 88, in get_connection
    return engine.connect()
sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 0 reached"""

JAVA_TRACE = """2026-12-05 14:03:11,120 ERROR [http-nio-8080-exec-3] c.s.OrderController - Request failed
java.lang.IllegalStateException: Could not create order
\tat com.shop.OrderService.create(OrderService.java:42)
\tat com.shop.OrderController.post(OrderController.java:17)
Caused by: java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available
\tat com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:213)
\t... 12 more"""

GO_PANIC = """panic: runtime error: invalid memory address or nil pointer dereference
goroutine 1 [running]:
main.handler(0x0)
\t/app/main.go:42 +0x1d"""

NODE_TRACE = """2026-12-05T14:03:11.000Z ERROR api TypeError: Cannot read properties of undefined (reading 'id')
    at getUser (/app/src/users.js:10:15)
    at processTicksAndRejections (node:internal/process/task_queues:95:5)"""


def only(text):
    """The single anomaly that `text` should produce."""
    digest = parse_logs(text)
    assert len(digest.anomalies) == 1, digest.anomalies
    return digest.anomalies[0]


# --- Reading one record -------------------------------------------------------------


@pytest.mark.parametrize(
    "line, level",
    [
        ("2026-12-05T14:00:00Z ERROR db down", LogLevel.ERROR),
        ("2026-12-05 14:00:00 [WARN] slow", LogLevel.WARNING),
        ("2026-12-05 14:00:00 WARNING disk at 85%", LogLevel.WARNING),
        ("Dec  5 14:00:00 host app[12]: CRITICAL out of memory", LogLevel.FATAL),
        ("2026/12/05 14:00:00 [error] 31#31: connect() failed", LogLevel.ERROR),
        ("time=2026-12-05T14:00:00Z level=warn msg=retrying", LogLevel.WARNING),
        ("E1205 14:00:00.123456 kubelet.go:12] pod failed", LogLevel.ERROR),
        ("I1205 14:00:00.123456 kubelet.go:12] pod started", LogLevel.INFO),
        ("2026-12-05T14:00:00Z DEBUG cache hit", LogLevel.DEBUG),
        ("2026-12-05T14:00:00Z TRACE enter fn", LogLevel.DEBUG),
        ("panic: oh no", LogLevel.FATAL),
        ("just some text without a level", LogLevel.UNKNOWN),
    ],
)
def test_levels_are_normalised(line, level):
    assert find_level(line) is level


def test_a_level_word_far_into_the_message_is_not_the_level():
    line = "2026-12-05T14:00:00Z INFO " + "x" * 120 + " ERROR"
    assert find_level(line) is LogLevel.INFO


@pytest.mark.parametrize(
    "line, stamp",
    [
        ("2026-12-05T14:03:11.207Z ERROR x", "2026-12-05T14:03:11.207Z"),
        ("2026-12-05 14:03:11,120 ERROR x", "2026-12-05 14:03:11,120"),
        ("[2026-12-05T14:03:11+05:30] ERROR x", "2026-12-05T14:03:11+05:30"),
        ("Dec  5 14:03:11 host app: x", "Dec  5 14:03:11"),
        ('203.0.113.9 - - [05/Dec/2026:14:03:11 +0000] "GET / HTTP/1.1" 500 12', "05/Dec/2026:14:03:11 +0000"),
        ("no timestamp here", None),
    ],
)
def test_timestamps_are_read(line, stamp):
    assert find_timestamp(line) == stamp


def test_python_traceback_stays_one_record_with_its_exception():
    anomaly = only(PYTHON_TRACE)
    assert anomaly.level is LogLevel.ERROR
    assert anomaly.stack_trace
    assert anomaly.exception == "sqlalchemy.exc.TimeoutError"
    assert anomaly.exception_text.startswith("sqlalchemy.exc.TimeoutError: QueuePool limit")
    assert anomaly.first_seen == "2026-12-05T14:03:11Z"
    assert anomaly.message == "checkout Unhandled exception"


def test_java_trace_reports_the_deepest_caused_by():
    anomaly = only(JAVA_TRACE)
    assert anomaly.stack_trace
    assert anomaly.exception == "java.sql.SQLTransientConnectionException"
    assert "HikariPool-1" in anomaly.exception_text
    assert not anomaly.exception_text.startswith("Caused by")


def test_go_panic_is_fatal():
    anomaly = only(GO_PANIC)
    assert anomaly.level is LogLevel.FATAL
    assert anomaly.exception == "panic"
    assert anomaly.stack_trace


def test_node_trace_is_detected():
    anomaly = only(NODE_TRACE)
    assert anomaly.stack_trace
    assert anomaly.exception == "TypeError"


def test_json_log_lines_are_read():
    line = (
        '{"time": "2026-12-05T14:00:00Z", "level": "error", "msg": "payment failed", '
        '"stack_trace": "Traceback (most recent call last):\\n  '
        'File \\"/app/pay.py\\", line 3, in pay\\nValueError: bad"}'
    )
    anomaly = only(line)
    assert anomaly.level is LogLevel.ERROR
    assert anomaly.message == "payment failed"
    assert anomaly.first_seen == "2026-12-05T14:00:00Z"
    assert anomaly.stack_trace and anomaly.exception == "ValueError"


def test_broken_json_is_read_as_plain_text():
    anomaly = only('{"level": "error", "msg": "half a line')
    assert anomaly.level is LogLevel.ERROR


def test_unlabelled_stack_trace_counts_as_an_error():
    text = "worker crashed\n  File \"/app/w.py\", line 9, in run\nKeyError: 'id'"
    anomaly = only(text)
    assert anomaly.level is LogLevel.ERROR
    assert anomaly.exception == "KeyError"


def test_continuation_lines_without_a_record_start_one():
    records = split_records(["  indented first line", "next"])
    assert [r.first for r in records] == ["  indented first line", "next"]


def test_control_characters_are_removed_and_long_lines_cut():
    line = "2026-12-05T14:00:00Z ERROR bad\x00\x1b[31m " + "y" * (MAX_LINE_CHARS * 2)
    records = split_records([line])
    assert "\x00" not in records[0].first and "\x1b" not in records[0].first
    assert len(records[0].first) == MAX_LINE_CHARS


# --- Noise filtering ---------------------------------------------------------------


def test_debug_health_checks_and_plain_info_are_noise():
    text = "\n".join(
        [
            "2026-12-05T14:00:00Z DEBUG cache warm",
            "2026-12-05T14:00:01Z INFO GET /healthz 200 1ms kube-probe/1.29",
            "2026-12-05T14:00:02Z INFO GET /api/cart 200 20ms",
            "2026-12-05T14:00:03Z INFO metrics flushed to collector",
            "2026-12-05T14:00:04Z INFO heartbeat ok",
        ]
    )
    digest = parse_logs(text)
    assert digest.anomalies == ()
    assert digest.records == 5 and digest.noise_dropped == 5


def test_info_with_failure_words_is_kept():
    anomaly = only("2026-12-05T14:00:00Z INFO retrying after connection refused")
    assert anomaly.level is LogLevel.INFO


def test_failing_health_check_at_warning_is_kept():
    anomaly = only("2026-12-05T14:00:00Z WARN GET /healthz 503 kube-probe readiness probe failed")
    assert anomaly.level is LogLevel.WARNING


def test_access_log_5xx_is_kept_and_2xx_dropped():
    text = "\n".join(
        [
            '203.0.113.9 - - [05/Dec/2026:14:03:11 +0000] "POST /pay HTTP/1.1" 502 12 "-" "curl"',
            '203.0.113.9 - - [05/Dec/2026:14:03:12 +0000] "GET /cart HTTP/1.1" 200 512 "-" "curl"',
        ]
    )
    anomaly = only(text)
    assert "502" in anomaly.message


def test_change_events_are_kept_for_correlation():
    anomaly = only("2026-12-05T14:00:00Z INFO deployer Deployment checkout v2.14.0 rolled out")
    assert anomaly.change and not anomaly.is_error


# --- Collapsing and ranking ----------------------------------------------------------


def test_repeats_collapse_with_count_and_line_range():
    text = "\n".join(
        (
            "2026-12-05T14:00:0{}Z ERROR order {} failed for user "
            "9f1c2e1a-4b7d-4c1e-9a55-0d2f6b7e8a1{} from 10.0.0.{}"
        ).format(
            i, 1000 + i, i, i
        )
        for i in range(5)
    )
    anomaly = only(text)
    assert anomaly.count == 5
    assert (anomaly.first_line, anomaly.last_line) == (1, 5)
    assert anomaly.first_seen == "2026-12-05T14:00:00Z" and anomaly.last_seen == "2026-12-05T14:00:04Z"
    assert parse_logs(text).duplicates_collapsed == 4


def test_signature_replaces_variable_parts():
    one = signature(LogLevel.ERROR, None, "order 1 failed at 2026-12-05T14:00:00Z from 10.0.0.1:443 id 0xdeadbeef")
    two = signature(LogLevel.ERROR, None, "order 22 failed at 2026-12-06T09:01:02Z from 10.9.8.7:80 id 0xcafe")
    assert one == two
    assert signature(LogLevel.WARNING, None, "order 1 failed") != signature(LogLevel.ERROR, None, "order 1 failed")


def test_ranking_puts_fatal_then_stack_traces_then_errors_then_warnings():
    text = "\n".join(
        ["2026-12-05T14:00:00Z WARN slow request"]
        + ["2026-12-05T14:00:01Z ERROR plain error {}".format(i) for i in range(1)]
        + PYTHON_TRACE.splitlines()
        + ["2026-12-05T14:00:09Z FATAL process exiting"]
    )
    levels = [(a.level, a.stack_trace) for a in parse_logs(text).anomalies]
    assert levels == [
        (LogLevel.FATAL, False),
        (LogLevel.ERROR, True),
        (LogLevel.ERROR, False),
        (LogLevel.WARNING, False),
    ]


def test_spam_cannot_outrank_a_single_crash():
    spam = ["2026-12-05T14:00:00Z WARN cache miss for key {}".format(i) for i in range(500)]
    digest = parse_logs("\n".join(spam + GO_PANIC.splitlines()))
    assert digest.anomalies[0].level is LogLevel.FATAL
    assert digest.anomalies[1].count == 500


def test_anomaly_ids_follow_rank():
    digest = parse_logs(SAMPLE)
    assert [a.id for a in digest.anomalies] == ["A{}".format(i) for i in range(1, len(digest.anomalies) + 1)]


def test_parsing_is_deterministic():
    assert parse_logs(SAMPLE) == parse_logs(SAMPLE)


def test_line_limit_is_enforced():
    text = "\n".join("2026-12-05T14:00:00Z ERROR boom {}".format(i % 3) for i in range(MAX_LINES + 10))
    digest = parse_logs(text)
    assert digest.total_lines == MAX_LINES + 10
    assert digest.lines_ignored == 10
    assert digest.records == MAX_LINES


def test_empty_input_gives_an_empty_digest():
    digest = parse_logs("")
    assert digest.anomalies == () and digest.records == 0 and digest.error_records == 0


# --- Correlation ---------------------------------------------------------------------


def test_sample_logs_isolate_the_pool_timeout_as_root_cause():
    digest = parse_logs(SAMPLE)
    root = pick_root_cause(digest.anomalies)
    assert root.exception == "sqlalchemy.exc.TimeoutError"
    assert root.count == 3 and root.first_line == 16
    change = preceding_change(digest.anomalies, root)
    assert change is not None and "rolled out" in change.message
    symptoms = symptoms_of(digest.anomalies, root)
    assert symptoms and all(s.first_line > root.first_line for s in symptoms)
    assert digest.noise_dropped >= 15


def test_root_cause_is_the_earliest_top_error():
    text = "\n".join(
        [
            "2026-12-05T14:00:01Z ERROR first: connection refused to db:5432",
            "2026-12-05T14:00:05Z ERROR later: 503 from upstream",
            "2026-12-05T14:00:06Z ERROR later: 503 from upstream",
            "2026-12-05T14:00:07Z ERROR later: 503 from upstream",
        ]
    )
    digest = parse_logs(text)
    assert digest.anomalies[0].message.startswith("later")
    assert pick_root_cause(digest.anomalies).message.startswith("first")


def test_root_cause_without_errors_is_the_top_warning():
    digest = parse_logs("2026-12-05T14:00:00Z WARN disk at 91%\n2026-12-05T14:00:01Z INFO deploy rolled out")
    root = pick_root_cause(digest.anomalies)
    assert root.level is LogLevel.WARNING
    assert preceding_change(digest.anomalies, root) is None  # the change came after it


def test_no_anomalies_means_no_root_cause():
    assert pick_root_cause(()) is None
    assert preceding_change((), None) is None
    assert symptoms_of((), None) == []
