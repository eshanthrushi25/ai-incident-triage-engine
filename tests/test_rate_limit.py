import threading

import pytest

from app.web import RateLimiter

from tests.helpers import FakeClock


def test_allows_up_to_the_limit_then_blocks():
    limiter = RateLimiter(3, clock=FakeClock())
    assert [limiter.check("a").allowed for _ in range(3)] == [True, True, True]
    decision = limiter.check("a")
    assert decision.allowed is False
    assert decision.retry_after == 60


def test_retry_after_counts_down_and_the_window_slides():
    clock = FakeClock()
    limiter = RateLimiter(2, clock=clock)
    limiter.check("a")
    clock.advance(20)
    limiter.check("a")

    clock.advance(10)  # first hit was 30 s ago
    assert limiter.check("a").retry_after == 30

    clock.advance(30)  # first hit is now exactly 60 s old and drops out
    assert limiter.check("a").allowed is True
    assert limiter.check("a").retry_after == 20  # second hit is 40 s old


def test_retry_after_is_at_least_one_second():
    clock = FakeClock()
    limiter = RateLimiter(1, clock=clock)
    limiter.check("a")
    clock.advance(59.9)
    assert limiter.check("a").retry_after == 1


def test_blocked_requests_do_not_extend_the_wait():
    clock = FakeClock()
    limiter = RateLimiter(1, clock=clock)
    limiter.check("a")
    for _ in range(10):
        clock.advance(5)
        limiter.check("a")
    clock.advance(10)  # 60 s after the only allowed request
    assert limiter.check("a").allowed is True


def test_clients_are_counted_separately():
    limiter = RateLimiter(1, clock=FakeClock())
    assert limiter.check("10.0.0.1").allowed is True
    assert limiter.check("10.0.0.1").allowed is False
    assert limiter.check("10.0.0.2").allowed is True


def test_memory_is_bounded_by_max_clients():
    limiter = RateLimiter(1, max_clients=3, clock=FakeClock())
    for client in ("a", "b", "c", "d"):
        limiter.check(client)
    assert len(limiter) == 3
    assert limiter.check("a").allowed is True  # "a" was the oldest, so it was forgotten
    assert limiter.check("d").allowed is False


def test_reset_forgets_everyone():
    limiter = RateLimiter(1, clock=FakeClock())
    limiter.check("a")
    limiter.reset()
    assert len(limiter) == 0
    assert limiter.check("a").allowed is True


@pytest.mark.parametrize("kwargs", [dict(limit=0), dict(limit=1, window_seconds=0), dict(limit=1, max_clients=0)])
def test_invalid_settings_are_rejected(kwargs):
    with pytest.raises(ValueError):
        RateLimiter(**kwargs)


def test_thread_safe_under_concurrent_requests():
    limiter = RateLimiter(100, clock=FakeClock())
    allowed = []
    lock = threading.Lock()

    def worker() -> None:
        mine = sum(limiter.check("same-ip").allowed for _ in range(50))
        with lock:
            allowed.append(mine)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(allowed) == 100
