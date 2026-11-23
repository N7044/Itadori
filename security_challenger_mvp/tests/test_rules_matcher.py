"""Matcher evaluation tests against synthetic responses."""

from challenger.net.transport import NetworkResponse
from challenger.rules.matcher import ResponseView, evaluate_matcher, evaluate_matchers
from challenger.rules.model import Matcher


def _view(status: int = 200, headers=None, body: bytes = b"") -> ResponseView:
    resp = NetworkResponse(
        status_code=status,
        headers=list(headers or []),
        body=body,
        final_url="https://lab.test/",
    )
    return ResponseView.from_response(resp)


def test_status_matcher():
    m = Matcher(type="status", status=[200, 302])
    assert evaluate_matcher(m, _view(status=200)) is True
    assert evaluate_matcher(m, _view(status=404)) is False


def test_word_matcher_or_and():
    body = b"alpha beta gamma"
    or_m = Matcher(type="word", words=["alpha", "zzz"], condition="or")
    and_m = Matcher(type="word", words=["alpha", "zzz"], condition="and")
    assert evaluate_matcher(or_m, _view(body=body)) is True
    assert evaluate_matcher(and_m, _view(body=body)) is False


def test_word_matcher_case_insensitive():
    m = Matcher(type="word", words=["[CORE]"], case_insensitive=True)
    assert evaluate_matcher(m, _view(body=b"[core] x")) is True
    m_cs = Matcher(type="word", words=["[CORE]"])
    assert evaluate_matcher(m_cs, _view(body=b"[core] x")) is False


def test_word_matcher_on_header_part():
    m = Matcher(type="word", part="header", words=["Server: test"])
    view = _view(headers=[("Server", "test")])
    assert evaluate_matcher(m, view) is True
    assert evaluate_matcher(m, _view(body=b"Server: test")) is False


def test_regex_matcher():
    m = Matcher(type="regex", regex=[r"\d{4}-\d{2}-\d{2}"])
    assert evaluate_matcher(m, _view(body=b"date 2026-10-29 ok")) is True
    assert evaluate_matcher(m, _view(body=b"no date")) is False


def test_size_matcher():
    m = Matcher(type="size", size=[5, 10])
    assert evaluate_matcher(m, _view(body=b"12345")) is True
    assert evaluate_matcher(m, _view(body=b"123456")) is False


def test_dsl_matcher():
    m = Matcher(type="dsl", dsl=["contains(body, 'x') and status_code == 200"])
    assert evaluate_matcher(m, _view(body=b"x")) is True
    assert evaluate_matcher(m, _view(status=500, body=b"x")) is False


def test_dsl_matcher_runtime_error_is_non_match_not_crash():
    # model_construct bypasses load-time validation to simulate a runtime-only failure
    m = Matcher.model_construct(type="dsl", dsl=["len(unknown_name) > 1"], part="body",
                                condition="or", negative=False, name=None,
                                case_insensitive=False, words=[], regex=[], status=[], size=[])
    assert evaluate_matcher(m, _view(body=b"x")) is False


def test_negative_matcher():
    m = Matcher(type="word", words=["<html"], negative=True)
    assert evaluate_matcher(m, _view(body=b"plain text")) is True
    assert evaluate_matcher(m, _view(body=b"<html>x")) is False


def test_raw_part_includes_status_line_and_headers():
    m = Matcher(type="word", part="raw", words=["HTTP/1.1 200", "Server: raw-test"], condition="and")
    view = _view(headers=[("Server", "raw-test")])
    assert evaluate_matcher(m, view) is True


def test_evaluate_matchers_block_conditions():
    view = _view(body=b"abc")
    matchers = [
        Matcher(type="word", words=["abc"]),
        Matcher(type="status", status=[404]),
    ]
    matched_or, hits_or = evaluate_matchers(matchers, view, condition="or")
    matched_and, hits_and = evaluate_matchers(matchers, view, condition="and")
    assert matched_or is True and len(hits_or) == 1
    assert matched_and is False and len(hits_and) == 1


def test_evaluate_matchers_empty_block():
    matched, hits = evaluate_matchers([], _view(), condition="or")
    assert matched is False and hits == []
