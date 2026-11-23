"""DSL-lite evaluator tests: whitelisted expressions work, everything else is rejected."""

import pytest

from challenger.rules.dsl import DSLError, evaluate_dsl, validate_dsl

VARS = {
    "status_code": 200,
    "content_length": 512,
    "content_type": "text/html; charset=utf-8",
    "body": "<html>[core] repositoryformatversion=0 SECRET</html>",
    "header": "Content-Type: text/html\r\nServer: test",
    "raw": "HTTP/1.1 200\r\nContent-Type: text/html\r\n\r\n<html>[core]</html>",
}


def test_contains_and_status():
    assert evaluate_dsl("contains(body, '[core]') and status_code == 200", VARS) is True


def test_tolower_negative_contains():
    assert evaluate_dsl("not contains(tolower(body), '<body')", VARS) is True
    assert evaluate_dsl("not contains(tolower(body), '<html')", VARS) is False


def test_boolean_precedence():
    assert evaluate_dsl("status_code == 404 or status_code == 200 and contains(body, 'SECRET')", VARS) is True
    assert evaluate_dsl("(status_code == 404 or status_code == 200) and contains(body, 'nope')", VARS) is False


def test_comparisons_on_length():
    assert evaluate_dsl("content_length > 100", VARS) is True
    assert evaluate_dsl("len(body) >= 512", VARS) is False  # body string length differs


def test_regex_function():
    assert evaluate_dsl("regex('[a-z]+formatversion', body)", VARS) is True
    assert evaluate_dsl("regex('^zzz', body)", VARS) is False


def test_startswith_endswith():
    assert evaluate_dsl("startswith(content_type, 'text/html')", VARS) is True
    assert evaluate_dsl("endswith(content_type, 'utf-8')", VARS) is True


def test_in_operator():
    with pytest.raises(DSLError):  # list literals are not whitelisted
        evaluate_dsl("status_code in [200, 302]", VARS)
    # 'in' works against strings
    assert evaluate_dsl("'text' in content_type", VARS) is True


def test_rejects_import():
    with pytest.raises(DSLError):
        validate_dsl("__import__('os')")


def test_rejects_attribute_access():
    with pytest.raises(DSLError):
        validate_dsl("body.__class__")


def test_rejects_unknown_function():
    with pytest.raises(DSLError, match="unknown function"):
        validate_dsl("system('id')")


def test_rejects_unknown_name():
    with pytest.raises(DSLError, match="unknown name"):
        validate_dsl("missing_var == 1")


def test_rejects_attribute_access_before_name_resolution():
    with pytest.raises(DSLError):
        validate_dsl("os.environ")


def test_rejects_subscript():
    with pytest.raises(DSLError):
        validate_dsl("body[0]")


def test_rejects_lambda_and_comprehension():
    with pytest.raises(DSLError):
        validate_dsl("(lambda: 1)()")
    with pytest.raises(DSLError):
        validate_dsl("[x for x in body]")


def test_rejects_oversized_expression():
    with pytest.raises(DSLError, match="too long"):
        validate_dsl("status_code == 200 and " * 100 + "True")


def test_syntax_error_is_dsl_error():
    with pytest.raises(DSLError, match="syntax error"):
        validate_dsl("contains(body,")


def test_keyword_arguments_rejected():
    with pytest.raises(DSLError):
        validate_dsl("contains(haystack=body, needle='x')")
