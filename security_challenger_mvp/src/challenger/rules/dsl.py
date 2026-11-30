"""DSL-lite: a safe expression evaluator for rule matchers.

Expressions are parsed with ``ast`` and evaluated against a strict whitelist of
node types, names, and functions. Arbitrary attribute access, imports, and
calls are impossible by construction — the evaluator walks the AST itself and
rejects anything outside the whitelist before executing a single operation.

Available names (bound per response):
    status_code     int     response status code
    content_length  int     length of the response body in bytes
    content_type    str     first Content-Type header value or ""
    body            str     response body decoded as UTF-8 (errors replaced)
    header          str     all headers joined as "Name: value" lines
    raw             str     status line + headers + body

Available functions:
    contains(haystack, needle)   substring test
    startswith(s, prefix)
    endswith(s, suffix)
    tolower(s) / toupper(s)
    len(x)
    regex(pattern, s)            re.search test
"""

import ast
import re
from typing import Any


class DSLError(ValueError):
    """Raised when a DSL expression is invalid or uses a forbidden construct."""


_ALLOWED_NODES = (
    ast.Expression,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.UnaryOp,
    ast.Not,
    ast.Compare,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Call,
    ast.Name,
    ast.Load,
    ast.Constant,
)

_MAX_EXPRESSION_LENGTH = 500
_MAX_REGEX_PATTERN_LENGTH = 300


def _fn_contains(haystack: Any, needle: Any) -> bool:
    return str(needle) in str(haystack)


def _fn_startswith(value: Any, prefix: Any) -> bool:
    return str(value).startswith(str(prefix))


def _fn_endswith(value: Any, suffix: Any) -> bool:
    return str(value).endswith(str(suffix))


def _fn_tolower(value: Any) -> str:
    return str(value).lower()


def _fn_toupper(value: Any) -> str:
    return str(value).upper()


def _fn_len(value: Any) -> int:
    if isinstance(value, (str, bytes, list, tuple, dict)):
        return len(value)
    raise DSLError(f"len() not supported for {type(value).__name__}")


def _fn_regex(pattern: Any, value: Any) -> bool:
    pattern_str = str(pattern)
    if len(pattern_str) > _MAX_REGEX_PATTERN_LENGTH:
        raise DSLError("regex pattern too long")
    try:
        return re.search(pattern_str, str(value)) is not None
    except re.error as exc:
        raise DSLError(f"invalid regex pattern: {exc}") from exc


_ALLOWED_FUNCTIONS = {
    "contains": _fn_contains,
    "startswith": _fn_startswith,
    "endswith": _fn_endswith,
    "tolower": _fn_tolower,
    "toupper": _fn_toupper,
    "len": _fn_len,
    "regex": _fn_regex,
}


class _Evaluator:
    def __init__(self, variables: dict[str, Any]) -> None:
        self.variables = variables

    def evaluate(self, expression: str) -> Any:
        if len(expression) > _MAX_EXPRESSION_LENGTH:
            raise DSLError("expression too long")
        try:
            tree = ast.parse(expression, mode="eval")
        except SyntaxError as exc:
            raise DSLError(f"syntax error: {exc}") from exc
        for node in ast.walk(tree):
            if not isinstance(node, _ALLOWED_NODES):
                raise DSLError(f"forbidden construct: {type(node).__name__}")
        return self._eval(tree.body)

    def _eval(self, node: ast.AST) -> Any:  # noqa: C901 - small dispatch
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, int, float, bool)) or node.value is None:
                return node.value
            raise DSLError(f"unsupported constant: {node.value!r}")

        if isinstance(node, ast.Name):
            if node.id in self.variables:
                return self.variables[node.id]
            raise DSLError(f"unknown name: {node.id!r}")

        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                result: Any = True
                for value in node.values:
                    result = self._eval(value)
                    if not result:
                        return result
                return result
            result = False
            for value in node.values:
                result = self._eval(value)
                if result:
                    return result
            return result

        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not self._eval(node.operand)

        if isinstance(node, ast.Compare):
            left = self._eval(node.left)
            for op, comparator in zip(node.ops, node.comparators, strict=True):
                right = self._eval(comparator)
                if not self._compare(op, left, right):
                    return False
                left = right
            return True

        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name):
                raise DSLError("only direct function calls are allowed")
            func = _ALLOWED_FUNCTIONS.get(node.func.id)
            if func is None:
                raise DSLError(f"unknown function: {node.func.id!r}")
            if node.keywords:
                raise DSLError("keyword arguments are not supported in DSL expressions")
            args = [self._eval(arg) for arg in node.args]
            return func(*args)

        raise DSLError(f"forbidden construct: {type(node).__name__}")

    @staticmethod
    def _compare(op: ast.cmpop, left: Any, right: Any) -> bool:
        if isinstance(op, ast.Eq):
            return left == right
        if isinstance(op, ast.NotEq):
            return left != right
        if isinstance(op, ast.Lt):
            return left < right
        if isinstance(op, ast.LtE):
            return left <= right
        if isinstance(op, ast.Gt):
            return left > right
        if isinstance(op, ast.GtE):
            return left >= right
        if isinstance(op, ast.In):
            try:
                return left in right
            except TypeError:
                return False
        if isinstance(op, ast.NotIn):
            try:
                return left not in right
            except TypeError:
                return True
        raise DSLError(f"unsupported comparison: {type(op).__name__}")


def evaluate_dsl(expression: str, variables: dict[str, Any]) -> bool:
    """Evaluate a DSL expression to a boolean against the given variables."""

    result = _Evaluator(variables).evaluate(expression)
    return bool(result)


def validate_dsl(expression: str) -> None:
    """Parse-check a DSL expression without response variables (load-time check)."""

    placeholder = {
        "status_code": 200,
        "content_length": 0,
        "content_type": "",
        "body": "",
        "body_hex": "",
        "header": "",
        "raw": "",
    }
    _Evaluator(placeholder).evaluate(expression)
