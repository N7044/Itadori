import ast
from pathlib import Path
import pytest


def test_no_forbidden_socket_calls_in_src():
    src_dir = Path(__file__).resolve().parent.parent / "src"
    py_files = list(src_dir.rglob("*.py"))
    assert len(py_files) > 0

    violations = []
    allowed_file = (src_dir / "challenger" / "net" / "resolver.py").resolve()

    for file_path in py_files:
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                if node.attr in ("getaddrinfo", "create_connection"):
                    if file_path.resolve() != allowed_file:
                        violations.append((str(file_path), node.attr, node.lineno))
            elif isinstance(node, ast.Name):
                if node.id in ("getaddrinfo", "create_connection"):
                    if file_path.resolve() != allowed_file:
                        violations.append((str(file_path), node.id, node.lineno))

    assert not violations, f"Forbidden socket calls detected outside SystemResolver: {violations}"


def test_request_never_uses_unverified_context():
    from challenger.net.transport import PinnedTransport
    import inspect

    req_source = inspect.getsource(PinnedTransport.request)
    assert "CERT_NONE" not in req_source
    assert "check_hostname = False" not in req_source
