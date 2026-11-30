"""Tests for JavaScript endpoint mining."""

from challenger.discovery.jsminer import extract_js_endpoints


def test_extracts_fetch_calls():
    js = 'fetch("/api/v1/users").then(r => r.json()); fetch(\'/api/v1/orders\');'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert "https://lab.test/api/v1/users" in eps
    assert "https://lab.test/api/v1/orders" in eps


def test_extracts_axios_and_xhr_calls():
    js = 'axios.post("/api/login", d); xhr.open("GET", "/data.json");'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert "https://lab.test/api/login" in eps
    assert "https://lab.test/data.json" in eps


def test_extracts_absolute_urls():
    js = 'const API = "https://api.lab.test/v1/status";'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert "https://api.lab.test/v1/status" in eps


def test_extracts_relative_api_paths_against_script_base():
    js = 'fetch("api/orders?limit=10");'
    eps = extract_js_endpoints(js, "https://lab.test/static/js/app.js")
    assert "https://lab.test/static/js/api/orders?limit=10" in eps


def test_ignores_non_endpoint_strings():
    js = '"hello world"; "text/css"; ""; "just-a-word"; "image/png";'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert eps == []


def test_ignores_static_asset_extensions():
    js = 'import "/styles/main.css"; load("/img/logo.png"); import "/fonts/x.woff2";'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert eps == []


def test_dedupes_and_preserves_order():
    js = 'fetch("/api/a"); fetch("/api/a"); fetch("/api/b");'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert eps == ["https://lab.test/api/a", "https://lab.test/api/b"]


def test_extracts_query_param_names_with_endpoints():
    js = 'fetch("/api/search?q=" + q + "&page=1");'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    # Template concatenation truncates at the quote; the partial path still surfaces
    assert any(ep.startswith("https://lab.test/api/search") for ep in eps)


def test_protocol_relative_urls_are_skipped():
    js = 'src = "//cdn.example.com/lib.js";'
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert eps == []


def test_template_artifacts_are_not_endpoints():
    # Real-scan noise (gocloudx): template literals and punctuation-only
    # strings were promoted to scan targets (/${e}, /$, /&, /ROOT/${e??).
    js = '''
    fetch(`/${e}`);
    fetch("/ROOT/${e??");
    const a = "$"; const b = "&"; const c = ">";
    fetch("/api/real");
    '''
    eps = extract_js_endpoints(js, "https://lab.test/app.js")
    assert eps == ["https://lab.test/api/real"]


def test_rejects_regex_comma_and_overlong_junk_keeps_legitimate_apis():
    long_blob = "/" + ("a" * 320)
    js = f'''
    const reFlags = "/g,";
    const regexClass = "/[a-z]+/";
    const regexAlt = "/(foo|bar)/";
    const regexEscape = "/\\\\d+/";
    const anchorNoise = "/^test$";
    const semiNoise = "/foo;bar";
    const tooLong = "{long_blob}";
    fetch("/rest/products/search");
    axios.get("/api/Users");
    fetch("/api/v2/items?sort=asc");
    '''
    eps = extract_js_endpoints(js, "https://lab.test/main.js")
    assert eps == [
        "https://lab.test/rest/products/search",
        "https://lab.test/api/Users",
        "https://lab.test/api/v2/items?sort=asc",
    ]


def test_extracts_method_and_params_from_fetch_axios_xhr():
    from challenger.discovery.jsminer import extract_js_endpoint_details

    js = '''
    const reNoise = "/g,";
    fetch("/api/users?role=admin", {
        method: "POST",
        body: JSON.stringify({ username: u, email: e })
    });
    axios.put("/api/orders/1", { status, notes: noteText });
    xhr.open("DELETE", "/api/items?id=5");
    xhr.open("POST", "/api/submit");
    xhr.send("csrf=abc&amount=10");
    '''
    details = extract_js_endpoint_details(js, "https://lab.test/static/app.js")
    by_key = {(d["url"], d["method"]): d["params"] for d in details}

    assert not any("/g," in d["url"] for d in details)
    assert by_key[("https://lab.test/api/users", "POST")] == ["role", "username", "email"]
    assert by_key[("https://lab.test/api/orders/1", "PUT")] == ["status", "notes"]
    assert by_key[("https://lab.test/api/items", "DELETE")] == ["id"]
    assert by_key[("https://lab.test/api/submit", "POST")] == ["csrf", "amount"]

