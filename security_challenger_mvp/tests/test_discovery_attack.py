"""Tests for query-parameter harvesting and the attack-surface model."""

from challenger.discovery.attack import AttackSurface
from challenger.discovery.forms import FormInfo, InputField
from challenger.discovery.params import extract_query_params, param_bearing_url


def test_extract_query_params_from_url():
    assert extract_query_params("https://lab.test/s?q=x&lang=en&empty=") == ["q", "lang", "empty"]


def test_extract_query_params_no_query():
    assert extract_query_params("https://lab.test/path") == []


def test_extract_query_params_dedupes_repeated_names():
    assert extract_query_params("https://lab.test/s?a=1&a=2&b=3") == ["a", "b"]


def test_param_bearing_url_builds_query_from_names():
    url = param_bearing_url("https://lab.test/login", ["user", "pass"])
    assert url == "https://lab.test/login?user=&pass="


def test_param_bearing_url_merges_with_existing_query():
    url = param_bearing_url("https://lab.test/s?keep=1", ["q"])
    assert "keep=1" in url
    assert "q=" in url


def test_attack_surface_collects_forms_params_and_js_endpoints():
    surface = AttackSurface()
    surface.add_form(FormInfo(
        action="https://lab.test/login",
        method="POST",
        inputs=[InputField(name="username"), InputField(name="password", type="password")],
        source_url="https://lab.test/",
    ))
    surface.add_url("https://lab.test/search?q=shoes&page=2")
    surface.add_js_endpoints(["https://lab.test/api/v1/users", "https://lab.test/api/v1/orders"])

    assert len(surface.forms) == 1
    assert surface.forms[0].field_names() == ["username", "password"]
    assert surface.query_params["https://lab.test/search"] == ["q", "page"]
    assert "https://lab.test/api/v1/users" in surface.js_endpoints


def test_attack_surface_dedupes():
    surface = AttackSurface()
    surface.add_url("https://lab.test/s?q=1")
    surface.add_url("https://lab.test/s?q=2&r=3")
    assert surface.query_params["https://lab.test/s"] == ["q", "r"]
    surface.add_js_endpoints(["https://lab.test/api/a", "https://lab.test/api/a"])
    assert surface.js_endpoints == ["https://lab.test/api/a"]


def test_attack_surface_get_form_targets_builds_get_probes():
    surface = AttackSurface()
    surface.add_form(FormInfo(
        action="https://lab.test/search",
        method="GET",
        inputs=[InputField(name="q"), InputField(name="cat")],
        source_url="https://lab.test/",
    ))
    surface.add_form(FormInfo(
        action="https://lab.test/login",
        method="POST",
        inputs=[InputField(name="u")],
        source_url="https://lab.test/",
    ))
    targets = surface.get_form_targets()
    # GET forms become param-bearing URLs; POST forms are recorded but not GET-probed
    assert targets == ["https://lab.test/search?q=&cat="]


def test_attack_surface_summary_counts():
    surface = AttackSurface()
    surface.add_form(FormInfo(action="https://lab.test/a", method="GET", inputs=[InputField(name="x")], source_url="https://lab.test/"))
    surface.add_url("https://lab.test/s?q=1")
    surface.add_js_endpoints(["https://lab.test/api/a"])
    summary = surface.summary()
    assert summary["forms"] == 1
    assert summary["param_endpoints"] == 1
    assert summary["unique_params"] == 2  # form field "x" + query param "q"
    assert summary["js_endpoints"] == 1


def test_attack_surface_endpoints_inventory_sources_and_openapi():
    surface = AttackSurface()
    surface.add_form(FormInfo(
        action="https://lab.test/login",
        method="POST",
        inputs=[InputField(name="user"), InputField(name="pass", type="password")],
        source_url="https://lab.test/",
    ))
    surface.add_js_endpoint_details([
        {"url": "https://lab.test/api/token", "method": "POST", "params": ["grant_type"]}
    ])
    surface.add_endpoint("https://lab.test/api/feed", method="GET", params=["filter"], source="headless")

    openapi_doc = '''
    {
      "openapi": "3.0.3",
      "paths": {
        "/api/users": {
          "get": {
            "parameters": [{"name": "limit", "in": "query"}]
          },
          "post": {
            "requestBody": {
              "content": {
                "application/json": {
                  "schema": {
                    "type": "object",
                    "properties": {"email": {"type": "string"}, "name": {"type": "string"}}
                  }
                }
              }
            }
          }
        }
      }
    }
    '''
    surface.add_openapi_spec(openapi_doc, "https://lab.test/openapi.json")
    # HTML / invalid document must be ignored safely
    surface.add_openapi_spec("<html><body>SPA</body></html>", "https://lab.test/openapi.json")

    by_key = {(e.url, e.method, e.source): e.params for e in surface.endpoints}
    assert by_key[("https://lab.test/login", "POST", "form")] == ["user", "pass"]
    assert by_key[("https://lab.test/api/token", "POST", "js-mining")] == ["grant_type"]
    assert by_key[("https://lab.test/api/feed", "GET", "headless")] == ["filter"]
    assert by_key[("https://lab.test/api/users", "GET", "openapi")] == ["limit"]
    assert by_key[("https://lab.test/api/users", "POST", "openapi")] == ["email", "name"]
    assert surface.summary()["endpoints"] == 5

