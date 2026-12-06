"""Attack-surface model: the aggregated, structured output of discovery.

Collects forms, query-parameter-bearing endpoints, and JS-mined endpoints
into one registry that the runner can hand to the active check phases.
"""

from dataclasses import InitVar, dataclass, field
import json
from typing import Any
import urllib.parse

import yaml

from challenger.discovery.forms import FormInfo
from challenger.discovery.params import extract_query_params, param_bearing_url

_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _append_unique(dst: list[str], items: list[str]) -> None:
    for item in items:
        if item and item not in dst:
            dst.append(item)


def _extract_query_defaults(url: str) -> dict[str, str]:
    if "?" not in url:
        return {}
    query = url.split("?", 1)[1].split("#", 1)[0]
    defaults: dict[str, str] = {}
    for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True):
        if k and k not in defaults and v:
            defaults[k] = v
    return defaults


@dataclass
class EndpointSpec:
    """Structured inventory and probing specification for a discovered endpoint."""

    url: str
    method: str | None = None
    content_type: str | None = None
    query_params: list[str] = field(default_factory=list)
    body_params: list[str] = field(default_factory=list)
    path_params: list[str] = field(default_factory=list)
    body_defaults: dict[str, Any] = field(default_factory=dict)
    query_defaults: dict[str, str] = field(default_factory=dict)
    source: str = "js-mining"  # form | js-mining | headless | openapi | crawler
    auth_required: bool | None = None
    params_arg: InitVar[list[str] | None] = None

    def __post_init__(self, params_arg: list[str] | None = None) -> None:
        if self.method:
            self.method = self.method.upper()
        if params_arg:
            norm_m = (self.method or "GET").upper()
            if norm_m in _BODY_METHODS:
                _append_unique(self.body_params, [str(p) for p in params_arg if p])
            else:
                _append_unique(self.query_params, [str(p) for p in params_arg if p])

    @property
    def params(self) -> list[str]:
        """Backward-compatible ordered parameter union across query, body, and path."""
        ordered: list[str] = []
        for name in (*self.query_params, *self.body_params, *self.path_params):
            if name and name not in ordered:
                ordered.append(name)
        return ordered

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "params": self.params,
            "source": self.source,
            "content_type": self.content_type,
            "query_params": list(self.query_params),
            "body_params": list(self.body_params),
            "path_params": list(self.path_params),
            "auth_required": self.auth_required,
        }


# Backward-compatible alias for earlier EndpointEntry imports
EndpointEntry = EndpointSpec


@dataclass
class AttackSurface:
    forms: list[FormInfo] = field(default_factory=list)
    # endpoint URL (query stripped) -> ordered unique parameter names seen there
    query_params: dict[str, list[str]] = field(default_factory=dict)
    js_endpoints: list[str] = field(default_factory=list)
    endpoints: list[EndpointSpec] = field(default_factory=list)

    def add_endpoint(
        self,
        url: str,
        *,
        method: str | None = None,
        params: list[str] | None = None,
        source: str = "js-mining",
        content_type: str | None = None,
        query_params: list[str] | None = None,
        body_params: list[str] | None = None,
        path_params: list[str] | None = None,
        body_defaults: dict[str, Any] | None = None,
        query_defaults: dict[str, str] | None = None,
        auth_required: bool | None = None,
    ) -> None:
        """Record/merge a structured EndpointSpec entry into the inventory."""
        base_url = url.split("?", 1)[0].split("#", 1)[0]
        if not base_url:
            return
        norm_method = method.upper() if method else None
        url_q = extract_query_params(url)
        q_defaults = {**_extract_query_defaults(url), **(query_defaults or {})}

        q_list = list(url_q)
        _append_unique(q_list, list(query_params or []))
        b_list = list(body_params or [])
        p_list = list(path_params or [])

        if params:
            if (norm_method or "GET") in _BODY_METHODS:
                _append_unique(b_list, list(params))
            else:
                _append_unique(q_list, list(params))

        for existing in self.endpoints:
            if existing.url == base_url and existing.method == norm_method and existing.source == source:
                _append_unique(existing.query_params, q_list)
                _append_unique(existing.body_params, b_list)
                _append_unique(existing.path_params, p_list)
                if content_type and not existing.content_type:
                    existing.content_type = content_type
                if body_defaults:
                    for k, v in body_defaults.items():
                        if k not in existing.body_defaults and v not in (None, ""):
                            existing.body_defaults[k] = v
                for k, v in q_defaults.items():
                    if k not in existing.query_defaults and v:
                        existing.query_defaults[k] = v
                if auth_required is True:
                    existing.auth_required = True
                elif existing.auth_required is None and auth_required is not None:
                    existing.auth_required = auth_required
                return

        spec = EndpointSpec(
            url=base_url,
            method=norm_method,
            content_type=content_type,
            query_params=[],
            body_params=[],
            path_params=[],
            body_defaults={k: v for k, v in (body_defaults or {}).items() if v not in (None, "")},
            query_defaults=q_defaults,
            source=source,
            auth_required=auth_required,
        )
        _append_unique(spec.query_params, q_list)
        _append_unique(spec.body_params, b_list)
        _append_unique(spec.path_params, p_list)
        self.endpoints.append(spec)

    def add_form(self, form: FormInfo) -> None:
        self.forms.append(form)
        names = [i.name for i in form.inputs if i.name]
        defaults: dict[str, Any] = {}
        for inp in form.inputs:
            if inp.name and inp.value:
                defaults[inp.name] = inp.value
            elif inp.name and inp.type == "email" and inp.name not in defaults:
                defaults[inp.name] = "test@example.com"
        norm_method = (form.method or "GET").upper()
        if norm_method in _BODY_METHODS:
            self.add_endpoint(
                form.action,
                method=norm_method,
                content_type=getattr(form, "enctype", None) or "application/x-www-form-urlencoded",
                body_params=names,
                body_defaults=defaults,
                source="form",
            )
        else:
            self.add_endpoint(
                form.action,
                method=norm_method,
                query_params=names,
                query_defaults={k: str(v) for k, v in defaults.items()},
                source="form",
            )

    def add_url(self, url: str) -> None:
        """Record any query parameters carried by a discovered URL."""
        params = extract_query_params(url)
        if not params:
            return
        base = url.split("?", 1)[0]
        bucket = self.query_params.setdefault(base, [])
        for name in params:
            if name not in bucket:
                bucket.append(name)

    def add_js_endpoints(self, endpoints: list[str], *, source: str = "js-mining") -> None:
        for ep in endpoints:
            if ep not in self.js_endpoints:
                self.js_endpoints.append(ep)
            self.add_url(ep)
            self.add_endpoint(ep, source=source)

    def add_js_endpoint_details(
        self,
        details: list[dict[str, Any]],
        *,
        source: str = "js-mining",
    ) -> None:
        for item in details:
            ep_url = str(item.get("url") or "")
            if not ep_url:
                continue
            params = [str(p) for p in (item.get("params") or []) if p]
            q_params = [str(p) for p in (item.get("query_params") or []) if p]
            b_params = [str(p) for p in (item.get("body_params") or []) if p]
            b_defaults = item.get("body_defaults") if isinstance(item.get("body_defaults"), dict) else None
            raw_ep = ep_url
            if raw_ep not in self.js_endpoints:
                self.js_endpoints.append(raw_ep)
            self.add_url(raw_ep)
            self.add_endpoint(
                ep_url,
                method=item.get("method"),
                params=None if (q_params or b_params) else params,
                query_params=q_params,
                body_params=b_params,
                body_defaults=b_defaults,
                content_type=item.get("content_type"),
                source=source,
            )

    def add_openapi_spec(self, spec_text: str, spec_url: str) -> int:
        """Parse an already-fetched OpenAPI/Swagger JSON or YAML doc into endpoints (0 probes)."""
        if not spec_text or not spec_text.strip():
            return 0
        try:
            doc = json.loads(spec_text)
        except Exception:
            try:
                doc = yaml.safe_load(spec_text)
            except Exception:
                return 0
        if not isinstance(doc, dict):
            return 0
        if "openapi" not in doc and "swagger" not in doc:
            return 0
        paths_obj = doc.get("paths")
        if not isinstance(paths_obj, dict):
            return 0

        parsed_spec = urllib.parse.urlsplit(spec_url)
        origin = f"{parsed_spec.scheme}://{parsed_spec.netloc}" if parsed_spec.scheme and parsed_spec.netloc else ""
        base_path = str(doc.get("basePath") or "").rstrip("/")
        top_security = bool(doc.get("security"))

        added = 0
        for raw_path, path_item in paths_obj.items():
            if not isinstance(raw_path, str) or not isinstance(path_item, dict):
                continue
            full_path = f"{base_path}/{raw_path.lstrip('/')}" if base_path else (raw_path if raw_path.startswith("/") else f"/{raw_path}")
            ep_url = f"{origin}{full_path}" if origin else full_path

            shared_params = list(path_item.get("parameters") or [])
            for method_key, op in path_item.items():
                if str(method_key).lower() not in _HTTP_METHODS or not isinstance(op, dict):
                    continue
                q_params: list[str] = []
                p_params: list[str] = []
                b_params: list[str] = []
                b_defaults: dict[str, Any] = {}
                q_defaults: dict[str, str] = {}
                op_ct: str | None = None

                for p in [*shared_params, *(op.get("parameters") or [])]:
                    if not isinstance(p, dict):
                        continue
                    pname = p.get("name")
                    pin = str(p.get("in") or "").lower()
                    schema = p.get("schema") if isinstance(p.get("schema"), dict) else {}
                    if pname and pin == "path":
                        _append_unique(p_params, [str(pname)])
                    elif pname and pin == "body" and isinstance(schema, dict):
                        for prop_name, prop_meta in (schema.get("properties") or {}).items():
                            _append_unique(b_params, [str(prop_name)])
                            if isinstance(prop_meta, dict) and "default" in prop_meta:
                                b_defaults[str(prop_name)] = prop_meta["default"]
                        if not op_ct:
                            op_ct = "application/json"
                    elif pname:
                        _append_unique(q_params, [str(pname)])
                        if "default" in schema:
                            q_defaults[str(pname)] = str(schema["default"])

                req_body = op.get("requestBody")
                if isinstance(req_body, dict):
                    content = req_body.get("content") or {}
                    if isinstance(content, dict) and content:
                        for preferred_ct in (
                            "application/json",
                            "application/x-www-form-urlencoded",
                            "multipart/form-data",
                            "application/xml",
                            "text/xml",
                        ):
                            if preferred_ct in content:
                                op_ct = preferred_ct
                                break
                        if op_ct is None:
                            op_ct = str(next(iter(content.keys())))
                        for media_obj in content.values():
                            if not isinstance(media_obj, dict):
                                continue
                            schema = media_obj.get("schema") or {}
                            if isinstance(schema, dict):
                                for prop_name, prop_meta in (schema.get("properties") or {}).items():
                                    _append_unique(b_params, [str(prop_name)])
                                    if isinstance(prop_meta, dict) and "default" in prop_meta:
                                        b_defaults[str(prop_name)] = prop_meta["default"]

                auth_hint = True if (op.get("security") or top_security) else None
                self.add_endpoint(
                    ep_url,
                    method=str(method_key).upper(),
                    content_type=op_ct,
                    query_params=q_params,
                    body_params=b_params,
                    path_params=p_params,
                    body_defaults=b_defaults,
                    query_defaults=q_defaults,
                    source="openapi",
                    auth_required=auth_hint,
                )
                added += 1
        return added

    def get_form_targets(self) -> list[str]:
        """Synthesize param-bearing GET URLs from discovered GET forms.

        POST forms are not convertible to GET probes (submission semantics
        differ); they remain visible via the forms list and summary.
        """
        targets: list[str] = []
        for form in self.forms:
            if form.method != "GET":
                continue
            names = [i.name for i in form.inputs]
            if not names:
                continue
            url = param_bearing_url(form.action, names)
            if url not in targets:
                targets.append(url)
        return targets

    def summary(self) -> dict[str, int]:
        unique_params = {name for names in self.query_params.values() for name in names}
        for form in self.forms:
            unique_params.update(i.name for i in form.inputs)
        for ep in self.endpoints:
            unique_params.update(ep.params)
        return {
            "forms": len(self.forms),
            "param_endpoints": len(self.query_params),
            "unique_params": len(unique_params),
            "js_endpoints": len(self.js_endpoints),
            "endpoints": len(self.endpoints),
        }
