"""Attack-surface model: the aggregated, structured output of discovery.

Collects forms, query-parameter-bearing endpoints, and JS-mined endpoints
into one registry that the runner can hand to the active check phases.
"""

from dataclasses import dataclass, field
import json
from typing import Any
import urllib.parse

import yaml

from challenger.discovery.forms import FormInfo
from challenger.discovery.params import extract_query_params, param_bearing_url

_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})


@dataclass
class EndpointEntry:
    """Read-only inventory entry for a discovered endpoint."""

    url: str
    method: str | None = None
    params: list[str] = field(default_factory=list)
    source: str = "js-mining"  # form | js-mining | headless | openapi

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "params": list(self.params),
            "source": self.source,
        }


@dataclass
class AttackSurface:
    forms: list[FormInfo] = field(default_factory=list)
    # endpoint URL (query stripped) -> ordered unique parameter names seen there
    query_params: dict[str, list[str]] = field(default_factory=dict)
    js_endpoints: list[str] = field(default_factory=list)
    endpoints: list[EndpointEntry] = field(default_factory=list)

    def add_endpoint(
        self,
        url: str,
        *,
        method: str | None = None,
        params: list[str] | None = None,
        source: str = "js-mining",
    ) -> None:
        """Record/merge a structured endpoint entry into the read-only inventory."""
        base_url = url.split("?", 1)[0].split("#", 1)[0]
        if not base_url:
            return
        norm_method = method.upper() if method else None
        merged_params = [*extract_query_params(url), *(params or [])]
        for existing in self.endpoints:
            if existing.url == base_url and existing.method == norm_method and existing.source == source:
                for p in merged_params:
                    if p and p not in existing.params:
                        existing.params.append(p)
                return
        unique_params: list[str] = []
        for p in merged_params:
            if p and p not in unique_params:
                unique_params.append(p)
        self.endpoints.append(
            EndpointEntry(url=base_url, method=norm_method, params=unique_params, source=source)
        )

    def add_form(self, form: FormInfo) -> None:
        self.forms.append(form)
        self.add_endpoint(
            form.action,
            method=form.method,
            params=[i.name for i in form.inputs if i.name],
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
            raw_ep = ep_url
            if raw_ep not in self.js_endpoints:
                self.js_endpoints.append(raw_ep)
            self.add_url(raw_ep)
            self.add_endpoint(
                ep_url,
                method=item.get("method"),
                params=params,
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

        added = 0
        for raw_path, path_item in paths_obj.items():
            if not isinstance(raw_path, str) or not isinstance(path_item, dict):
                continue
            full_path = f"{base_path}/{raw_path.lstrip('/')}" if base_path else (raw_path if raw_path.startswith("/") else f"/{raw_path}")
            ep_url = f"{origin}{full_path}" if origin else full_path

            path_params = [
                str(p.get("name"))
                for p in (path_item.get("parameters") or [])
                if isinstance(p, dict) and p.get("name")
            ]
            for method_key, op in path_item.items():
                if str(method_key).lower() not in _HTTP_METHODS or not isinstance(op, dict):
                    continue
                op_params = list(path_params)
                for p in (op.get("parameters") or []):
                    if not isinstance(p, dict):
                        continue
                    pname = p.get("name")
                    if pname and p.get("in") != "body" and str(pname) not in op_params:
                        op_params.append(str(pname))
                    elif p.get("in") == "body" and isinstance(p.get("schema"), dict):
                        for prop_name in (p["schema"].get("properties") or {}).keys():
                            if str(prop_name) not in op_params:
                                op_params.append(str(prop_name))
                req_body = op.get("requestBody")
                if isinstance(req_body, dict):
                    content = req_body.get("content") or {}
                    if isinstance(content, dict):
                        for media_obj in content.values():
                            if not isinstance(media_obj, dict):
                                continue
                            schema = media_obj.get("schema") or {}
                            if isinstance(schema, dict):
                                for prop_name in (schema.get("properties") or {}).keys():
                                    if str(prop_name) not in op_params:
                                        op_params.append(str(prop_name))
                self.add_endpoint(ep_url, method=str(method_key).upper(), params=op_params, source="openapi")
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
