"""Attack-surface model: the aggregated, structured output of discovery.

Collects forms, query-parameter-bearing endpoints, and JS-mined endpoints
into one registry that the runner can hand to the active check phases.
"""

from dataclasses import dataclass, field

from challenger.discovery.forms import FormInfo
from challenger.discovery.params import extract_query_params, param_bearing_url


@dataclass
class AttackSurface:
    forms: list[FormInfo] = field(default_factory=list)
    # endpoint URL (query stripped) -> ordered unique parameter names seen there
    query_params: dict[str, list[str]] = field(default_factory=dict)
    js_endpoints: list[str] = field(default_factory=list)

    def add_form(self, form: FormInfo) -> None:
        self.forms.append(form)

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

    def add_js_endpoints(self, endpoints: list[str]) -> None:
        for ep in endpoints:
            if ep not in self.js_endpoints:
                self.js_endpoints.append(ep)
            self.add_url(ep)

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
        return {
            "forms": len(self.forms),
            "param_endpoints": len(self.query_params),
            "unique_params": len(unique_params),
            "js_endpoints": len(self.js_endpoints),
        }
