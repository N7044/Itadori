"""HTML form and input extraction for injection-point discovery.

Parses HTML with the stdlib parser (no JS execution) and records every
<form> with its action, method, and named input/select/textarea fields.
These become the candidate injection points for the active checks.
"""

from dataclasses import dataclass, field
from html.parser import HTMLParser
import urllib.parse


@dataclass
class InputField:
    name: str
    type: str = "text"
    value: str = ""


@dataclass
class FormInfo:
    action: str
    method: str = "GET"
    inputs: list[InputField] = field(default_factory=list)
    source_url: str = ""
    enctype: str = "application/x-www-form-urlencoded"

    def field_names(self) -> list[str]:
        return [i.name for i in self.inputs]


class FormExtractor(HTMLParser):
    """Extract forms and their named fields from an HTML document."""

    def __init__(self, base_url: str, source_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.source_url = source_url
        self.forms: list[FormInfo] = []
        self._current: FormInfo | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()

        if tag == "form":
            raw_action = attr_map.get("action", "").strip()
            if not raw_action or raw_action.startswith(("javascript:", "mailto:", "data:")):
                action = self.source_url
            else:
                try:
                    action = urllib.parse.urljoin(self.base_url, raw_action)
                except Exception:
                    action = self.source_url
            method = attr_map.get("method", "GET").strip().upper() or "GET"
            enctype = (
                attr_map.get("enctype", "application/x-www-form-urlencoded").strip().lower()
                or "application/x-www-form-urlencoded"
            )
            self._current = FormInfo(
                action=action,
                method=method,
                source_url=self.source_url,
                enctype=enctype,
            )
            return

        if self._current is None:
            return

        if tag == "input":
            name = attr_map.get("name", "").strip()
            if name:
                self._current.inputs.append(
                    InputField(
                        name=name,
                        type=attr_map.get("type", "text").strip().lower() or "text",
                        value=attr_map.get("value", ""),
                    )
                )
        elif tag in ("select", "textarea"):
            name = attr_map.get("name", "").strip()
            if name:
                self._current.inputs.append(InputField(name=name, type=tag))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # Self-closing tags like <input ... /> arrive here; forms/select/textarea
        # cannot be self-closing, so only inputs matter.
        if tag.lower() == "input":
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None

    def close(self) -> None:
        super().close()
        # Unterminated <form> at EOF: keep what was collected.
        if self._current is not None:
            self.forms.append(self._current)
            self._current = None
