"""Conservative static extraction. Resource bytes are never executed."""

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from time import monotonic
from xml.etree.ElementTree import Element, XMLPullParser

from apimap.domain.discovery import DiscoveryMethod
from apimap.domain.endpoints import Method

_API = re.compile(r"(?:^|/)(?:api|v[0-9]+|swagger|openapi|api-docs|docs)(?:[/._-]|$)", re.I)
_LITERAL = r"""['"]([^'"\`\r\n]{1,2048})['"]"""
_CALL = re.compile(
    r"\b(fetch|axios(?:\.(get|post|put|patch|delete|head|options))?)\s*\(\s*" + _LITERAL
)
_METHOD = re.compile(r"""\bmethod\s*:\s*['"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"]""", re.I)
_BASE = re.compile(r"\b(?:baseURL|apiBase|apiUrl)\s*[:=]\s*" + _LITERAL, re.I)


@dataclass(frozen=True)
class Reference:
    value: str
    category: str
    extraction: str
    method: Method | None = None


class _HTML(HTMLParser):
    def __init__(self, limit: int, deadline: float, *, crawl: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self.references: list[Reference] = []
        self.crawl = crawl
        self.limit = limit
        self.deadline = deadline

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if monotonic() > self.deadline:
            raise ValueError("Parsing time limit reached.")
        data = dict(attrs)
        if tag == "script" and data.get("src"):
            self.references.append(Reference(data["src"] or "", "asset", "script-src"))
        elif self.crawl and tag == "form":
            declared = data.get("method", "GET") or "GET"
            try:
                form_method = Method(declared.strip().upper())
            except ValueError:
                form_method = None
            self.references.append(
                Reference(data.get("action") or "", "form", "html-form", form_method)
            )
        elif self.crawl and tag == "a" and (href := data.get("href")):
            self.references.append(Reference(href, "navigation", "html-anchor"))
            if _API.search(href):
                self.references.append(Reference(href, "documentation", "html-link"))
        elif tag in {"a", "link"} and (href := data.get("href")) and _API.search(href):
            self.references.append(Reference(href, "documentation", "html-link"))
        if len(self.references) > self.limit:
            raise ValueError("Resource reference limit reached.")


def inspect_resource(
    method: DiscoveryMethod, body: bytes, content_type: str, limit: int, seconds: float
) -> list[Reference]:
    deadline = monotonic() + seconds
    text = body.decode("utf-8-sig", errors="strict")
    references: list[Reference] = []
    if method in {DiscoveryMethod.ROOT, DiscoveryMethod.CRAWL}:
        if content_type not in {"text/html", "application/xhtml+xml"}:
            raise ValueError("Unsupported HTML content type.")
        parser = _HTML(limit, deadline, crawl=method == DiscoveryMethod.CRAWL)
        # Feed bounded chunks to provide deadline checks even with malformed markup.
        for start in range(0, len(text), 4096):
            if monotonic() > deadline:
                raise ValueError("Parsing time limit reached.")
            parser.feed(text[start : start + 4096])
        parser.close()
        return parser.references
    if method == DiscoveryMethod.ROBOTS:
        if content_type != "text/plain":
            raise ValueError("Unsupported robots content type.")
        for line in text.splitlines():
            if monotonic() > deadline:
                raise ValueError("Parsing time limit reached.")
            key, separator, value = line.partition(":")
            value = value.partition("#")[0].strip()
            if separator and key.strip().lower() == "sitemap":
                references.append(Reference(value, "sitemap", "robots-sitemap"))
            elif key.strip().lower() in {"allow", "disallow"} and _API.search(value):
                references.append(Reference(value, "route", "robots-hint"))
            if len(references) >= limit:
                break
    elif method == DiscoveryMethod.SITEMAP:
        if content_type not in {"application/xml", "text/xml", "application/sitemap+xml"}:
            raise ValueError("Unsupported sitemap content type.")
        if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            raise ValueError("XML declarations are prohibited.")
        xml: XMLPullParser[Element[str]] = XMLPullParser(events=("start", "end"))
        depth = 0
        for start in range(0, len(text), 4096):
            if monotonic() > deadline:
                raise ValueError("Parsing time limit reached.")
            xml.feed(text[start : start + 4096])
            for entry in xml.read_events():
                if len(entry) != 2:
                    raise ValueError("Invalid XML event.")
                event, element = entry
                if not isinstance(element, Element):
                    raise ValueError("Invalid XML element.")
                depth += 1 if event == "start" else -1
                if depth > 32:
                    raise ValueError("XML nesting limit reached.")
                if event == "end":
                    if element.tag.rsplit("}", 1)[-1] == "loc" and element.text:
                        references.append(
                            Reference(element.text.strip(), "reference", "sitemap-loc")
                        )
                        if len(references) > limit:
                            raise ValueError("Sitemap entry limit reached.")
                    element.clear()
        xml.close()
    else:
        if content_type not in {
            "application/javascript",
            "text/javascript",
            "application/ecmascript",
        }:
            raise ValueError("Unsupported JavaScript content type.")
        # Each line is capped to bound regex input. Dynamic expressions are left unknown.
        for line in text.splitlines():
            if monotonic() > deadline:
                raise ValueError("Parsing time limit reached.")
            if len(line) > 16384:
                continue
            for match in _CALL.finditer(line):
                known = Method(match[2].upper()) if match[2] else None
                tail = line[match.end() : match.end() + 256]
                if not tail.lstrip().startswith((",", ")")):
                    continue
                explicit = _METHOD.search(tail.split(")", 1)[0])
                if explicit:
                    known = Method(explicit[1].upper())
                references.append(Reference(match[3], "route", "js-call", known))
            for match in _BASE.finditer(line):
                if _API.search(match[1]):
                    references.append(Reference(match[1], "route", "js-base"))
            if len(references) > limit:
                raise ValueError("JavaScript reference limit reached.")
    return references
