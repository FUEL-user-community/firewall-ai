"""
XML-to-YAML structural transformer for PAN-OS XML-API responses.

Redacts sensitive credential tags structurally, preserves XML attributes (such as `@status`,
`@name`, and `@ip`) so error envelopes and registered-IP tables remain accurate, and squashes
PAN-OS `<member>` arrays into compact YAML lists.
"""

from collections import Counter
import re
from typing import ClassVar, Dict, List, Set, Union
import xml.etree.ElementTree as ET
import yaml

from core.safety.scrubber import PANOS_ENC_RE, SENSITIVE_TAG_NAMES

_XML_DECL_RE = re.compile(r"<\?xml[^?]*\?>\s*", re.IGNORECASE)


class ToxicXmlSanitizer:
    """Converts PAN-OS XML responses into compact YAML or Python dicts."""

    SENSITIVE_TAGS: ClassVar[Set[str]] = set(SENSITIVE_TAG_NAMES)

    def _xml_to_dict(self, element: ET.Element) -> Union[Dict, str, List]:
        """Recursively normalize an XML element into dicts, lists (`<member>`), or strings."""
        local_tag = element.tag.rsplit("}", 1)[-1].lower()
        if local_tag in self.SENSITIVE_TAGS:
            return "[REDACTED]"

        children = list(element)
        if all(c.tag == "member" for c in children) and children:
            return [self._xml_to_dict(m) for m in children]

        text_content = str(element.text or "").strip()
        if text_content and PANOS_ENC_RE.search(text_content):
            text_content = PANOS_ENC_RE.sub("[REDACTED]", text_content)
        attribs = {k: str(v) for k, v in element.attrib.items()}

        if not children:
            if not attribs:
                return text_content
            # Keep `<entry name="all"/>` compact as a scalar when `@name` is the only attribute.
            if list(attribs.keys()) == ["name"] and not text_content:
                return attribs["name"]
            leaf_doc: Dict[str, str] = {f"@{k}": v for k, v in attribs.items()}
            if text_content:
                leaf_doc["#text"] = text_content
            return leaf_doc

        result: Dict[str, object] = {f"@{k}": v for k, v in attribs.items()}
        if text_content:
            result["#text"] = text_content

        tag_counts = Counter(c.tag for c in children)
        for child in children:
            child_data = self._xml_to_dict(child)
            if tag_counts[child.tag] > 1:
                result.setdefault(child.tag, []).append(child_data)
            else:
                result[child.tag] = child_data

        return result

    def _parse_root(self, raw_xml) -> ET.Element:
        if isinstance(raw_xml, bytes):
            raw_xml = raw_xml.decode("utf-8", errors="replace")
        try:
            return ET.fromstring(raw_xml.encode("utf-8"))
        except Exception as exc:
            err_str = str(exc).lower()
            if (
                "junk after document element" in err_str
                or "extra content at the end of the document" in err_str
                or "declaration not at start of entity" in err_str
            ):
                body = _XML_DECL_RE.sub("", raw_xml)
                return ET.fromstring(f"<root>\n{body}\n</root>".encode("utf-8"))
            raise

    def parse_to_dict(self, raw_xml) -> Dict:
        """Parse a PAN-OS XML string/bytes payload directly into a normalized Python dict."""
        if not raw_xml:
            return {}
        root = self._parse_root(raw_xml)
        return {root.tag: self._xml_to_dict(root)}

    def convert_string(self, raw_xml) -> str:
        """Convert a PAN-OS XML string/bytes payload into compact YAML."""
        if not raw_xml:
            return ""
        try:
            clean_dict = self.parse_to_dict(raw_xml)
            return yaml.safe_dump(
                clean_dict,
                sort_keys=False,
                default_flow_style=False,
                width=120,
                allow_unicode=True,
            )
        except Exception as exc:
            return f"CRITICAL: Telemetry Transformation Error - {exc}"
