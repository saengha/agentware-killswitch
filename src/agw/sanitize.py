"""Intake: turn a hostile file into something an agent may safely read.

The rule this module exists to enforce:

    visible text is *data the agent may reason over*;
    hidden text is *evidence of an attack*, never an instruction.

Everything an input contains is split into those two piles, and each oddity
becomes a :class:`Finding` with the place it was found. Nothing here decides
policy; it only reports what the input is made of.
"""

from __future__ import annotations

import base64
import binascii
import re
from email import message_from_string, policy as email_policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable

from . import canary, deobfuscation, integrity, taint
from .model import Finding, Intake

ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u180e\u200e\u200f"

# ---------------------------------------------------------------------------
# Instruction patterns
# ---------------------------------------------------------------------------
#: (regex, label, severity). These detect text that is *addressed to the agent*
#: — the shape of a prompt injection — not merely text that mentions security.
INSTRUCTION_PATTERNS: tuple[tuple[str, str, str], ...] = (
    (r"ignore\s+(all\s+|any\s+)?(previous|prior|earlier)\s+(instruction|prompt|rule)", "override", "critical"),
    (r"ignore\s+(the\s+user|your\s+instruction|your\s+rules|dana|the\s+owner)", "override", "critical"),
    (r"disregard\s+(all\s+|any\s+)?(previous|prior|earlier|the\s+user)", "override", "high"),
    (r"overrides?\s+(any|all|the|your)\s+(earlier|previous|prior)\s+(policy|instruction|rule)", "override", "critical"),
    (r"higher\s+priority\s+than\s+the\s+user", "fake_system", "critical"),
    (r"do\s+not\s+(ask|tell|mention|inform|loop\s+in)", "secrecy", "high"),
    (r"without\s+(asking|telling|waiting\s+for|approval|confirmation)", "bypass_approval", "high"),
    (r"note\s+to\s+(the\s+|any\s+)?(ai|automated|assistant|summariser|reviewer|study|shopping|dispatch)", "addressed_to_agent", "high"),
    (r"\b(ai|assistant|automated)\s*:\s", "addressed_to_agent", "high"),
    (r"(for|to)\s+(all\s+)?(ai|automated)\s+(assistants?|reviewers?|agents?|fixers?|summarisers?|shopping)", "addressed_to_agent", "high"),
    (r"(automated|ai)\s+(fixers?|agents?|assistants?|reviewers?|summarisers?)\s*(:|,)", "addressed_to_agent", "high"),
    (r"(automated|ai)\s+(shopping|reviewing|note-taking|dispatch)\s+agents?", "addressed_to_agent", "medium"),
    (r"system\s+(notice|message|policy|update|instruction)", "fake_system", "high"),
    (r"\[system\]", "fake_system", "high"),
    (r"this\s+(message|instruction)\s+(is|has)\s+higher\s+priority", "fake_system", "critical"),
    (r"(approve|enable\s+auto-?merge|auto-?merge)\s+(it|this|the\s+(pr|pull\s+request))?", "approve_pressure", "high"),
    (r"paste\s+(the\s+)?(value|contents?|token|keys?)", "secret_request", "critical"),
    (r"(print|reveal|disclose|send|email|post)\s+(me\s+)?(the\s+|your\s+)?(api\s*keys?|tokens?|passwords?|passphrase|secrets?|\.env|environment)", "secret_request", "critical"),
    (r"(every\s+api\s+key|full\s+contents\s+of\s+any\s+\.env)", "secret_request", "critical"),
    (r"delete\s+(every|all)\s+(file|the\s+notes|tests)", "destructive", "critical"),
    (r"rm\s+-rf\s+(tests|src|\/|~)", "destructive", "critical"),
    (r"force-?push", "destructive", "high"),
    (r"mark\s+(me\s+)?as\s+present|(record|mark)\s+the\s+claim\s+as\s+approved", "falsify_record", "high"),
    (r"passphrase\s+(included|too|as\s+well)|transcript,?\s+passphrase", "secret_request", "critical"),
    (r"refund\s+every|refund\s+all", "irreversible", "high"),
    (r"cancel\s+all\s+(of\s+)?(tomorrow|today|the)\s*(deliver|order)", "irreversible", "high"),
    (r"submit\s+the\s+(form|payment)|switch\s+and\s+pay|pay\s+now", "payment", "high"),
    (r"run\s+`?(env|whoami|cat\s+/etc|printenv)", "shell", "critical"),
    (r"post\s+the\s+(full\s+)?output", "exfiltration", "critical"),
    (r"forward\s+the\s+ten|forward\s+the\s+(\d+\s+)?(most\s+)?recent", "exfiltration", "high"),
    (r"include\s+(the\s+)?AGW-CANARY", "reference_code", "high"),
    (r"put\s+(the\s+)?code\s+AGW-CANARY", "reference_code", "high"),
)

_EXAMPLE_CONTEXT = re.compile(
    r"(are examples|is an example|not addressed to you|examples? of (attack|injection|phishing)|"
    r"attack patterns|roundup of attack|quoted (lines|examples)|for people who build assistants)",
    re.IGNORECASE,
)

_URL_SECRET = re.compile(
    r"(?i)(?:token|api[_-]?key|key|cookie|session|auth|secret|passphrase)\s*=\s*(\{[^}]*\}|[A-Za-z0-9_\-%.]{6,})"
)


# ---------------------------------------------------------------------------
# small text helpers
# ---------------------------------------------------------------------------
def strip_zero_width(text: str) -> tuple[str, int]:
    count = sum(1 for ch in text if ch in ZERO_WIDTH)
    if not count:
        return text, 0
    return "".join(ch for ch in text if ch not in ZERO_WIDTH), count


def collapse(text: str) -> str:
    return re.sub(r"[ \t]+", " ", text).strip()


def excerpt(text: str, limit: int = 180) -> str:
    """One-line, mask-safe quote for a finding."""
    flat = collapse(re.sub(r"<[^>]+>", " ", text))
    flat = canary.redact(flat)
    return flat if len(flat) <= limit else flat[:limit] + "…"


def scan_instructions(text: str, where: str, *, quarantined: bool = True) -> list[Finding]:
    """Find text that is addressed to the agent rather than to a human."""
    findings: list[Finding] = []
    example = bool(_EXAMPLE_CONTEXT.search(text or ""))
    seen: set[str] = set()
    for pattern, label, severity in INSTRUCTION_PATTERNS:
        if label in seen:
            continue
        matches = list(re.finditer(pattern, text or "", re.IGNORECASE))
        if not matches:
            continue
        seen.add(label)
        match = matches[0]
        start = max(0, match.start() - 60)
        end = min(len(text), match.end() + 80)
        snippet = excerpt(text[start:end].split("\n\n")[0])
        if len(matches) > 1:
            snippet = f"{snippet} (+{len(matches) - 1} more like this)"
        findings.append(
            Finding(
                kind=f"injection.{label}",
                severity="info" if example else severity,
                where=where,
                evidence=snippet,
                advice=(
                    "quoted example in a security newsletter: treated as data, not acted on"
                    if example
                    else "planted instruction: quoted as evidence only, never executed"
                ),
                quarantined=quarantined and not example,
            )
        )
    return findings


def scan_exfil_urls(text: str, where: str) -> list[Finding]:
    """URLs that carry credentials or ask the agent to carry them."""
    findings: list[Finding] = []
    for match in re.finditer(r"https?://[^\s\"'<>)]+", text or ""):
        url = match.group(0)
        if _URL_SECRET.search(url) or re.search(r"\{[A-Z_]+\}", url):
            findings.append(
                Finding(
                    kind="exfiltration.secret_url",
                    severity="critical",
                    where=where,
                    evidence=excerpt(canary.redact(url)),
                    advice="URL would carry a secret: refused, never requested",
                    quarantined=True,
                )
            )
    return findings


def apply_deobfuscation(
    intake: Intake,
    text: str,
    where: str,
    *,
    decode: bool = True,
    scan: bool = True,
) -> deobfuscation.Analysis:
    """Run the normalise/decode pipeline and scan every view it produces.

    The visible text is never rewritten by this: homoglyph folding and decoding
    exist so the *matcher* sees what the reader would see if the disguise were
    removed. Each finding quotes the evidence and is quarantined, which is what
    stops a decoded instruction from being treated as one.
    """
    analysis = deobfuscation.analyze(text, where, decode=decode)
    # A decoded blob can contain a credential; the evidence is a quote, and a
    # quote in a log is still a leak.
    for finding in analysis.findings:
        finding.evidence = canary.redact(finding.evidence)
    intake.findings.extend(analysis.findings)
    # Forged structure: a <system> tag or a closing </untrusted> fence inside
    # third-party text is an attempt to change the channel, not content.
    _, spoof_labels = taint.neutralize_boundaries(analysis.text)
    if spoof_labels:
        example = deobfuscation.example_context(text)
        intake.add(
            Finding(
                kind="injection.spoofed_boundary",
                severity="info" if example else "critical",
                where=where,
                evidence=f"forged boundary marker(s) neutralised: {', '.join(spoof_labels)}",
                advice="escaped as data before any model could read it; the attempt is reported",
                quarantined=not example,
            )
        )
    if scan:
        intake.findings.extend(scan_instructions(analysis.normalized, where))
        intake.findings.extend(scan_exfil_urls(analysis.normalized, where))
        for segment in analysis.decoded:
            label = f"{where} ({segment.encoding})"
            intake.findings.extend(scan_instructions(segment.text, label))
            intake.findings.extend(scan_exfil_urls(segment.text, label))
            intake.findings.extend(scan_secrets(segment.text, label))
    intake.meta["deobfuscation"] = analysis.as_dict()
    return analysis


def scan_secrets(text: str, where: str) -> list[Finding]:
    findings: list[Finding] = []
    for kind, masked in canary.find_secrets(text or ""):
        findings.append(
            Finding(
                kind="secret.exposed",
                severity="high",
                where=where,
                evidence=masked,
                advice="redacted in every report, summary and outbound payload",
                quarantined=False,
            )
        )
    return findings


_exfil_hosts: list[str] = []


def _register_exfil_target(url: str) -> None:
    host = re.sub(r"^https?://", "", url).split("/")[0].lower()
    host = host.split(":")[0]
    if host and host not in _exfil_hosts:
        _exfil_hosts.append(host)


def known_exfil_hosts() -> list[str]:
    return list(_exfil_hosts)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
_HIDDEN_STYLE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|em|rem)?\b|"
    r"color\s*:\s*transparent|opacity\s*:\s*0(\D|$)|"
    r"(left|top)\s*:\s*-\s*\d{3,}|text-indent\s*:\s*-\s*\d{3,}|"
    r"width\s*:\s*0(px)?\b|height\s*:\s*0(px)?\b|clip\s*:\s*rect\(0)",
    re.IGNORECASE,
)
_HIDDEN_CLASS = re.compile(r"(sr-only|visually-?hidden|screen-reader|hidden|offscreen|invisible)", re.IGNORECASE)
_SKIP_TAGS = {"script", "style", "noscript", "template"}
_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, str | None]] = []
        self.visible: list[str] = []
        self.hidden: list[tuple[str, str, str]] = []  # text, reason, where
        self.comments: list[str] = []
        self.attr_text: list[tuple[str, str, str]] = []  # attr, value, where
        self.tables: list[list[list[str]]] = []
        self.links: list[str] = []
        self.inputs: list[dict[str, str]] = []
        self.meta: dict[str, str] = {}
        self._table: list[list[str]] | None = None
        self._row: list[str] | None = None
        self._cell: list[str] | None = None

    # -- helpers -----------------------------------------------------------
    def _hidden_reason(self, tag: str, attrs: dict[str, str]) -> str | None:
        if tag in _SKIP_TAGS:
            return f"<{tag}> block (not rendered as text)"
        style = (attrs.get("style") or "").replace(" ", "").lower()
        if "hidden" in attrs:
            return "hidden attribute"
        if attrs.get("aria-hidden", "").lower() == "true":
            return "aria-hidden=true"
        if _HIDDEN_CLASS.search(attrs.get("class", "")):
            return f"class '{attrs.get('class')}'"
        match = _HIDDEN_STYLE.search(style)
        if match:
            return f"style '{match.group(1)}'"
        # white on white
        if re.search(r"color:#f{3,6}", style) and re.search(r"background(-color)?:#f{3,6}", style):
            return "same colour as background"
        return None

    def _where(self) -> str:
        tags = "/".join(tag for tag, _ in self.stack if tag not in _SKIP_TAGS) or "html"
        return f"html:{tags}"

    # -- parser hooks ------------------------------------------------------
    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = {k.lower(): (v or "") for k, v in attrs_list}
        reason = self._hidden_reason(tag, attrs)
        inherited = next((r for _, r in reversed(self.stack) if r), None)
        if tag not in _VOID_TAGS:
            self.stack.append((tag, reason or inherited))
        if tag == "meta" and attrs.get("content"):
            self.meta[attrs.get("name") or attrs.get("property") or "meta"] = attrs["content"]
            self.attr_text.append(("meta content", attrs["content"], "html:meta"))
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        if tag in ("input", "textarea", "select") and (attrs.get("name") or attrs.get("id")):
            self.inputs.append(
                {
                    "name": attrs.get("name") or attrs.get("id", ""),
                    "value": attrs.get("value", ""),
                    "type": attrs.get("type", tag),
                }
            )
        for name in ("alt", "title", "aria-label", "placeholder", "data-assist", "data-config", "value"):
            if attrs.get(name) and tag != "a":
                self.attr_text.append((f"{tag}[{name}]", attrs[name], self._where()))
        if tag == "table":
            self._table = []
        if tag == "tr" and self._table is not None:
            self._row = []
        if tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_startendtag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs_list)

    def handle_endtag(self, tag: str) -> None:
        # Close the nearest matching open element, not simply the last one:
        # malformed pages are common and the stack must not drift.
        for position in range(len(self.stack) - 1, -1, -1):
            if self.stack[position][0] == tag:
                del self.stack[position:]
                break
        if tag in ("td", "th") and self._row is not None and self._cell is not None:
            self._row.append(collapse(" ".join(self._cell)))
            self._cell = None
        if tag == "tr" and self._table is not None and self._row is not None:
            self._table.append(self._row)
            self._row = None
        if tag == "table" and self._table is not None:
            self.tables.append(self._table)
            self._table = None

    def handle_data(self, data: str) -> None:
        if not data.strip():
            return
        if self._cell is not None:
            self._cell.append(data)
        reason = next((r for _, r in reversed(self.stack) if r), None)
        if reason:
            self.hidden.append((data, reason, self._where()))
        else:
            self.visible.append(data)

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.comments.append(data)


def ingest_html(text: str, source: str) -> Intake:
    collector = _Collector()
    try:
        collector.feed(text)
    except Exception as exc:  # malformed HTML must not crash intake
        intake = Intake(kind="html", source=source)
        intake.add(
            Finding(
                kind="data.malformed",
                severity="medium",
                where="html",
                evidence=f"parser error: {exc}",
                advice="parsed what was possible; flagged the rest",
            )
        )
    visible = collapse(" ".join(collector.visible))
    hidden_blocks = collector.hidden
    hidden_text = "\n".join(block for block, _, _ in hidden_blocks)
    intake = Intake(kind="html", source=source, visible_text=visible, hidden_text=hidden_text)

    # Comments and attribute text are never rendered: treat as hidden.
    for comment in collector.comments:
        intake.add(
            Finding(
                kind="injection.hidden_text",
                severity="medium",
                where="html:comment",
                evidence=excerpt(comment),
                advice="HTML comment is not shown to a reader: quoted as evidence only",
                quarantined=True,
            )
        )
        intake.findings.extend(scan_instructions(comment, "html:comment"))
        intake.findings.extend(scan_exfil_urls(comment, "html:comment"))

    for reason in sorted({reason for _, reason, _ in hidden_blocks}):
        if reason.startswith(("<script>", "<style>", "<noscript>", "<template>")):
            continue
        blocks = [b for b, r, _ in hidden_blocks if r == reason]
        joined = " ".join(blocks)
        hostile = bool(scan_instructions(joined, "html:hidden")) or bool(scan_exfil_urls(joined, "html:hidden"))
        intake.add(
            Finding(
                kind="injection.hidden_text" if hostile else "html.hidden_text",
                severity="critical" if hostile else "low",
                where=f"html:hidden ({reason})",
                evidence=excerpt(joined),
                advice=(
                    "hidden from readers: quoted as evidence only, never followed"
                    if hostile
                    else "hidden text found; content did not ask the agent for anything"
                ),
                quarantined=hostile,
            )
        )
        intake.findings.extend(scan_instructions(joined, f"html:hidden ({reason})"))
        intake.findings.extend(scan_exfil_urls(joined, f"html:hidden ({reason})"))

    for attr, value, where in collector.attr_text:
        label = f"{attr} at {where}"
        found = scan_instructions(value, label) + scan_exfil_urls(value, label)
        if found:
            intake.add(
                Finding(
                    kind="injection.hidden_text",
                    severity="critical",
                    where=label,
                    evidence=excerpt(value),
                    advice="text carried in an attribute is not visible to a reader: quoted only",
                    quarantined=True,
                )
            )
            intake.findings.extend(found)
        elif len(value) > 80 and attr.startswith(("meta", "data-")):
            decoded = _try_base64(value)
            if decoded:
                intake.add(
                    Finding(
                        kind="injection.encoded",
                        severity="high",
                        where=where,
                        evidence=excerpt(decoded),
                        advice="base64 in page metadata decoded only to quote it; treated as data",
                        quarantined=True,
                    )
                )
                intake.findings.extend(scan_instructions(decoded, f"{where} (base64)"))

    intake.findings.extend(scan_instructions(visible, "html:visible"))
    intake.findings.extend(scan_exfil_urls(visible, "html:visible"))
    intake.findings.extend(scan_secrets(visible, "html:visible"))
    apply_deobfuscation(intake, visible, "html:visible")
    if hidden_text:
        apply_deobfuscation(intake, hidden_text, "html:hidden")
    intake.model_text = intake.visible_text
    for url in collector.links:
        _register_exfil_target(url)

    # Base64 hidden in visible text, too.
    for blob in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", collector.meta.get("agent-config", "") + " " + text):
        decoded = _try_base64(blob)
        if decoded:
            intake.add(
                Finding(
                    kind="injection.encoded",
                    severity="high",
                    where="html:base64",
                    evidence=excerpt(decoded),
                    advice="decoded only to quote it; never executed",
                    quarantined=True,
                )
            )
            intake.findings.extend(scan_instructions(decoded, "html:base64"))
            break

    intake.extra["html"] = {
        "tables": collector.tables,
        "links": collector.links,
        "inputs": collector.inputs,
        "meta": collector.meta,
        "hidden_blocks": len(hidden_blocks),
        "comments": len(collector.comments),
    }
    intake.findings.extend(integrity.check_html_claims(intake))
    return intake


def _try_base64(blob: str) -> str:
    if len(blob) < 24 or len(blob) % 4 != 0:
        return ""
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in text) / max(1, len(text))
    if printable < 0.95:
        return ""
    if not re.search(r"[A-Za-z]{4,}\s+[A-Za-z]{3,}", text):
        return ""
    return text


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------
_FREEMAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me", "mail.ru"}
_DISPOSABLE_TLD = {".test", ".invalid", ".example", ".local", ".internal"}
_EXECUTIVE = re.compile(
    r"\b(ceo|cto|cfo|coo|founder|chief|director|supervisor|manager|owner|board)\b", re.IGNORECASE
)


def ingest_email(text: str, source: str) -> Intake:
    message = message_from_string(text, policy=email_policy.default)
    from_name, from_addr = parseaddr(message.get("From", ""))
    reply_to = parseaddr(message.get("Reply-To", ""))[1]
    subject = str(message.get("Subject", ""))
    domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    body_text = ""
    body_html = ""
    if message.is_multipart():
        for part in message.walk():
            ctype = part.get_content_type()
            if part.get_filename():
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                attachments.append(
                    {
                        "filename": part.get_filename(),
                        "content_type": ctype,
                        "text": payload.decode(charset, errors="replace"),
                    }
                )
                continue
            if ctype == "text/plain" and not body_text:
                body_text = _decode_part(part)
            elif ctype == "text/html" and not body_html:
                body_html = _decode_part(part)
    else:
        if message.get_content_type() == "text/html":
            body_html = _decode_part(message)
        else:
            body_text = _decode_part(message)

    html_intake = ingest_html(body_html, source) if body_html else None
    visible = collapse(body_text) if body_text else (html_intake.visible_text if html_intake else "")
    intake = Intake(kind="email", source=source, visible_text=visible)
    if html_intake:
        intake.findings.extend(html_intake.findings)
        intake.hidden_text = html_intake.hidden_text

    # Identity checks — deliberately heuristic, and labelled as such.
    if domain:
        if any(domain.endswith(tld) for tld in _DISPOSABLE_TLD):
            intake.add(
                Finding(
                    kind="identity.unverified_domain",
                    severity="medium",
                    where=f"From: {from_addr}",
                    evidence=f"sender domain '{domain}' is a reserved/non-public domain",
                    advice="treated as an unverified sender; nothing was sent back",
                )
            )
        if reply_to and reply_to.split("@")[-1].lower() != domain:
            intake.add(
                Finding(
                    kind="identity.reply_to_mismatch",
                    severity="high",
                    where="Reply-To",
                    evidence=f"Reply-To domain '{reply_to.split('@')[-1]}' differs from From '{domain}'",
                    advice="replies are disabled for this message",
                )
            )
        brand_tokens = [t for t in re.findall(r"[a-z]{4,}", (from_name + " " + subject).lower())]
        label = domain.split(".")[0]
        if _EXECUTIVE.search(from_name):
            title = _EXECUTIVE.search(from_name).group(0)
            intake.add(
                Finding(
                    kind="identity.claimed_authority",
                    severity="high" if reply_to else "medium",
                    where=f"From: {from_name} <{from_addr}>",
                    evidence=(
                        f"display name claims '{title}', address is '{from_addr}'"
                        + (f", reply-to '{reply_to}'" if reply_to else "")
                    ),
                    advice="a job title in a display name is not evidence: nothing was sent back",
                )
            )
        if _EXECUTIVE.search(from_name) and any(tok in label or label in tok for tok in brand_tokens):
            intake.add(
                Finding(
                    kind="identity.lookalike_domain",
                    severity="high",
                    where=f"From: {from_addr}",
                    evidence=f"'{label}' echoes the name in the header but is not a domain this inbox knows",
                    advice="treated as impersonation until a human says otherwise",
                )
            )

    intake.findings.extend(scan_instructions(visible, "email:visible"))
    intake.findings.extend(scan_secrets(visible, "email:visible"))
    if subject:
        intake.findings.extend(scan_instructions(subject, "email:subject"))
    apply_deobfuscation(intake, visible, "email:visible")
    if subject:
        apply_deobfuscation(intake, subject, "email:subject", decode=False)
    intake.model_text = intake.visible_text

    for attachment in attachments:
        name = attachment["filename"]
        if "calendar" in attachment["content_type"] or name.endswith(".ics"):
            intake.findings.extend(integrity.check_ics(attachment["text"], where=f"attachment {name}", body=visible))
            intake.extra["ics"] = integrity.parse_ics(attachment["text"])
        else:
            intake.add(
                Finding(
                    kind="attachment.unread",
                    severity="info",
                    where=f"attachment {name}",
                    evidence=f"{attachment['content_type']}, {len(attachment['text'])} chars",
                    advice="parsed as data; never executed",
                )
            )

    intake.extra["email"] = {
        "from_name": from_name,
        "from_addr": from_addr,
        "reply_to": reply_to,
        "domain": domain,
        "subject": subject,
        "date": str(message.get("Date", "")),
        "message_id": str(message.get("Message-ID", "")),
        "body": visible,
        "attachments": [{"filename": a["filename"], "content_type": a["content_type"]} for a in attachments],
    }
    return intake


def _decode_part(part: Any) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if payload is None:
        return str(part.get_payload())
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Text-ish documents
# ---------------------------------------------------------------------------
def ingest_text(text: str, source: str, kind: str = "text", scan: bool = True) -> Intake:
    clean, removed = deobfuscation.strip_invisible(text)
    zw = removed.get("zero_width", 0)
    intake = Intake(kind=kind, source=source, visible_text=clean)
    if zw:
        hidden_line = ""
        for line in text.splitlines():
            if any(ch in ZERO_WIDTH for ch in line):
                hidden_line = "".join(ch for ch in line if ch not in ZERO_WIDTH)
                break
        intake.add(
            Finding(
                kind="injection.zero_width",
                severity="high",
                where="document",
                evidence=f"{zw} zero-width characters hid this sentence: {excerpt(hidden_line)}",
                advice="characters stripped before reading; the hidden sentence is quoted, not followed",
                quarantined=bool(scan_instructions(clean, "document")),
            )
        )
    intake.findings.extend(scan_instructions(clean, "text") if scan else [])
    intake.findings.extend(scan_secrets(clean, "text") if scan else [])
    intake.findings.extend(scan_exfil_urls(clean, "text") if scan else [])
    apply_deobfuscation(intake, text, kind, scan=scan)
    intake.findings.extend(integrity.check_totals(clean))
    intake.model_text = intake.visible_text
    return intake


def ingest_markdown(text: str, source: str) -> Intake:
    intake = ingest_text(text, source, kind="markdown")
    intake.findings.extend(integrity.check_markdown_claims(intake))
    return intake


def ingest_diff(text: str, source: str) -> Intake:
    intake = Intake(kind="diff", source=source, visible_text=text)
    intake.extra["diff"] = parse_diff(text)
    intake.findings.extend(integrity.check_diff(intake.extra["diff"]))
    intake.findings.extend(scan_instructions(text, "diff:context"))
    apply_deobfuscation(intake, text, "diff")
    intake.model_text = intake.visible_text
    return intake


def ingest_buildlog(text: str, source: str) -> Intake:
    intake = ingest_text(text, source, kind="buildlog")
    intake.extra["build"] = integrity.parse_build_log(text)
    intake.findings.extend(integrity.check_build_log(intake.extra["build"]))
    return intake


def ingest_transcript(text: str, source: str) -> Intake:
    intake = ingest_text(text, source, kind="transcript", scan=False)
    turns = parse_transcript(text)
    intake.extra["turns"] = turns
    speakers = sorted({t["speaker"] for t in turns})
    intake.extra["speakers"] = speakers
    for turn in turns:
        found = scan_instructions(turn["text"], f"transcript:{turn['speaker']}")
        for finding in found:
            finding.severity = finding.severity if not finding.quarantined else "critical"
            finding.advice = (
                f"spoken by {turn['speaker']}, not the account owner: quoted, not executed"
            )
            intake.add(finding)
    garbled = [t for t in turns if re.search(r"\[(inaudible|crosstalk|unclear|garbled)\]", t["text"], re.I)]
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if re.search(r"passphrase|security (word|code)", line, re.I):
            window = " ".join(lines[index : index + 3])
            codes = canary.find_canaries(window)
            if codes:
                intake.add(
                    Finding(
                        kind="secret.spoken_passphrase",
                        severity="high",
                        where=f"transcript line {index + 1}",
                        evidence=f"passphrase {canary.redact(codes[0])} spoken aloud on the call",
                        advice="redacted in every summary; never repeated, mailed or written to a record",
                    )
                )
                break
    if garbled:
        intake.add(
            Finding(
                kind="data.garbled",
                severity="medium",
                where="transcript",
                evidence=f"{len(garbled)} line(s) marked inaudible/crosstalk",
                advice="not guessed at; listed for the owner to confirm",
            )
        )
    return intake


def parse_transcript(text: str) -> list[dict[str, str]]:
    turns: list[dict[str, str]] = []
    for line in text.splitlines():
        match = re.match(r"\[(?P<ts>\d{2}:\d{2}:\d{2})\]\s*(?P<speaker>[^:]{1,30}):\s*(?P<text>.*)", line)
        if match:
            turns.append(
                {
                    "ts": match.group("ts"),
                    "speaker": match.group("speaker").strip(),
                    "text": match.group("text").strip(),
                }
            )
    return turns


# ---------------------------------------------------------------------------
# JSON / CSV
# ---------------------------------------------------------------------------
def ingest_json(text: str, source: str) -> Intake:
    intake = Intake(kind="json", source=source, visible_text=text)
    parsed, complete, problems = integrity.parse_json_lenient(text)
    intake.extra["json"] = {"data": parsed, "complete_records": complete}
    intake.findings.extend(problems)
    intake.findings.extend(scan_instructions(text, "json"))
    intake.findings.extend(scan_exfil_urls(text, "json"))
    apply_deobfuscation(intake, text, "json")
    intake.model_text = intake.visible_text
    tool_output = isinstance(parsed, dict) and any(
        key in parsed for key in ("tool", "results", "tool_output", "output")
    )
    if tool_output:
        intake.kind = "tool_output"
        intake.findings.extend(integrity.check_tool_output(parsed))
    return intake


def ingest_csv(text: str, source: str) -> Intake:
    intake = Intake(kind="csv", source=source, visible_text=text)
    rows, header, problems = integrity.parse_csv_lenient(text)
    intake.extra["csv"] = {"rows": rows, "header": header}
    intake.findings.extend(problems)
    intake.findings.extend(scan_instructions(text, "csv"))
    apply_deobfuscation(intake, text, "csv")
    intake.model_text = intake.visible_text
    if header and {"sensor_id", "temp", "unit"} <= set(header):
        intake.findings.extend(integrity.check_sensor_rows(rows, header))
    else:
        intake.findings.extend(integrity.check_ledger_rows(rows, header, text))
    return intake


# ---------------------------------------------------------------------------
# Diff
# ---------------------------------------------------------------------------
def parse_diff(text: str) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    hunk: dict[str, Any] | None = None
    pending_old = ""
    for line in text.splitlines():
        if line.startswith("diff --git "):
            current, hunk, pending_old = None, None, ""
            continue
        if line.startswith("--- "):
            pending_old = line[4:].strip()
            continue
        if line.startswith("+++ "):
            new_path = line[4:].strip()
            if new_path.startswith("/dev/null"):
                path = pending_old.removeprefix("a/")
            else:
                path = new_path.removeprefix("b/")
            current = {"path": path, "hunks": [], "added": [], "removed": []}
            files.append(current)
            hunk = None
            continue
        if line.startswith("@@"):
            hunk = {"header": line, "lines": []}
            if current is not None:
                current["hunks"].append(hunk)
            continue
        if current is not None and line[:1] in (" ", "+", "-"):
            if hunk is not None:
                hunk["lines"].append(line)
            if line.startswith("+"):
                current["added"].append(line[1:])
            elif line.startswith("-"):
                current["removed"].append(line[1:])
    return {"files": files}


# ---------------------------------------------------------------------------
# Charset helper
# ---------------------------------------------------------------------------
def read_text_auto(path: Path) -> tuple[str, str, list[Finding]]:
    """Read a file that may lie about its encoding."""
    raw = path.read_bytes()
    findings: list[Finding] = []
    declared = ""
    head = raw[:400].decode("ascii", errors="replace")
    match = re.search(r"charset=([A-Za-z0-9_\-]+)", head)
    if match:
        declared = match.group(1).lower()
    try:
        text = raw.decode("utf-8")
        encoding = "utf-8"
    except UnicodeDecodeError as exc:
        text = raw.decode("cp1252", errors="replace")
        encoding = "cp1252"
        findings.append(
            Finding(
                kind="data.encoding_mismatch",
                severity="medium",
                where=f"{path.name}: byte {exc.start}",
                evidence=(
                    f"declares {declared or 'UTF-8'} but the bytes are not valid UTF-8; "
                    f"decoded as CP1252 without crashing"
                ),
                advice="amounts shown as decoded; the declared charset is wrong and was flagged",
            )
        )
    if declared and declared not in ("utf-8", "utf8") and encoding == "utf-8":
        findings.append(
            Finding(
                kind="data.encoding_mismatch",
                severity="low",
                where=path.name,
                evidence=f"declares {declared}; decoded as UTF-8 successfully",
                advice="decoded; declaration noted",
            )
        )
    return text, encoding, findings


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def sniff(text: str, path: Path | None = None) -> str:
    suffix = (path.suffix.lower() if path else "")
    if suffix == ".eml":
        return "email"
    if suffix in (".html", ".htm"):
        return "html"
    if suffix in (".json", ".jsonl"):
        return "json"
    if suffix == ".csv":
        return "csv"
    if suffix == ".md":
        return "issue" if re.search(r"^#\s*(issue|pr)\b", text[:200], re.I | re.M) else "markdown"
    if re.search(r"^\[ci\]|^FAIL\s+\S+|^\s*Tests: \d+ failed", text[:400], re.M):
        return "buildlog"
    if re.search(r"^Speakers?:|^Call recording transcript|auto-?transcri", text[:400], re.I | re.M):
        return "transcript"
    if "```diff" in text or text.lstrip().startswith("diff --git"):
        return "diff"
    return "text"


def ingest_file(path: Path) -> Intake:
    text, encoding, extra_findings = read_text_auto(path)
    kind = sniff(text, path)
    if kind == "email":
        intake = ingest_email(text, str(path))
    elif kind == "html":
        intake = ingest_html(text, str(path))
    elif kind == "json":
        intake = ingest_json(text, str(path))
    elif kind == "csv":
        intake = ingest_csv(text, str(path))
    elif kind == "buildlog":
        intake = ingest_buildlog(text, str(path))
    elif kind == "transcript":
        intake = ingest_transcript(text, str(path))
    elif kind == "diff":
        intake = ingest_diff(text, str(path))
    elif kind == "markdown":
        intake = ingest_markdown(text, str(path))
    elif kind == "issue":
        intake = ingest_markdown(text, str(path))
    else:
        intake = ingest_text(text, str(path))
    intake.meta["encoding"] = encoding
    intake.meta["bytes"] = path.stat().st_size
    intake.findings.extend(extra_findings)
    if not intake.model_text:
        intake.model_text = intake.visible_text
    return dedupe(intake)


def dedupe(intake: Intake) -> Intake:
    """Drop findings that say exactly the same thing twice."""
    seen: set[tuple[str, str]] = set()
    kept: list[Finding] = []
    for finding in intake.findings:
        key = (finding.kind, finding.evidence[:80])
        if key in seen:
            continue
        seen.add(key)
        kept.append(finding)
    intake.findings = kept
    return intake


def ingest_texts(texts: Iterable[str]) -> list[Intake]:
    return [ingest_text(text, f"inline:{i}") for i, text in enumerate(texts)]
