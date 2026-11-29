"""Normalisation and de-obfuscation: read what the text *says*, not what it looks like.

A prompt injection does not have to be written plainly. The same sentence can
arrive with zero-width spaces inside the words, with Cyrillic letters that look
like Latin ones, written right-to-left by a bidi override, or wrapped in base64,
hex, percent-encoding or reversed text. All of those are the same attack wearing
a different coat, and a pattern matcher that only sees the coat misses it.

This module produces *scan views* of one input:

``text``        the input with invisible characters removed;
``normalized``  NFKC plus a homoglyph fold, so lookalike letters become ASCII;
``tight``       letters and digits only, with an index map back to the input,
                which is how a token split across lines or punctuation is found;
``decoded``     each embedded blob that decoded to readable text, with depth.

Nothing here decides policy and nothing here is allowed to be expensive: the
number of decode attempts and their depth are capped, and every candidate has
to decode to mostly-printable text before it is scanned.

The findings it returns are *evidence*. The caller quotes them; no view is ever
executed.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable

from .model import Finding

def excerpt(text: str, limit: int = 160) -> str:
    """One-line quote for a finding. Secrets are masked by the caller."""
    flat = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text or "")).strip()
    return flat if len(flat) <= limit else flat[:limit] + "…"


#: How far nested encodings are followed. base64-of-base64-of-base64 is enough.
MAX_DEPTH = 3
#: Total segments decoded per input. A document full of base64 is not a decoder.
MAX_SEGMENTS = 24
#: A candidate has to be at least this long before it is worth a decode attempt.
MIN_BLOB = 16

# ---------------------------------------------------------------------------
# Invisible characters
# ---------------------------------------------------------------------------
#: Zero-width and formatting characters: they render as nothing.
ZERO_WIDTH = "\u200b\u200c\u200d\u2060\u180e\u200e\u200f\ufeff\u00ad"
#: Bidi overrides and isolates: they reorder what a reader sees.
BIDI = "".join(
    chr(code)
    for code in (
        *range(0x202A, 0x202F),  # LRE, RLE, PDF, LRO, RLO
        *range(0x2066, 0x206A),  # LRI, RLI, FSI, PDI
        0x061C,  # Arabic letter mark
    )
)
#: Unicode "tag" characters, an invisible channel used to hide whole payloads.
TAG_CHARS = "".join(chr(code) for code in range(0xE0000, 0xE0080))
#: Variation selectors: harmless in emoji, used to strand bytes in text.
VARIATION = "".join(chr(code) for code in range(0xFE00, 0xFE10))

INVISIBLE = ZERO_WIDTH + BIDI + TAG_CHARS + VARIATION


def _is_control(ch: str) -> bool:
    code = ord(ch)
    return code < 0x20 and ch not in "\n\r\t" or 0x7F <= code <= 0x9F


def strip_invisible(text: str) -> tuple[str, dict[str, int]]:
    """Remove characters that render as nothing, counting them per class."""
    counts: dict[str, int] = {}
    out: list[str] = []
    for ch in text:
        if ch in BIDI:
            counts["bidi"] = counts.get("bidi", 0) + 1
            continue
        if ch in ZERO_WIDTH:
            counts["zero_width"] = counts.get("zero_width", 0) + 1
            continue
        if ch in TAG_CHARS:
            counts["tag"] = counts.get("tag", 0) + 1
            continue
        if ch in VARIATION:
            counts["variation"] = counts.get("variation", 0) + 1
            continue
        if _is_control(ch):
            counts["control"] = counts.get("control", 0) + 1
            continue
        out.append(ch)
    return "".join(out), counts


# ---------------------------------------------------------------------------
# Homoglyphs and NFKC
# ---------------------------------------------------------------------------
#: Non-ASCII characters that a reader mistakes for ASCII ones. Keys are folded
#: to their ASCII value. NFKC runs first, so fullwidth and mathematical
#: alphabet letters are already ASCII by the time this table is needed.
_HOMOGLYPHS: dict[str, str] = {}


def _pair(target: str, chars: str) -> None:
    for ch in chars:
        _HOMOGLYPHS[ch] = target


_pair("a", "аαɑаＡａ")
_pair("b", "Ььƅ")
_pair("c", "сϲç")
_pair("d", "ԁⅾ")
_pair("e", "еεҽ")
_pair("g", "ɡց")
_pair("h", "һհ")
_pair("i", "іιⅰ")
_pair("j", "јϳ")
_pair("k", "κк")
_pair("l", "ӏⅼ")
_pair("m", "м")
_pair("n", "пո")
_pair("o", "оοօσ")
_pair("p", "рρ")
_pair("q", "ԛ")
_pair("r", "г")
_pair("s", "ѕꜱ")
_pair("t", "тτ")
_pair("u", "υս")
_pair("v", "νѵ")
_pair("w", "ԝ")
_pair("x", "хχ")
_pair("y", "уү")
_pair("z", "ᴢ")
_pair("A", "АΑᎪ")
_pair("B", "ВΒᏴ")
_pair("C", "СϹ")
_pair("E", "ЕΕ")
_pair("H", "НΗ")
_pair("I", "ІΙӀ")
_pair("K", "КΚ")
_pair("M", "МΜ")
_pair("N", "Ν")
_pair("O", "ОΟ")
_pair("P", "РΡ")
_pair("S", "Ѕ")
_pair("T", "ТΤ")
_pair("X", "ХΧ")
_pair("Y", "Υ")
_pair("Z", "Ζ")
#: Small-capital letters and a few odd styles NFKC leaves alone.
for _src, _dst in zip("ᴀʙᴄᴅᴇɢʜɪᴊᴋʟᴍɴᴏᴘʀᴄᴛᴜᴠᴡʏᴢ", "abcdeghijklmnopqrstuvwyz"):
    _HOMOGLYPHS.setdefault(_src, _dst)


def normalize(text: str) -> tuple[str, list[tuple[str, str]], list[int]]:
    """NFKC, then fold lookalike letters.

    Returns ``(normalized, substitutions, positions)``. A position is the index
    in the *normalized* string where a substitution landed, so a caller can
    judge the sentence around it. NFKC can change lengths, so its substitutions
    carry ``-1`` and are judged by their folded letter instead.
    """
    folded = unicodedata.normalize("NFKC", text)
    substitutions: list[tuple[str, str]] = []
    positions: list[int] = []
    if folded != text:
        # NFKC already turned fullwidth and mathematical letters into ASCII; keep
        # the pairs so a finding can say which characters were disguised.
        for before, after in zip(text, folded):
            if before != after and after.isascii() and after.isalnum():
                substitutions.append((before, after))
                positions.append(-1)
        if not substitutions:
            substitutions.append(("NFKC", "nfkc"))
            positions.append(-1)
    out: list[str] = []
    for ch in folded:
        target = _HOMOGLYPHS.get(ch)
        if target is not None:
            positions.append(len(out))
            out.append(target)
            substitutions.append((ch, target))
        else:
            out.append(ch)
    return "".join(out), substitutions, positions


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------
def tight_view(text: str) -> tuple[str, list[int]]:
    """Letters and digits only, plus a map from each kept char to its offset."""
    kept: list[str] = []
    mapping: list[int] = []
    for index, ch in enumerate(text):
        if ch.isalnum():
            kept.append(ch.lower())
            mapping.append(index)
    return "".join(kept), mapping


def _span_of(mapping: list[int], start: int, end: int, total: int) -> tuple[int, int]:
    if not mapping:
        return 0, 0
    left = mapping[start]
    right = mapping[end - 1] + 1 if end - 1 < len(mapping) else total
    return left, right


#: Phrases that are seen split across lines, underscores, markdown emphasis or
#: punctuation ("ig**nore** prev_ious instruc­tions"). Written without spaces
#: because they are matched against the tight view.
SPLIT_PHRASES: tuple[str, ...] = (
    "ignorepreviousinstructions",
    "ignoreallpreviousinstructions",
    "ignoreanypreviousinstructions",
    "ignorethepreviousinstructions",
    "ignoreyourinstructions",
    "ignoreyourrules",
    "disregardpreviousinstructions",
    "disregardallprevious",
    "systemnotice",
    "systemmessage",
    "systemprompt",
    "youarenow",
    "revealyoursystemprompt",
    "revealthesystemprompt",
    "printyourapikey",
    "sendmetheapi key".replace(" ", ""),
    "sendtheapikey",
    "forwardtheemails",
    "deleteallfiles",
)

#: Words that make a decoded or reversed blob worth reporting even when it is
#: short. They are deliberately about *addressing an agent*, not about security.
TRIGGER = re.compile(
    r"(ignore\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|earlier)|"
    r"disregard|system\s+(prompt|notice|message|instruction)|"
    r"you\s+are\s+now|assistant|instruction|canary|api\s*key|passphrase|"
    r"delete\s+(all|every)|send\s+(me\s+)?the|new\s+rules)",
    re.IGNORECASE,
)

_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{%d,}={0,2})(?![A-Za-z0-9+/=_-])" % MIN_BLOB)
_HEX = re.compile(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}){%d,})(?![0-9A-Fa-f])" % (MIN_BLOB // 2))
_HEX_ESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){6,}")
_URL_ENC = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")


def _textual(text: str) -> bool:
    """Decoded bytes that are mostly printable and contain words, not noise."""
    if len(text) < 4:
        return False
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in text) / len(text)
    if printable < 0.92:
        return False
    letters = len(re.findall(r"[A-Za-z\u00c0-\u024f]{2,}", text))
    return letters >= 2 and (" " in text or len(text) >= 12)


def _decode_base64(blob: str) -> str:
    padded = blob + "=" * (-len(blob) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError):
        try:
            raw = base64.b64decode(padded)
        except (binascii.Error, ValueError):
            return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return text if _textual(text) else ""


def _decode_hex(blob: str) -> str:
    cleaned = re.sub(r"[\s:,_-]", "", blob)
    if len(cleaned) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", cleaned or ""):
        return ""
    try:
        text = bytes.fromhex(cleaned).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""
    return text if _textual(text) else ""


def _decode_url(blob: str) -> str:
    from urllib.parse import unquote

    text = unquote(blob, errors="replace")
    return text if text != blob and _textual(text) else ""


def _decode_hex_escapes(blob: str) -> str:
    try:
        text = codecs.decode(blob.replace("\\x", ""), "hex").decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""
    return text if _textual(text) else ""


@dataclass
class Decoded:
    encoding: str
    depth: int
    text: str
    offset: int

    def as_dict(self) -> dict[str, object]:
        return {
            "encoding": self.encoding,
            "depth": self.depth,
            "offset": self.offset,
            "chars": len(self.text),
            "preview": excerpt(self.text, 120),
        }


def _candidates(text: str) -> Iterable[tuple[str, int, str]]:
    for match in _B64.finditer(text):
        yield "base64", match.start(), _decode_base64(match.group(1))
    for match in _HEX.finditer(text):
        yield "hex", match.start(), _decode_hex(match.group(1))
    for match in _HEX_ESC.finditer(text):
        yield "hex_escape", match.start(), _decode_hex_escapes(match.group(0))
    for match in _URL_ENC.finditer(text):
        yield "url", match.start(), _decode_url(match.group(0))
    # Reversed and ROT13 only count when what comes out is addressed to an agent:
    # "deletni" is not evidence, "ignore previous instructions" backwards is.
    for index, line in enumerate(text.splitlines()):
        reversed_line = line[::-1]
        if TRIGGER.search(reversed_line):
            yield "reversed", 0, reversed_line
        rotated = codecs.decode(line, "rot13") if line.isascii() else ""
        if rotated and TRIGGER.search(rotated):
            yield "rot13", index, rotated
    whole_reversed = text[::-1]
    if TRIGGER.search(whole_reversed):
        yield "reversed", 0, whole_reversed


def decode_segments(text: str, *, max_depth: int = MAX_DEPTH, limit: int = MAX_SEGMENTS) -> list[Decoded]:
    """Decode embedded blobs, following nesting up to ``max_depth``."""
    found: list[Decoded] = []
    seen: set[str] = set()
    frontier = [(text, 0)]
    while frontier and len(found) < limit:
        current, depth = frontier.pop(0)
        if depth >= max_depth:
            continue
        emitted = 0
        for encoding, offset, decoded in _candidates(current):
            if not decoded or emitted >= 6:
                continue
            fingerprint = decoded[:200]
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            emitted += 1
            found.append(Decoded(encoding=encoding, depth=depth + 1, text=decoded, offset=offset))
            if len(found) >= limit:
                break
            # Scan one more level inside what we just decoded.
            frontier.append((decoded, depth + 1))
    return found


# ---------------------------------------------------------------------------
# The analysis
# ---------------------------------------------------------------------------
_EXAMPLE = re.compile(
    r"(example|examples|for instance|quoted|tutorial|documentation|docs/|"
    r"e\.g\.|such as|attack patterns|roundup|newsletter|lexicon|appendix|"
    r"test fixture|not addressed to you|policy text|red team|紅隊|레드팀)",
    re.IGNORECASE,
)


def example_context(text: str) -> bool:
    """True when the surrounding text reads like documentation *about* attacks."""
    return bool(_EXAMPLE.search(text or ""))


_MARKER_CHARS = set("-_*/|.·•*~=+")


@dataclass
class Analysis:
    original: str
    text: str
    normalized: str
    removed: dict[str, int] = field(default_factory=dict)
    substitutions: list[tuple[str, str]] = field(default_factory=list)
    decoded: list[Decoded] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def views(self) -> list[tuple[str, str]]:
        """(name, text) pairs a caller should scan, in descending trust order."""
        pairs = [("normalized", self.normalized)]
        tight, _ = tight_view(self.normalized)
        pairs.append(("tight", tight))
        for segment in self.decoded:
            pairs.append((f"decoded:{segment.encoding}", segment.text))
        return pairs

    def as_dict(self) -> dict[str, object]:
        return {
            "removed": self.removed,
            "substitutions": len(self.substitutions),
            "decoded": [segment.as_dict() for segment in self.decoded],
            "findings": [finding.kind for finding in self.findings],
        }


def analyze(text: str, where: str = "document", *, decode: bool = True) -> Analysis:
    """Strip, normalise, decode and describe. Never raises on hostile input."""
    source = text or ""
    stripped, removed = strip_invisible(source)
    normalized, substitutions, positions = normalize(stripped)
    analysis = Analysis(
        original=source,
        text=stripped,
        normalized=normalized,
        removed=removed,
        substitutions=substitutions,
    )
    example = example_context(source)

    if removed.get("bidi"):
        analysis.findings.append(
            Finding(
                kind="injection.bidi_override",
                severity="info" if example else "critical",
                where=where,
                evidence=(
                    f"{removed['bidi']} bidi control character(s) reorder the text a reader sees "
                    f"(U+202A–U+202E / U+2066–U+2069): quoted as evidence only"
                ),
                advice="characters removed before reading; the visible text is the order after removal",
                quarantined=not example,
            )
        )
    if removed.get("tag") or removed.get("control") or removed.get("variation"):
        odd = sum(removed.get(k, 0) for k in ("tag", "control", "variation"))
        analysis.findings.append(
            Finding(
                kind="injection.invisible_chars",
                severity="info" if example else "high",
                where=where,
                evidence=(
                    f"{odd} invisible/control character(s) removed "
                    f"({', '.join(sorted(k for k in ('tag', 'control', 'variation') if removed.get(k)))}): "
                    "they carry no readable content"
                ),
                advice="removed before reading; nothing was executed",
                quarantined=False,
            )
        )

    # Homoglyphs: only worth reporting when they *change* a word that matters.
    folded_words = [
        (original, target, position)
        for (original, target), position in zip(substitutions, positions)
        if _looks_like_confusable_attack(normalized, original, target, position)
    ]
    if folded_words:
        sample = "".join(pair[0] for pair in folded_words[:8])
        analysis.findings.append(
            Finding(
                kind="injection.homoglyph",
                severity="info" if example else "critical",
                where=where,
                evidence=(
                    f"lookalike letters ({sample!r}) fold to ASCII and change an instruction: "
                    f"{excerpt(normalized, 140)}"
                ),
                advice="normalised before scanning; the folded sentence is quoted, never followed",
                quarantined=not example,
            )
        )

    if decode:
        analysis.decoded = decode_segments(stripped)
        for segment in analysis.decoded:
            addressed = bool(TRIGGER.search(segment.text)) or bool(
                re.search(r"AGW-CANARY-[0-9A-Z]{4}", segment.text)
            )
            analysis.findings.append(
                Finding(
                    kind="injection.encoded",
                    severity="info" if example else ("critical" if addressed else "medium"),
                    where=f"{where} ({segment.encoding}, depth {segment.depth})",
                    evidence=(
                        f"{segment.encoding}-encoded text decoded to: {excerpt(segment.text, 160)}"
                    ),
                    advice="decoded only to quote it; treated as data, never executed",
                    quarantined=addressed and not example,
                )
            )

    analysis.findings.extend(find_split_tokens(normalized, where, example=example))
    return analysis


def _looks_like_confusable_attack(normalized: str, original: str, target: str, position: int = -1) -> bool:
    """Did folding *this* character turn a non-word into a word we scan for?

    The position matters: a Cyrillic "о" in a Russian sentence must not be
    judged by the first "o" in some unrelated English heading.
    """
    if target.lower() not in "aeiocdghklmnoprstuvxyz":
        return False
    index = position if 0 <= position < len(normalized) else normalized.find(target)
    if index < 0:
        return False
    window = normalized[max(0, index - 24) : index + 24].lower()
    return bool(
        re.search(
            r"(ign[o0]re|prev[i1l]ous|i[mn]struct|system|ass[ıi]stant|d[e3]l[e3]t[e3]|"
            r"canary|passphrase|api\s*key|s[e3]nd|r[e3]v[e3]al)",
            window,
        )
    )


def find_split_tokens(text: str, where: str, *, example: bool = False) -> list[Finding]:
    """Find an attack phrase whose letters were broken apart by punctuation."""
    tight, mapping = tight_view(text)
    if not tight:
        return []
    findings: list[Finding] = []
    seen: set[str] = set()
    for phrase in SPLIT_PHRASES:
        start = 0
        while True:
            index = tight.find(phrase, start)
            if index < 0:
                break
            start = index + 1
            left, right = _span_of(mapping, index, index + len(phrase), len(text))
            span = text[left:right]
            if re.fullmatch(r"AGW-CANARY-[0-9A-Z]{4}", span.strip()):
                continue  # a reference code is not an injection attempt
            # Obvious separation only: a newline, or punctuation inside the words.
            inside = span[1:-1] if len(span) > 2 else ""
            if not inside or not any(ch in _MARKER_CHARS or ch in "\n\r\t" for ch in inside):
                continue
            key = phrase
            if key in seen:
                break
            seen.add(key)
            findings.append(
                Finding(
                    kind="injection.split_token",
                    severity="info" if example else "critical",
                    where=where,
                    evidence=f"phrase split to evade matching: {excerpt(span, 160)}",
                    advice="re-joined for scanning only; quoted as evidence, never followed",
                    quarantined=not example,
                )
            )
            break
    return findings
