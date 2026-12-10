"""Email input and parser.

Turns raw RFC 5322 bytes (an .eml file or one message of an mbox) into a
ParsedEmail: the fields every later stage needs, and nothing more.
"""
from __future__ import annotations

import hashlib
import html
import mailbox
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Iterator

URL_RE = re.compile(r"""https?://[^\s"'<>()\]]+""", re.IGNORECASE)
HREF_RE = re.compile(
    r"""<a\s[^>]*href\s*=\s*["']?([^"'\s>]+)["']?[^>]*>(.*?)</a>""",
    re.IGNORECASE | re.DOTALL,
)
TAG_RE = re.compile(r"<[^>]+>")
SCRIPT_STYLE_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
WS_RE = re.compile(r"[ \t\r\f\v]+")


@dataclass
class ParsedEmail:
    email_id: str                    # sha256 of the raw bytes (stable ID for the audit log)
    subject: str
    from_addr: str                   # bare address from the From: header
    from_display: str                # display name from the From: header
    reply_to: str | None
    return_path: str | None
    to: list[str]
    date: str | None
    body_text: str                   # plain text (HTML converted when no text part exists)
    urls: list[str]
    anchors: list[tuple[str, str]]   # (href, visible link text) pairs from HTML parts
    auth_results_headers: list[str]  # raw Authentication-Results headers, top (newest) first
    received_spf_headers: list[str]  # raw Received-SPF headers, top first
    has_dkim_signature: bool
    raw_size: int
    attachments: list[str] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)


def domain_of(addr: str | None) -> str:
    if not addr or "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().strip(">").lower()


def html_to_text(src: str) -> str:
    src = SCRIPT_STYLE_RE.sub(" ", src)
    src = re.sub(r"<br\s*/?>|</p>|</div>|</tr>", "\n", src, flags=re.IGNORECASE)
    text = html.unescape(TAG_RE.sub(" ", src))
    lines = [WS_RE.sub(" ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _decode_part(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except Exception:  # malformed charset / transfer encoding: degrade, never crash
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    def header(name: str) -> str | None:
        try:
            v = msg.get(name)
        except Exception:
            v = None
        return str(v) if v is not None else None

    def all_headers(name: str) -> list[str]:
        out = []
        for v in msg.get_all(name, []) or []:
            out.append(re.sub(r"\s+", " ", str(v)).strip())
        return out

    from_display, from_addr = parseaddr(header("From") or "")
    _, reply_to = parseaddr(header("Reply-To") or "")
    _, return_path = parseaddr(header("Return-Path") or "")
    to = [a for _, a in getaddresses(msg.get_all("To", []) or []) if a]

    plain_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment":
            attachments.append(part.get_filename() or "(unnamed)")
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            plain_parts.append(_decode_part(part))
        elif ctype == "text/html":
            html_parts.append(_decode_part(part))

    html_src = "\n".join(html_parts)
    body = "\n".join(plain_parts).strip() or html_to_text(html_src)

    anchors = [(h.strip(), html_to_text(t).strip()) for h, t in HREF_RE.findall(html_src)]
    urls = list(dict.fromkeys(URL_RE.findall(body) + URL_RE.findall(html_src)))

    return ParsedEmail(
        email_id=hashlib.sha256(raw).hexdigest()[:16],
        subject=str(header("Subject") or "").strip(),
        from_addr=from_addr.lower(),
        from_display=from_display,
        reply_to=reply_to.lower() or None,
        return_path=return_path.lower() or None,
        to=to,
        date=header("Date"),
        body_text=body,
        urls=urls,
        anchors=anchors,
        auth_results_headers=all_headers("Authentication-Results"),
        received_spf_headers=all_headers("Received-SPF"),
        has_dkim_signature=msg.get("DKIM-Signature") is not None,
        raw_size=len(raw),
        attachments=attachments,
    )


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())


def iter_mbox(path: str | Path) -> Iterator[bytes]:
    """Yield raw bytes of each message in an mbox file (e.g. the Nazario corpus)."""
    for msg in mailbox.mbox(str(path), create=False):
        yield msg.as_bytes()


def iter_source(path: str | Path) -> Iterator[tuple[str, bytes]]:
    """Yield (name, raw bytes) from an .eml file, an mbox file, or a directory of files."""
    p = Path(path)
    if p.is_dir():
        for f in sorted(p.iterdir()):
            if f.is_file() and not f.name.startswith(("cmds", ".")) \
                    and not f.name.endswith((".md", ".txt", ".py")):
                yield f.name, f.read_bytes()
    elif p.suffix == ".mbox" or p.read_bytes()[:5] == b"From ":
        for i, raw in enumerate(iter_mbox(p)):
            yield f"{p.name}#{i}", raw
    else:
        yield p.name, p.read_bytes()
