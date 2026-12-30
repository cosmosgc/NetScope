import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MASK = "[REDACTED]"
SENSITIVE = re.compile(
    r"password|passwd|senha|secret|token|authorization|cookie|api[-_]?key|"
    r"credential|session[-_]?id|csrf|login|username|email",
    re.IGNORECASE,
)
ASSIGNMENT = re.compile(
    r"""(?ix)(["']?[\w-]*(?:password|passwd|senha|secret|token|authorization|cookie|api[-_]?key|credential|login|username|email)[\w-]*["']?\s*[:=]\s*)"""
    r"""("[^"]*"|'[^']*'|[^\s&;,<>]+)"""
)


def redact_value(value: object) -> object:
    if isinstance(value, dict):
        return {
            key: MASK if SENSITIVE.search(str(key)) else redact_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_text(text: str) -> str:
    text = re.sub(
        r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie)\s*:)[^\r\n]*",
        lambda m: m[1] + " " + MASK,
        text,
    )
    text = re.sub(r"(?i)\bBearer\s+[a-z0-9._~+/\-=]+", "Bearer " + MASK, text)
    return ASSIGNMENT.sub(lambda m: m[1] + '"' + MASK + '"', text)


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = parts.netloc.rsplit("@", 1)[-1]
        query = urlencode(
            [
                (key, MASK if SENSITIVE.search(key) else redact_text(value))
                for key, value in parse_qsl(parts.query, keep_blank_values=True)
            ]
        )
        return urlunsplit((parts.scheme, host, redact_text(parts.path), query, ""))
    except ValueError:
        return "[URL inválida]"


def redact_body(body: bytes, mime: str) -> bytes:
    text = body.decode("utf-8", errors="replace")
    if mime == "application/json" or mime.endswith("+json"):
        try:
            return json.dumps(redact_value(json.loads(text)), ensure_ascii=False, indent=2).encode(
                "utf-8"
            )
        except (ValueError, RecursionError):
            pass
    if mime == "application/x-www-form-urlencoded":
        return urlencode(
            [
                (key, MASK if SENSITIVE.search(key) else redact_text(value))
                for key, value in parse_qsl(text, keep_blank_values=True)
            ]
        ).encode()
    return redact_text(text).encode("utf-8")
