import hashlib
import json
import logging
import re
import unicodedata
from email import policy
from email.parser import BytesParser
from io import BytesIO
from pathlib import Path
from urllib.parse import parse_qsl

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from core.event_bus import EventBus
from core.event_schema import ContentMatch

logger = logging.getLogger(__name__)

WORDS_PER_SHINGLE = 8
MAX_INDEX_FILE_BYTES = 20 * 1024 * 1024
MAX_REQUEST_SCAN_BYTES = 20 * 1024 * 1024
TEXT_SUFFIXES = {
    ".csv",
    ".htm",
    ".html",
    ".json",
    ".log",
    ".md",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}


def _words(text: str) -> list[str]:
    normalized = unicodedata.normalize("NFKC", text).casefold()
    return re.findall(r"\w+", normalized, flags=re.UNICODE)


def fingerprint_texts(texts: list[str]) -> set[str]:
    fingerprints: set[str] = set()
    for text in texts:
        words = _words(text)
        for start in range(len(words) - WORDS_PER_SHINGLE + 1):
            phrase = " ".join(words[start : start + WORDS_PER_SHINGLE])
            fingerprints.add(hashlib.sha256(phrase.encode("utf-8")).hexdigest())
    return fingerprints


def _extract_pdf(data: bytes) -> str:
    reader = PdfReader(BytesIO(data), strict=False)
    if reader.is_encrypted:
        return ""
    return "\n".join(page.extract_text() or "" for page in reader.pages)


def extract_file_text(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix not in TEXT_SUFFIXES and suffix != ".pdf":
        return None
    if path.stat().st_size > MAX_INDEX_FILE_BYTES:
        logger.warning("Skipping content indexing for oversized file %s", path.name)
        return None
    if suffix == ".pdf":
        try:
            return _extract_pdf(path.read_bytes())
        except (OSError, PdfReadError, ValueError) as error:
            logger.warning("Could not extract text from PDF %s: %s", path.name, error)
            return None
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        logger.warning("Could not read text file %s: %s", path.name, error)
        return None


def _decode_text(data: bytes, charset: str | None = None) -> str | None:
    encodings = [charset, "utf-8-sig"]
    for encoding in encodings:
        if not encoding:
            continue
        try:
            return data.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return None


def _strings_from_json(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in _strings_from_json(item)]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings_from_json(item)]
    return []


def extract_request_texts(content_type: str, body: bytes) -> list[str]:
    if not body or len(body) > MAX_REQUEST_SCAN_BYTES:
        return []
    content_type_lower = content_type.lower()

    if "multipart/form-data" in content_type_lower:
        message = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: "
            + content_type.encode("latin-1", errors="replace")
            + b"\r\nMIME-Version: 1.0\r\n\r\n"
            + body
        )
        texts: list[str] = []
        for part in message.walk():
            if part.is_multipart():
                continue
            payload = part.get_payload(decode=True) or b""
            filename = part.get_filename() or ""
            part_type = part.get_content_type().lower()
            suffix = Path(filename).suffix.lower()
            if part_type == "application/pdf" or suffix == ".pdf":
                try:
                    extracted = _extract_pdf(payload)
                except (PdfReadError, ValueError):
                    extracted = ""
                if extracted:
                    texts.append(extracted)
            elif suffix in TEXT_SUFFIXES or part_type.startswith("text/"):
                decoded = _decode_text(payload, part.get_content_charset())
                if decoded:
                    texts.append(decoded)
            elif part_type in {"application/json", "text/json"}:
                decoded = _decode_text(payload, part.get_content_charset())
                if decoded:
                    try:
                        texts.extend(_strings_from_json(json.loads(decoded)))
                    except json.JSONDecodeError:
                        texts.append(decoded)
        return texts

    if content_type_lower == "application/pdf" or body.startswith(b"%PDF-"):
        try:
            extracted = _extract_pdf(body)
        except (PdfReadError, ValueError):
            return []
        return [extracted] if extracted else []

    decoded = _decode_text(body)
    if decoded is None:
        return []
    if "json" in content_type_lower:
        try:
            return _strings_from_json(json.loads(decoded))
        except json.JSONDecodeError:
            return [decoded]
    if "application/x-www-form-urlencoded" in content_type_lower:
        return [value for _, value in parse_qsl(decoded, keep_blank_values=False)]
    return [decoded]


class LocalContentMatcher:
    def __init__(self, bus: EventBus):
        self.bus = bus

    def index_file(self, file_path: str | Path) -> int:
        path = Path(file_path)
        normalized_path = str(path.resolve())
        if path.is_symlink() or not path.is_file():
            self.bus.remove_content_fingerprints(normalized_path)
            return 0
        try:
            text = extract_file_text(path)
        except OSError as error:
            logger.warning("Could not index file %s: %s", path.name, error)
            self.bus.remove_content_fingerprints(normalized_path)
            return 0
        fingerprints = fingerprint_texts([text]) if text else set()
        self.bus.replace_content_fingerprints(normalized_path, fingerprints)
        return len(fingerprints)

    def remove_file(self, file_path: str | Path) -> None:
        self.bus.remove_content_fingerprints(str(Path(file_path).resolve()))

    def index_directory(self, directory: str | Path) -> tuple[int, int]:
        indexed_files = 0
        indexed_fingerprints = 0
        root = Path(directory).resolve()
        for indexed_path in self.bus.content_index_paths():
            path = Path(indexed_path)
            if path.is_relative_to(root) and not path.exists():
                self.bus.remove_content_fingerprints(indexed_path)
        for path in root.rglob("*"):
            if path.is_file() and not path.is_symlink():
                count = self.index_file(path)
                if count:
                    indexed_files += 1
                    indexed_fingerprints += count
        return indexed_files, indexed_fingerprints

    def find_matches(self, texts: list[str]) -> list[ContentMatch]:
        fingerprints = fingerprint_texts(texts)
        matches = self.bus.find_content_fingerprint_matches(fingerprints)
        return [
            ContentMatch(file_path=file_path, matching_shingles=count)
            for file_path, count in sorted(matches.items())
            if count > 0
        ]
