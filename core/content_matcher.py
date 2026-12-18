import hashlib
import json
import logging
import re
import unicodedata
import zipfile
import zlib
from email import policy
from email.parser import BytesParser
from io import BytesIO
from pathlib import Path
from xml.etree import ElementTree
from urllib.parse import parse_qsl

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from core.event_bus import EventBus
from core.event_schema import ContentMatch

logger = logging.getLogger(__name__)

WORDS_PER_SHINGLE = 8
MAX_INDEX_FILE_BYTES = 20 * 1024 * 1024
MAX_REQUEST_SCAN_BYTES = 20 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 1000
MAX_ARCHIVE_DEPTH = 2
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
WORD_SUFFIXES = {".docx", ".docm"}
SPREADSHEET_SUFFIXES = {".xlsx", ".xlsm", ".xltx", ".xltm"}
PRESENTATION_SUFFIXES = {".pptx", ".pptm", ".ppsx", ".ppsm", ".potx", ".potm"}
OPEN_DOCUMENT_SUFFIXES = {".odt", ".ods", ".odp"}
ARCHIVE_SUFFIXES = (
    WORD_SUFFIXES
    | SPREADSHEET_SUFFIXES
    | PRESENTATION_SUFFIXES
    | OPEN_DOCUMENT_SUFFIXES
    | {".zip"}
)
CONTENT_TYPE_SUFFIXES = {
    "application/zip": ".zip",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.ms-word.document.macroenabled.12": ".docm",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.ms-excel.sheet.macroenabled.12": ".xlsm",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12": ".pptm",
    "application/vnd.oasis.opendocument.text": ".odt",
    "application/vnd.oasis.opendocument.spreadsheet": ".ods",
    "application/vnd.oasis.opendocument.presentation": ".odp",
}
ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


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


def _file_digest(path: Path) -> str | None:
    initial_stat = path.stat()
    if initial_stat.st_size > MAX_INDEX_FILE_BYTES:
        return None
    digest = hashlib.sha256()
    total_bytes = 0
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            total_bytes += len(chunk)
            if total_bytes > MAX_INDEX_FILE_BYTES:
                return None
            digest.update(chunk)
    final_stat = path.stat()
    if (
        initial_stat.st_size != final_stat.st_size
        or initial_stat.st_mtime_ns != final_stat.st_mtime_ns
    ):
        return None
    return digest.hexdigest()


def _extract_pdf(data: bytes) -> str:
    reader = PdfReader(BytesIO(data), strict=False)
    if reader.is_encrypted:
        return ""
    return "\n".join(page.extract_text() or "" for page in reader.pages)


def _archive_member_budget_read(
    archive: zipfile.ZipFile,
    member: zipfile.ZipInfo,
    budget: list[int],
) -> bytes | None:
    if member.flag_bits & 0x1 or member.file_size > budget[0]:
        return None
    with archive.open(member) as file:
        content = file.read(budget[0] + 1)
    if len(content) > budget[0]:
        return None
    budget[0] -= len(content)
    return content


def _xml_text(data: bytes) -> str:
    root = ElementTree.fromstring(data)
    return " ".join(part.strip() for part in root.itertext() if part.strip())


def _is_zip_data(data: bytes) -> bool:
    return data.startswith(ZIP_SIGNATURES)


def _office_xml_members(suffix: str, members: list[zipfile.ZipInfo]) -> list[zipfile.ZipInfo]:
    names = [member.filename for member in members]
    if suffix in WORD_SUFFIXES:
        selected = [
            name
            for name in names
            if name == "word/document.xml"
            or re.fullmatch(r"word/(header|footer)\d+\.xml", name)
            or name in {
                "word/footnotes.xml",
                "word/endnotes.xml",
                "word/comments.xml",
            }
        ]
    elif suffix in SPREADSHEET_SUFFIXES:
        selected = [
            name
            for name in names
            if name == "xl/sharedStrings.xml"
            or (
                name.startswith("xl/worksheets/")
                and name.endswith(".xml")
            )
        ]
    elif suffix in PRESENTATION_SUFFIXES:
        selected = [
            name
            for name in names
            if name.startswith(("ppt/slides/slide", "ppt/notesSlides/notesSlide"))
            and name.endswith(".xml")
        ]
    elif suffix in OPEN_DOCUMENT_SUFFIXES:
        selected = ["content.xml"] if "content.xml" in names else []
    else:
        return []
    selected_set = set(selected)
    return [member for member in members if member.filename in selected_set]


def _extract_archive_text(
    data: bytes,
    suffix: str,
    *,
    depth: int = 0,
    budget: list[int] | None = None,
) -> str:
    if depth > MAX_ARCHIVE_DEPTH:
        return ""
    if budget is None:
        budget = [MAX_INDEX_FILE_BYTES]
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            members = archive.infolist()
            if suffix == ".zip":
                member_names = {member.filename for member in members}
                if "word/document.xml" in member_names:
                    suffix = ".docx"
                elif "xl/workbook.xml" in member_names:
                    suffix = ".xlsx"
                elif "ppt/presentation.xml" in member_names:
                    suffix = ".pptx"
            if len(members) > MAX_ARCHIVE_MEMBERS:
                logger.warning("Skipping archive with too many entries")
                return ""
            if sum(member.file_size for member in members) > MAX_INDEX_FILE_BYTES:
                logger.warning("Skipping archive with excessive expanded size")
                return ""

            office_members = _office_xml_members(suffix, members)
            if office_members:
                text_parts = []
                for member in office_members:
                    content = _archive_member_budget_read(archive, member, budget)
                    if content is None:
                        continue
                    try:
                        text_parts.append(_xml_text(content))
                    except ElementTree.ParseError:
                        logger.warning("Skipping malformed XML in an Office document")
                return "\n".join(part for part in text_parts if part)

            if suffix in OPEN_DOCUMENT_SUFFIXES:
                return ""

            text_parts = []
            for member in members:
                if member.is_dir():
                    continue
                member_suffix = Path(member.filename).suffix.lower()
                if (
                    member_suffix not in TEXT_SUFFIXES
                    and member_suffix != ".pdf"
                    and member_suffix not in ARCHIVE_SUFFIXES
                ):
                    continue
                content = _archive_member_budget_read(archive, member, budget)
                if content is None:
                    continue
                if member_suffix in TEXT_SUFFIXES:
                    decoded = _decode_text(content)
                    if decoded:
                        text_parts.append(decoded)
                elif member_suffix == ".pdf":
                    try:
                        extracted = _extract_pdf(content)
                    except (PdfReadError, ValueError):
                        extracted = ""
                    if extracted:
                        text_parts.append(extracted)
                elif depth < MAX_ARCHIVE_DEPTH:
                    extracted = _extract_archive_text(
                        content,
                        member_suffix,
                        depth=depth + 1,
                        budget=budget,
                    )
                    if extracted:
                        text_parts.append(extracted)
            return "\n".join(text_parts)
    except (
        EOFError,
        OSError,
        RuntimeError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        NotImplementedError,
        zlib.error,
    ) as error:
        logger.warning("Could not extract archive text: %s", error)
        return ""


def extract_file_text(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix not in TEXT_SUFFIXES and suffix != ".pdf" and suffix not in ARCHIVE_SUFFIXES:
        if path.stat().st_size > MAX_INDEX_FILE_BYTES:
            return None
        try:
            with path.open("rb") as file:
                prefix = file.read(8)
        except OSError as error:
            logger.warning("Could not inspect file %s: %s", path.name, error)
            return None
        if prefix.startswith(b"%PDF-"):
            suffix = ".pdf"
        elif _is_zip_data(prefix):
            suffix = ".zip"
        else:
            return None
    if suffix not in TEXT_SUFFIXES and suffix != ".pdf" and suffix not in ARCHIVE_SUFFIXES:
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
    if suffix in ARCHIVE_SUFFIXES:
        return _extract_archive_text(path.read_bytes(), suffix)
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
        texts: list[str] = []
        for part in _multipart_parts(content_type, body):
            payload = part.get_payload(decode=True) or b""
            filename = part.get_filename() or ""
            part_type = part.get_content_type().lower()
            suffix = Path(filename).suffix.lower()
            suffix = suffix or CONTENT_TYPE_SUFFIXES.get(part_type, "")
            if part_type == "application/pdf" or suffix == ".pdf":
                try:
                    extracted = _extract_pdf(payload)
                except (PdfReadError, ValueError):
                    extracted = ""
                if extracted:
                    texts.append(extracted)
            elif suffix in ARCHIVE_SUFFIXES:
                extracted = _extract_archive_text(payload, suffix)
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

    content_type_base = content_type_lower.split(";", maxsplit=1)[0].strip()
    archive_suffix = CONTENT_TYPE_SUFFIXES.get(content_type_base)
    if archive_suffix or _is_zip_data(body):
        extracted = _extract_archive_text(body, archive_suffix or ".zip")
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


def _multipart_parts(content_type: str, body: bytes):
    message = BytesParser(policy=policy.default).parsebytes(
        b"Content-Type: "
        + content_type.encode("latin-1", errors="replace")
        + b"\r\nMIME-Version: 1.0\r\n\r\n"
        + body
    )
    return [part for part in message.walk() if not part.is_multipart()]


def extract_request_digests(content_type: str, body: bytes) -> set[str]:
    if not body or len(body) > MAX_REQUEST_SCAN_BYTES:
        return set()
    digests = {hashlib.sha256(body).hexdigest()}
    if "multipart/form-data" in content_type.lower():
        for part in _multipart_parts(content_type, body):
            if not part.get_filename():
                continue
            payload = part.get_payload(decode=True) or b""
            if len(payload) <= MAX_INDEX_FILE_BYTES:
                digests.add(hashlib.sha256(payload).hexdigest())
    return digests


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
            digest = _file_digest(path)
            text = extract_file_text(path)
        except OSError as error:
            logger.warning("Could not index file %s: %s", path.name, error)
            self.bus.remove_content_fingerprints(normalized_path)
            return 0
        fingerprints = fingerprint_texts([text]) if text else set()
        self.bus.replace_content_fingerprints(
            normalized_path, fingerprints, digest=digest
        )
        return len(fingerprints)

    def remove_file(self, file_path: str | Path) -> None:
        self.bus.remove_content_fingerprints(str(Path(file_path).resolve()))

    def find_duplicate_paths(
        self, file_path: str | Path, *, exclude_paths: set[str] | None = None
    ) -> tuple[list[str], str | None]:
        path = Path(file_path)
        try:
            digest = _file_digest(path)
            text = extract_file_text(path)
        except OSError as error:
            logger.warning("Could not check file for duplicates %s: %s", path.name, error)
            return [], None
        fingerprints = fingerprint_texts([text]) if text else set()
        matches = self.bus.find_duplicate_file_paths(
            digest=digest,
            fingerprints=fingerprints,
            exclude_paths=exclude_paths,
        )
        if not matches:
            return [], None
        exact = any(count == 0 for count in matches.values())
        text_match = any(count > 0 for count in matches.values())
        method = (
            "sha256+text_fingerprint"
            if exact and text_match
            else "sha256"
            if exact
            else "text_fingerprint"
        )
        return sorted(matches), method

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
                try:
                    tracked = path.stat().st_size <= MAX_INDEX_FILE_BYTES
                except OSError:
                    tracked = False
                if tracked:
                    indexed_files += 1
                    indexed_fingerprints += count
        return indexed_files, indexed_fingerprints

    def find_matches(
        self, texts: list[str], *, digests: set[str] | None = None
    ) -> list[ContentMatch]:
        fingerprints = fingerprint_texts(texts)
        matches: dict[tuple[str | None, str], ContentMatch] = {
            (None, file_path): ContentMatch(
                file_path=file_path,
                matching_shingles=0,
                match_method="sha256",
            )
            for file_path in self.bus.find_file_digest_matches(digests or set())
        }
        for endpoint_ip, file_path in self.bus.find_agent_digest_matches(
            digests or set()
        ):
            matches[(endpoint_ip, file_path)] = ContentMatch(
                file_path=file_path,
                matching_shingles=0,
                match_method="sha256",
                endpoint_ip=endpoint_ip,
            )
        text_matches = self.bus.find_content_fingerprint_matches(fingerprints)
        for file_path, count in text_matches.items():
            key = (None, file_path)
            if count > 0 and key not in matches:
                matches[key] = ContentMatch(
                    file_path=file_path,
                    matching_shingles=count,
                )
        for (endpoint_ip, file_path), count in (
            self.bus.find_agent_content_fingerprint_matches(fingerprints).items()
        ):
            key = (endpoint_ip, file_path)
            if count > 0 and key not in matches:
                matches[key] = ContentMatch(
                    file_path=file_path,
                    matching_shingles=count,
                    endpoint_ip=endpoint_ip,
                )
        return [matches[key] for key in sorted(matches, key=lambda item: (item[0] or "", item[1]))]
