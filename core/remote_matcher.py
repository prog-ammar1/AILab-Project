import json
import logging
import re
import ssl
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from core.content_matcher import (
    MAX_INDEX_FILE_BYTES,
    _file_digest,
    extract_file_text,
    fingerprint_texts,
)

logger = logging.getLogger(__name__)
MIN_MATCHING_FINGERPRINTS = 8


class HubFingerprintMatcher:
    def __init__(
        self,
        *,
        server_url: str,
        token: str,
        ca_cert: Path | None = None,
    ):
        parsed = urlsplit(server_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("server URL must be an absolute HTTP or HTTPS URL")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("server URL must not include a path, query, or fragment")
        if not token:
            raise ValueError("agent token must not be empty")
        if parsed.scheme != "https" and parsed.hostname not in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            raise ValueError("HTTPS is required when fetching from a remote server")
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.ca_cert = ca_cert
        self._catalog: list[dict[str, Any]] = []

    def refresh(self) -> None:
        request = Request(
            self.server_url + "/v1/fingerprints",
            headers={"Authorization": f"Bearer {self.token}"},
            method="GET",
        )
        context = (
            ssl.create_default_context(cafile=str(self.ca_cert))
            if self.ca_cert
            else None
        )
        try:
            with urlopen(request, timeout=10, context=context) as response:
                payload = json.loads(response.read(20 * 1024 * 1024 + 1))
        except HTTPError as error:
            detail = error.read(2048).decode("utf-8", errors="replace")
            raise URLError(
                f"hub rejected fingerprint request ({error.code}): {detail}"
            ) from error
        if not isinstance(payload, dict) or not isinstance(payload.get("files"), list):
            raise ValueError("hub returned an invalid fingerprint catalog")
        catalog = payload["files"]
        if len(catalog) > 10000:
            raise ValueError("hub fingerprint catalog exceeds 10,000 files")
        validated = []
        for item in catalog:
            if not isinstance(item, dict):
                raise ValueError("hub fingerprint catalog contains an invalid entry")
            file_path = item.get("file_path")
            digest = item.get("digest")
            fingerprints = item.get("fingerprints")
            if (
                not isinstance(file_path, str)
                or not file_path
                or (digest is not None and re.fullmatch(r"[a-f0-9]{64}", digest) is None)
                or not isinstance(fingerprints, list)
                or any(
                    not isinstance(value, str)
                    or re.fullmatch(r"[a-f0-9]{64}", value) is None
                    for value in fingerprints
                )
            ):
                raise ValueError("hub fingerprint catalog contains invalid hashes")
            validated.append(
                {
                    "file_path": file_path,
                    "digest": digest,
                    "fingerprints": set(fingerprints),
                }
            )
        self._catalog = validated

    def find_duplicate_paths(
        self, file_path: str | Path, *, exclude_paths: set[str] | None = None
    ) -> tuple[list[str], str | None]:
        path = Path(file_path)
        try:
            if path.stat().st_size > MAX_INDEX_FILE_BYTES:
                return [], None
            digest = _file_digest(path)
            text = extract_file_text(path)
        except OSError as error:
            logger.warning("Could not inspect removable file %s: %s", path.name, error)
            return [], None

        candidate_fingerprints = fingerprint_texts([text]) if text else set()
        excluded = exclude_paths or set()
        exact_matches = {
            item["file_path"]
            for item in self._catalog
            if digest
            and item["digest"] == digest
            and item["file_path"] not in excluded
        }
        if exact_matches:
            return sorted(exact_matches), "sha256"

        text_matches = {
            item["file_path"]
            for item in self._catalog
            if item["file_path"] not in excluded
            and len(candidate_fingerprints & item["fingerprints"])
            >= MIN_MATCHING_FINGERPRINTS
        }
        return (sorted(text_matches), "text_fingerprint") if text_matches else ([], None)

    def index_file(self, file_path: str | Path) -> int:
        _ = file_path
        return 0

    def remove_file(self, file_path: str | Path) -> None:
        _ = file_path

