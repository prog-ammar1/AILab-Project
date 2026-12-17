from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from watchdog.events import FileCreatedEvent, FileMovedEvent

from core.content_matcher import LocalContentMatcher, extract_file_text, extract_request_texts
from core.event_bus import EventBus
from sensors.file_watcher import FileEventHandler


EXCERPT = (
    "amber mountain carries the quiet signal across seven green fields while "
    "the hidden notebook protects synthetic research from accidental transfers"
)


def _archive_bytes(entries: dict[str, str | bytes]) -> bytes:
    output = BytesIO()
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return output.getvalue()


def _docx_bytes(text: str) -> bytes:
    xml = (
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body><w:p><w:r><w:t>"
        f"{text}"
        "</w:t></w:r></w:p></w:body></w:document>"
    )
    return _archive_bytes({"word/document.xml": xml})


def test_pasted_word_text_matches_protected_source_on_usb_even_after_rename(tmp_path):
    protected = tmp_path / "contracts"
    usb = tmp_path / "usb"
    protected.mkdir()
    usb.mkdir()
    source = protected / "confidential_source.txt"
    source.write_text(EXCERPT, encoding="utf-8")
    word_copy = usb / "different-name.docx"
    word_copy.write_bytes(_docx_bytes(EXCERPT))

    bus = EventBus(":memory:")
    matcher = LocalContentMatcher(bus)
    matcher.index_file(source)
    extracted = extract_file_text(word_copy)
    assert extracted is not None
    assert EXCERPT in extracted

    handler = FileEventHandler(
        bus,
        "test-user",
        matcher,
        removable=True,
        device_label="USB drive (E:)",
    )
    handler.on_created(FileCreatedEvent(str(word_copy)))
    event = bus.recent_events(limit=1)[0]
    assert event.action == "copy_detected"
    assert event.duplicate_method == "text_fingerprint"
    assert event.duplicate_paths == [str(source.resolve())]
    assert bus.list_episodes(limit=1)[0]["action"] == "flag_for_review"

    renamed = usb / "harmless.docx"
    word_copy.rename(renamed)
    handler.on_moved(FileMovedEvent(str(word_copy), str(renamed)))
    renamed_event = bus.recent_events(limit=1)[0]
    assert renamed_event.action == "copy_renamed"
    assert renamed_event.duplicate_paths == [str(source.resolve())]
    bus.close()


def test_zip_and_common_office_formats_extract_text_for_matching(tmp_path):
    office_documents = {
        "docx": (
            ".docx",
            {},
        ),
        "xlsx": (
            ".xlsx",
            {
                "xl/sharedStrings.xml": (
                    '<sst xmlns="http://schemas.openxmlformats.org/'
                    'spreadsheetml/2006/main"><si><t>'
                    f"{EXCERPT}"
                    "</t></si></sst>"
                )
            },
        ),
        "pptx": (
            ".pptx",
            {
                "ppt/slides/slide1.xml": (
                    '<p:sld xmlns:p="http://schemas.openxmlformats.org/'
                    'presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/'
                    'drawingml/2006/main"><a:t>'
                    f"{EXCERPT}"
                    "</a:t></p:sld>"
                )
            },
        ),
        "odt": (
            ".odt",
            {
                "content.xml": (
                    '<document xmlns="urn:oasis:names:tc:opendocument:xmlns:office:1.0">'
                    f"<p>{EXCERPT}</p></document>"
                )
            },
        ),
    }

    for name, (suffix, entries) in office_documents.items():
        path = tmp_path / f"document-{name}{suffix}"
        if name == "docx":
            path.write_bytes(_docx_bytes(EXCERPT))
        else:
            path.write_bytes(_archive_bytes(entries))
        text = extract_file_text(path)
        assert text is not None
        assert EXCERPT in text

    nested_docx = _docx_bytes(EXCERPT)
    zip_path = tmp_path / "bundle.zip"
    with ZipFile(zip_path, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("documents/renamed.docx", nested_docx)
    text = extract_file_text(zip_path)
    assert text is not None
    assert EXCERPT in text
    disguised_docx = tmp_path / "renamed-container.data"
    disguised_docx.write_bytes(nested_docx)
    text = extract_file_text(disguised_docx)
    assert text is not None
    assert EXCERPT in text


def test_docx_request_body_text_is_extracted_for_proxy_matching():
    body = _docx_bytes(EXCERPT)
    content_type = (
        "application/vnd.openxmlformats-officedocument."
        "wordprocessingml.document"
    )
    assert extract_request_texts(content_type, body) == [EXCERPT]

    zip_body = _archive_bytes({"notes.txt": EXCERPT})
    assert extract_request_texts("application/zip", zip_body) == [EXCERPT]
