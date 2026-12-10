"""Backend filename, size, MIME, and file-signature validation."""

import codecs
import io
import os
import zipfile
from dataclasses import dataclass

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename


class UploadValidationError(ValueError):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class ValidatedUpload:
    filename: str
    extension: str
    mime_type: str
    category: str
    file_size: int


MIME_TYPES = {
    "pdf": {"application/pdf"},
    "doc": {"application/msword"},
    "docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    "txt": {"text/plain"},
    "rtf": {"application/rtf", "text/rtf", "application/x-rtf"},
    "jpg": {"image/jpeg"}, "jpeg": {"image/jpeg"},
    "png": {"image/png"}, "webp": {"image/webp"}, "gif": {"image/gif"},
    "bmp": {"image/bmp", "image/x-ms-bmp"}, "tiff": {"image/tiff"},
    "mp4": {"video/mp4", "application/mp4"},
    "mov": {"video/quicktime"}, "avi": {"video/x-msvideo", "video/avi"},
    "mkv": {"video/x-matroska", "video/matroska"}, "webm": {"video/webm"},
    "xls": {"application/vnd.ms-excel", "application/msexcel"},
    "xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    "csv": {"text/csv", "application/csv", "text/plain"},
    "ods": {"application/vnd.oasis.opendocument.spreadsheet"},
    "zip": {"application/zip", "application/x-zip-compressed", "multipart/x-zip"},
    "7z": {"application/x-7z-compressed", "application/x-7z"},
}

EXTENSION_CATEGORIES = {
    **{ext: "documents" for ext in ("pdf", "doc", "docx", "txt", "rtf")},
    **{ext: "images" for ext in ("jpg", "jpeg", "png", "webp", "gif", "bmp", "tiff")},
    **{ext: "videos" for ext in ("mp4", "mov", "avi", "mkv", "webm")},
    **{ext: "spreadsheets" for ext in ("xls", "xlsx", "csv", "ods")},
    **{ext: "archives" for ext in ("zip", "7z")},
}
OLE_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")
ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def _check_text_stream(stream, start: int) -> None:
    decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
    try:
        stream.seek(start)
        while True:
            data = stream.read(64 * 1024)
            if not data:
                decoder.decode(b"", final=True)
                break
            if b"\x00" in data:
                raise UnicodeError("NUL byte in text file")
            decoder.decode(data, final=False)
    except (UnicodeError, OSError, ValueError):
        raise UploadValidationError("File content does not match a supported text format.") from None
    finally:
        stream.seek(start)


def _zip_has_format(stream, extension: str) -> bool:
    position = stream.tell()
    try:
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            entries = archive.infolist()
            if len(entries) > 10000:
                return False
            names = {entry.filename for entry in entries}
            if extension == "docx":
                return "[Content_Types].xml" in names and "word/document.xml" in names
            if extension == "xlsx":
                return "[Content_Types].xml" in names and "xl/workbook.xml" in names
            if extension == "ods":
                if "mimetype" not in names or "content.xml" not in names:
                    return False
                info = archive.getinfo("mimetype")
                expected = b"application/vnd.oasis.opendocument.spreadsheet"
                if info.file_size != len(expected) or info.file_size > 128:
                    return False
                with archive.open(info) as member:
                    return member.read(len(expected) + 1) == expected
            return extension == "zip"
    except (OSError, zipfile.BadZipFile, KeyError, RuntimeError):
        return False
    finally:
        stream.seek(position)


def _valid_signature(extension: str, stream, file_size: int) -> bool:
    position = stream.tell()
    try:
        stream.seek(0)
        head = stream.read(min(8192, file_size))
        if extension == "pdf":
            return head.startswith(b"%PDF-")
        if extension in {"doc", "xls"}:
            return head.startswith(OLE_SIGNATURE)
        if extension in {"docx", "xlsx", "ods", "zip"}:
            return head.startswith(ZIP_SIGNATURES) and _zip_has_format(stream, extension)
        if extension == "7z":
            return head.startswith(bytes.fromhex("377ABCAF271C"))
        if extension == "rtf":
            return head.startswith(b"{\\rtf")
        if extension == "txt":
            _check_text_stream(stream, position)
            return True
        if extension == "csv":
            _check_text_stream(stream, position)
            return True
        if extension in {"jpg", "jpeg"}:
            return head.startswith(b"\xff\xd8\xff")
        if extension == "png":
            return head.startswith(bytes.fromhex("89504E470D0A1A0A"))
        if extension == "webp":
            return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"
        if extension == "gif":
            return head.startswith((b"GIF87a", b"GIF89a"))
        if extension == "bmp":
            return head.startswith(b"BM")
        if extension == "tiff":
            return head.startswith((b"II*\x00", b"MM\x00*"))
        if extension in {"mp4", "mov"}:
            if len(head) < 12 or head[4:8] != b"ftyp":
                return False
            return extension != "mov" or head[8:12] == b"qt  "
        if extension == "avi":
            return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"AVI "
        if extension in {"mkv", "webm"}:
            if not head.startswith(bytes.fromhex("1A45DFA3")):
                return False
            lowered = head.lower()
            return b"matroska" in lowered if extension == "mkv" else b"webm" in lowered
        return False
    finally:
        stream.seek(position)


def validate_upload(file_storage: FileStorage, max_file_size: int) -> ValidatedUpload:
    filename = file_storage.filename
    if not isinstance(filename, str):
        raise UploadValidationError("Choose a file to upload.")
    filename = filename.strip()
    if (not filename or len(filename) > 255 or filename in {".", ".."}
            or "/" in filename or "\\" in filename
            or any(ord(character) < 32 or ord(character) == 127 for character in filename)
            or not secure_filename(filename)):
        raise UploadValidationError("Filename is invalid or unsafe.")
    extension = os.path.splitext(filename)[1][1:].lower()
    if extension not in EXTENSION_CATEGORIES:
        raise UploadValidationError("This file extension is not supported.")

    mime_type = (file_storage.mimetype or "").strip().lower()
    if mime_type not in MIME_TYPES[extension]:
        raise UploadValidationError("Declared MIME type does not match the file extension.")
    if not isinstance(max_file_size, int) or max_file_size <= 0:
        raise UploadValidationError("Upload size limit is not configured.", 500)

    stream = file_storage.stream
    try:
        start = stream.tell()
        stream.seek(0, io.SEEK_END)
        file_size = stream.tell() - start
        stream.seek(start)
    except (AttributeError, OSError, ValueError):
        raise UploadValidationError("Uploaded file stream is invalid.") from None
    if file_size > max_file_size:
        raise UploadValidationError("File exceeds the configured upload size limit.", 413)
    if not _valid_signature(extension, stream, file_size):
        raise UploadValidationError("File content does not match its extension.")
    stream.seek(start)
    return ValidatedUpload(filename, extension, mime_type, EXTENSION_CATEGORIES[extension], file_size)
