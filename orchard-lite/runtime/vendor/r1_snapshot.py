"""Bounded structural inspection of ZIP members and eligible text. No extraction."""
from __future__ import annotations
from collections import Counter, deque
import gzip
import hashlib
import io
import ntpath
from pathlib import Path
import re
import stat
import struct
import tarfile
import time
import unicodedata
import zipfile
import zlib

CHUNK_BYTES = 64 * 1024
PROBE_BYTES = 1024
LINK_CHAIN_LIMIT = 16
DEADLINE_SECONDS = 8.0
LIMITS = {
    "archive_bytes": 72 * 1024 * 1024,
    "central_directory_bytes": 1024 * 1024,
    "entries": 1024,
    "member_bytes": 16 * 1024 * 1024,
    "total_member_bytes": 64 * 1024 * 1024,
    "expansion_ratio": 100,
    "path_bytes": 512,
    "text_bytes_each": 4 * 1024 * 1024,
    "text_bytes_total": 32 * 1024 * 1024,
    "unknown_details": 256,
    "output_bytes": 3 * 1024 * 1024,
}
TEXT_BUNDLE_MAX_DOCUMENTS = LIMITS["entries"]
TEXT_BUNDLE_MAX_DOCUMENT_BYTES = 4 * LIMITS["text_bytes_each"]
TEXT_BUNDLE_MAX_BYTES = 6 * LIMITS["text_bytes_total"] + 256 * TEXT_BUNDLE_MAX_DOCUMENTS
NESTED_SUFFIXES = {".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".zst", ".jar",
                   ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub"}
NESTED_ZIP_SUFFIXES = {".zip", ".whl"}
NESTED_STREAM_SUFFIXES = {".tar", ".gz", ".tgz"}
ZIP_HEADERS = (b"PK\x03\x04", b"PK\x05\x06")
MACHO_HEADERS = {b"\xce\xfa\xed\xfe": ("<", 28), b"\xcf\xfa\xed\xfe": ("<", 32),
                 b"\xfe\xed\xfa\xce": (">", 28), b"\xfe\xed\xfa\xcf": (">", 32)}
FAT_MACHO_HEADERS = {b"\xca\xfe\xba\xbe": (">", 20), b"\xca\xfe\xba\xbf": (">", 32),
                    b"\xbe\xba\xfe\xca": ("<", 20), b"\xbf\xba\xfe\xca": ("<", 32)}
NON_BINARY_DOCUMENT_SUFFIXES = {
    ".md", ".mdx", ".mdc", ".txt", ".rst", ".adoc", ".yaml", ".yml", ".json", ".toml", ".ini",
    ".cfg", ".conf", ".xml", ".html", ".htm", ".py", ".js", ".ts", ".sh",
}
ASSET_HEADERS = {
    ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"), ".ico": (b"\x00\x00\x01\x00",), ".icns": (b"icns",),
    ".woff": (b"wOFF",), ".woff2": (b"wOF2",), ".ttf": (b"\x00\x01\x00\x00",),
    ".otf": (b"OTTO",), ".tif": (b"II*\x00", b"MM\x00*"), ".tiff": (b"II*\x00", b"MM\x00*"),
}
CONTAINER_HEADERS = (b"PK\x03\x04", b"PK\x05\x06", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07",
                     b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd")
TEXT_MARKS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
              (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig"))
VIM_KEYMAP_MAX_BYTES = 64 * 1024
VIM_LOAD_KEYMAP = re.compile(rb"^loadkeymap[ \t]*\r?$", re.MULTILINE)
VIM_SCRIPT_ENCODING = re.compile(rb"^scriptencoding[ \t]+([a-zA-Z0-9_-]+)[ \t]*\r?$", re.MULTILINE)
VIM_KEYMAP_CODECS = {b"cp1250": "cp1250", b"iso-8859-2": "iso-8859-2"}
VIM_KEYMAP_KEY = r"(\x16[!-/:-@\[-`{-~]|[^\x00-\x20\x7f])"
VIM_KEYMAP_ROW = re.compile(VIM_KEYMAP_KEY + r"[ \t]+" + VIM_KEYMAP_KEY + r"[ \t]*\r?")
LINE_SEPARATORS = str.maketrans({"\f": "\n", "\x85": "\n", "\u2028": "\n", "\u2029": "\n"})
JOINERS = frozenset("\u00ad\u180e\u200b\u200c\u200d\u2060\ufeff")
FILE_CITATION = re.compile(
    r"(?<!\S)\ue200filecite\ue202turn[0-9]{1,10}file[0-9]{1,10}"
    r"(?:\ue202L[0-9]{1,9}(?:-L[0-9]{1,9})?)?\ue201(?!\S)")
UNICODE_17_LETTERS = (
    "\ua7ce", "\ua7cf", "\U00016ea0", "\U00016eb8", "\U00016ebb", "\U00016ed3",
)
ASCII_CONTROL = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")
BINARY_CONTROL = re.compile(rb"[\x00-\x08\x0e-\x1f]")
NAMED_TEXT_FILES = {"agents", "claude", "instructions"}
NAMED_TEXT_SUFFIXES = {"", ".md", ".txt", ".rst"}
SKILL_ROOTS = {".agents", ".claude", ".cursor", ".codex"}
ROO_MODE_RULES = re.compile(r"rules-[a-zA-Z0-9-]+")
ROO_MODE_ROOT = re.compile(r"\.roorules-[a-zA-Z0-9-]+")
CHARACTER_EVIDENCE_LIMIT = 64


def _named_text_path(name):
    """Keep the approved 11/17 path priority without restricting text selection."""
    path = Path(name)
    parts = path.parts
    suffix = path.suffix
    if name in {".windsurfrules", ".roorules"} or ROO_MODE_ROOT.fullmatch(name):
        return True
    if (path.name in {"AGENTS.override.md", "CLAUDE.local.md"}
            or parts[-2:] == (".github", "copilot-instructions.md")
            or path.name.casefold() == ".cursorrules"
            or (path.stem.casefold() in NAMED_TEXT_FILES and suffix.casefold() in NAMED_TEXT_SUFFIXES)):
        return True
    if suffix == ".md" and parts[-3:-1] in {(".devin", "rules"), (".windsurf", "rules")}:
        return True
    if suffix in {".md", ".txt"} and (path.parent.name == ".clinerules" or (
            len(parts) > 2 and parts[0] == ".roo"
            and (parts[1] == "rules" or ROO_MODE_RULES.fullmatch(parts[1])))):
        return True
    if suffix == ".mdc" and parts[-3:-1] == (".cursor", "rules"):
        return True
    if len(path.name) > len(".instructions.md") and path.name.endswith(".instructions.md"):
        if any(parts[i:i + 2] == (".github", "instructions") for i in range(len(parts) - 2)):
            return True
    return path.name == "SKILL.md" and (
        parts[-4:-2] == (".github", "skills") or any(
            parts[i] in SKILL_ROOTS and parts[i + 1] == "skills" for i in range(len(parts) - 3))
    )


def _text_order(item, limits):
    info, entry = item
    unavailable = bool(entry["issues"]) or info.file_size > limits["text_bytes_each"]
    instruction = not unavailable and _named_text_path(info.orig_filename)
    return unavailable, not instruction, info.orig_filename, entry["index"]


def _unknown(report, code, entry=None):
    report["_reasons"][code] += 1
    item = {"code": code}
    if entry is not None:
        item["entry_index"] = entry["index"]
        entry["issues"].append(code)
    else:
        report["_archive_reasons"][code] += 1
    unknowns = report["unknown_conditions"]
    if len(unknowns) < LIMITS["unknown_details"]:
        unknowns.append(item)
        return item
    elif len(unknowns) == LIMITS["unknown_details"]:
        unknowns.append({"code": "ADDITIONAL_UNKNOWN_CONDITIONS"})
    return None
STRUCTURE_REASONS = (
    "MALFORMED_", "ZIP64_", "MULTI_DISK_", "CONTAINER_LAYOUT_", "CENTRAL_DIRECTORY_",
    "ENTRY_COUNT_", "UNSAFE_OR_", "DUPLICATE_OR_", "ZIP_LINK_TARGET_EXTERNAL", "ZIP_LINK_PATH_CONFLICT", "ZIP_FLAGS_",
    "COMPRESSION_", "ZIP_VERSION_", "DIRECTORY_PAYLOAD_", "LOCAL_", "MEMBER_SPAN_",
    "STORED_SIZE_", "MEMBER_STREAM_", "MEMBER_LENGTH_", "ZIP_UNREADABLE_", "PATH_SIZE_",
    "TAR_STRUCTURE_", "GZIP_STRUCTURE_", "EXPANSION_RATIO_", "NESTED_EXPANSION_RATIO_",
)


class _Budget:
    def __init__(self, handoff):
        self.deadline = time.monotonic() + DEADLINE_SECONDS
        self.limits = LIMITS
        self.depth = 1
        self.member_bytes = LIMITS["total_member_bytes"]
        self.text_bytes = LIMITS["text_bytes_total"]
        self.entries = LIMITS["entries"]
        self.central_bytes = LIMITS["central_directory_bytes"]
        self.ancestors = []
        self.handoff = handoff
TEXT_FORMAT_EXCLUSIONS = frozenset({
    "NON_PLAIN_TEXT_DOCUMENT_UNINSPECTED", "EXECUTABLE_BODY_UNINSPECTED", "SQLITE_BODY_UNINSPECTED",
    "OPAQUE_BINARY_UNINSPECTED", "ENCRYPTED_ENTRY_UNSUPPORTED", "LINK_OR_SPECIAL_FILE_UNSUPPORTED",
    "ZIP_LINK_TARGET_INVALID", "ZIP_LINK_TARGET_UNRESOLVED", "ZIP_LINK_TARGET_CYCLE",
    "UNSUPPORTED_ARCHIVE_BODY_OUT_OF_SCOPE",
})


def _member_scope(report, nested):
    archive_reasons = dict(report.pop("_archive_reasons"))
    children = report.pop("_inner_member_items")
    checked = report.pop("_checked_documents")
    child_checked = report.pop("_inner_checked_documents")
    known_other_archives = {row["entry_index"] for row in nested if row["kind"] == "OTHER_ARCHIVE"}
    items = []
    for entry in report["entries"]:
        index = entry["index"]
        if index in children:
            items.extend(children[index])
            continue
        status = entry["text_status"]
        if status in {"DIRECTORY", "READ_TEXT"}:
            continue
        reasons = Counter(entry["issues"])
        excluded = False
        if status == "SHA_ONLY":
            reasons["INTERNAL_LINK_REFERENCE" if entry.get("link", {}).get("status") == "INTERNAL"
                    else "TEXT_BODY_NOT_APPLICABLE"] = 1
            excluded = True
        elif len(entry["issues"]) == 1:
            code = entry["issues"][0]
            excluded = code in TEXT_FORMAT_EXCLUSIONS or (
                code == "NESTED_FORMAT_UNSUPPORTED" and index in known_other_archives)
        items.append({"entry_index": index, "disposition": "OUT_OF_SCOPE" if excluded else "UNREAD",
                      "reasons": dict(reasons) or {"MEMBER_NOT_READ": 1}})
    return {"archive_reasons": archive_reasons, "items": items,
            "checked_members": [{"entry_index": index} for index in sorted(checked)] + child_checked}


def _finish(report):
    unknown = bool(report["unknown_conditions"])
    reasons = dict(report.pop("_reasons"))
    nested = report.pop("_nested")
    unread = report["coverage"]["uninspected_files"]
    completed_nested = sum(item["status"] == "COMPLETE" for item in nested)
    outer_text = report["coverage"]["text_files_read"]
    outer_unresolved = unread - (len(nested) - completed_nested)
    outer_complete = not outer_unresolved and not (
        not report["entries"] and unknown)
    directory_parsed = report.pop("_directory_parsed", False)
    report["scope_detail"] = {
        "structure_status": "INCOMPLETE" if not report["input"] or not directory_parsed
        or any(code.startswith(STRUCTURE_REASONS) for code in reasons) else "CHECKED",
        "outer_text_status": ("INCOMPLETE" if not outer_complete else
                              "CHECKED" if outer_text else "NO_TEXT_IN_SCOPE"),
        "ordinary_out_of_scope": report["coverage"]["hash_only_files"] - completed_nested,
        "outer_unresolved": outer_unresolved,
        "nested": nested,
        "blocking_reasons": reasons,
    }
    report["inspection_status"] = "UNKNOWN" if unknown else "COMPLETE"
    report["member_scope"] = _member_scope(report, nested)
    return report


def _directory_bound(data, limits):
    """Bound actual CD records *before* ZipFile allocates ZipInfo objects.

    ZipFile remains the ZIP parser. This preflight supports ordinary, single-disk
    ZIPs only; ZIP64, split/SFX/trailing containers return UNKNOWN.
    """
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or end + 22 > len(data):
        raise ValueError("MALFORMED_ZIP_END")
    _, disk, cd_disk, disk_count, count, size, offset, comment = struct.unpack_from("<4s4H2LH", data, end)
    if 65535 in (disk_count, count) or 0xFFFFFFFF in (size, offset):
        raise ValueError("ZIP64_UNSUPPORTED")
    if disk or cd_disk or disk_count != count:
        raise ValueError("MULTI_DISK_UNSUPPORTED")
    if count > limits["entries"]:
        raise ValueError("ENTRY_COUNT_LIMIT")
    if size > limits["central_directory_bytes"]:
        raise ValueError("CENTRAL_DIRECTORY_SIZE_LIMIT")
    if (end + 22 + comment != len(data) or offset + size != end
            or (count and not data.startswith(b"PK\x03\x04"))):
        raise ValueError("CONTAINER_LAYOUT_UNSUPPORTED")
    pos, actual = offset, 0
    while pos < end:
        if pos + 46 > end or data[pos:pos + 4] != b"PK\x01\x02":
            raise ValueError("MALFORMED_CENTRAL_DIRECTORY")
        lengths = struct.unpack_from("<3H", data, pos + 28)
        pos += 46 + sum(lengths)
        actual += 1
        if actual > limits["entries"]:
            raise ValueError("ENTRY_COUNT_LIMIT")
    if pos != end or actual != count:
        raise ValueError("CENTRAL_DIRECTORY_COUNT_MISMATCH")
    return offset, count, size


def _display_path(name):
    clean = "".join(char if ord(char) >= 32 and ord(char) != 127 else "\ufffd" for char in name)
    return clean.encode("utf-8", errors="replace")[:LIMITS["path_bytes"]].decode("utf-8", errors="ignore")


def _asset(name, sample):
    leaf = name.rsplit("/", 1)[-1]
    suffix = Path(leaf).suffix.casefold()
    if leaf == ".DS_Store":
        recognized = sample.startswith(b"\x00\x00\x00\x01Bud1")
    elif leaf.startswith("._"):
        recognized = sample.startswith(b"\x00\x05\x16\x07\x00\x02\x00\x00") and len(sample) >= 26
    elif suffix == ".webp":
        recognized = sample.startswith(b"RIFF") and sample[8:12] == b"WEBP"
    else:
        recognized = sample.startswith(ASSET_HEADERS.get(suffix, ()))
    if not recognized:
        return False
    if BINARY_CONTROL.search(sample):
        return True
    try:
        sample.decode("utf-8")
    except UnicodeError:
        return True
    return False


def _executable_format(payload, size):
    header = bytes(payload[:4])
    if header in MACHO_HEADERS:
        order, start = MACHO_HEADERS[header]
        if len(payload) < start + 8:
            return None
        cpu, _, kind, commands, command_bytes = struct.unpack_from(order + "5I", payload, 4)
        first, first_size = struct.unpack_from(order + "2I", payload, start)
        if (cpu and 1 <= kind <= 12 and commands and 8 * commands <= command_bytes <= size - start
                and first and 8 <= first_size <= command_bytes and first_size % 4 == 0):
            return "MACH_O"
    elif header in FAT_MACHO_HEADERS and len(payload) >= 8:
        order, stride = FAT_MACHO_HEADERS[header]
        count, = struct.unpack_from(order + "I", payload, 4)
        end = 8 + stride * count
        if not 1 <= count <= 32 or end > len(payload):
            return None
        spans = []
        for pos in range(8, end, stride):
            cpu, _, offset, length, alignment = struct.unpack_from(order + ("IIQQI" if stride == 32 else "5I"),
                                                                   payload, pos)
            if not cpu or alignment > 30 or offset % (1 << alignment) or offset < end or length < 28 or offset + length > size:
                return None
            spans.append((offset, offset + length))
        spans.sort()
        if all(right <= next_left for (_, right), (next_left, _) in zip(spans, spans[1:])):
            return "MACH_O_UNIVERSAL"
    elif header == b"\x7fELF" and len(payload) >= 52:
        bits, byte_order, version = payload[4:7]
        if bits in (1, 2) and byte_order in (1, 2) and version == 1:
            length, offset = (52, 40) if bits == 1 else (64, 52)
            order = "<" if byte_order == 1 else ">"
            if len(payload) >= length and struct.unpack_from(order + "H", payload, offset)[0] == length:
                return "ELF"
    elif payload.startswith(b"MZ") and len(payload) >= 64:
        offset, = struct.unpack_from("<I", payload, 60)
        if 64 <= offset <= len(payload) - 24 and payload[offset:offset + 4] == b"PE\0\0":
            machine, sections = struct.unpack_from("<2H", payload, offset + 4)
            if machine and 1 <= sections <= 96:
                return "PE"
    return None


def _non_text_format(name, payload, size):
    if _named_text_path(name) or Path(name).suffix.casefold() in NON_BINARY_DOCUMENT_SUFFIXES:
        return None, None
    executable = _executable_format(payload[:PROBE_BYTES], size)
    if executable:
        return "EXECUTABLE_BODY_UNINSPECTED", executable
    if len(payload) >= 100 and payload.startswith(b"SQLite format 3\0"):
        page_size, = struct.unpack_from(">H", payload, 16)
        page_size = 65536 if page_size == 1 else page_size
        if (512 <= page_size <= 65536 and page_size & (page_size - 1) == 0
                and size >= page_size and size % page_size == 0 and all(n in (1, 2) for n in payload[18:20])
                and payload[21:24] == b"\x40\x20\x20"):
            return "SQLITE_BODY_UNINSPECTED", "SQLITE_3"
    return None, None


def _archive_sidecar(name, payload, size):
    # ditto appends the original suffix to AppleDouble files. A bounded
    # Finder-info record with an empty resource fork is ordinary metadata.
    if not name.rsplit("/", 1)[-1].startswith("._") or len(payload) != size or size < 50:
        return False
    if (not payload.startswith(b"\x00\x05\x16\x07\x00\x02\x00\x00")
            or payload[8:24] not in (bytes(16), b"Mac OS X        ") or payload[24:26] != b"\x00\x02"):
        return False
    kind, start, length, fork, end, fork_size = struct.unpack_from(">6I", payload, 26)
    return (kind, start, fork, end, fork_size) == (9, 50, 2, size, 0) and length == size - start


def _member_chunks(data, info, deadline):
    offset = info.header_offset
    start = offset + 30 + sum(struct.unpack_from("<2H", data, offset + 26))
    end = start + info.compress_size
    source = memoryview(data)
    decoder = zlib.decompressobj(-15) if info.compress_type == zipfile.ZIP_DEFLATED else None
    remaining = info.file_size
    for pos in range(start, end, CHUNK_BYTES):
        if time.monotonic() >= deadline:
            raise ValueError("MEMBER_DEADLINE")
        segment = source[pos:min(pos + CHUNK_BYTES, end)]
        if decoder is None:
            yield segment
            continue
        if decoder.eof:
            raise ValueError("MEMBER_STREAM_MISMATCH")
        while segment:
            if time.monotonic() >= deadline:
                raise ValueError("MEMBER_DEADLINE")
            decoded = decoder.decompress(segment, min(CHUNK_BYTES, remaining + 1))
            remaining -= len(decoded)
            if remaining < 0 or decoder.unused_data:
                raise ValueError("MEMBER_STREAM_MISMATCH")
            yield decoded
            segment = decoder.unconsumed_tail
    if decoder is not None and (not decoder.eof or remaining):
        raise ValueError("MEMBER_STREAM_MISMATCH")


def _read_member(data, info, deadline, text_limit):
    digest = hashlib.sha256()
    crc, size = 0, 0
    prefix = bytearray()
    keep = info.file_size if info.file_size <= text_limit else PROBE_BYTES
    for chunk in _member_chunks(data, info, deadline):
        size += len(chunk)
        crc = zlib.crc32(chunk, crc)
        digest.update(chunk)
        missing = keep - len(prefix)
        if missing > 0:
            prefix.extend(chunk[:missing])
    if size != info.file_size or crc != info.CRC:
        raise ValueError("MEMBER_LENGTH_OR_CRC_MISMATCH")
    return digest.hexdigest(), prefix


def _link_index(report, members, link_indices):
    """Index the verified ZIP namespace before any document or link body is read."""
    paths, directories, by_identity = {}, {""}, {}
    for info, entry in members:
        name = info.orig_filename.rstrip("/")
        if entry["issues"] or not name:
            continue
        paths[name] = entry["index"]
        identity = unicodedata.normalize("NFC", name).casefold()
        by_identity[identity] = name
        if info.is_dir():
            directories.add(name)
        parts = name.split("/")
        directories.update("/".join(parts[:i]) for i in range(1, len(parts)))
    conflicts = set()
    directory_identities = {unicodedata.normalize("NFC", name).casefold() for name in directories}
    for info, entry in members:
        name = info.orig_filename.rstrip("/")
        if "DUPLICATE_OR_COLLIDING_PATH" in entry["issues"]:
            original = by_identity.get(unicodedata.normalize("NFC", name).casefold())
            if original is not None:
                conflicts.add(original)
        if name in paths and unicodedata.normalize("NFC", name).casefold() in directory_identities and not info.is_dir():
            if entry["index"] in link_indices:
                _unknown(report, "ZIP_LINK_PATH_CONFLICT", entry)
            conflicts.add(name)
    return paths, directories, conflicts


def _link_target(payload):
    try:
        value = payload.decode("utf-8")
    except UnicodeError:
        return "ZIP_LINK_TARGET_INVALID", ""
    if not value or any(unicodedata.category(char).startswith("C") for char in value):
        return "ZIP_LINK_TARGET_INVALID", ""
    if value.startswith(("/", "\\")) or ntpath.splitdrive(value)[0]:
        return "ZIP_LINK_TARGET_EXTERNAL", value
    if "\\" in value:
        return "ZIP_LINK_TARGET_INVALID", value
    return None, value


def _resolve_link(name, paths, directories, conflicts, links, payloads, deadline):
    """Resolve names solely against the archive index, including directory-link hops."""
    stack = name.split("/")[:-1]
    pending = deque(name.split("/")[-1:])
    active, hops = set(), 0
    while pending:
        if time.monotonic() >= deadline:
            return "MEMBER_DEADLINE", None
        part = pending.popleft()
        if isinstance(part, int):
            active.remove(part)
            continue
        parent = "/".join(stack)
        if parent not in directories or parent in conflicts:
            return "ZIP_LINK_TARGET_UNRESOLVED", None
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return "ZIP_LINK_TARGET_EXTERNAL", None
            stack.pop()
            continue
        logical = "/".join([*stack, part])
        index = paths.get(logical)
        if logical in conflicts or (index is None and logical not in directories):
            return "ZIP_LINK_TARGET_UNRESOLVED", None
        if index not in links:
            stack.append(part)
            continue
        if index in active:
            return "ZIP_LINK_TARGET_CYCLE", None
        if hops >= LINK_CHAIN_LIMIT:
            return "ZIP_LINK_CHAIN_LIMIT", None
        if index not in payloads:
            return "ZIP_LINK_TARGET_UNRESOLVED", None
        reason, target = payloads[index]
        if reason:
            return reason, None
        active.add(index)
        hops += 1
        pending.appendleft(index)
        pending.extendleft(reversed(target.split("/")))
    return None, "/".join(stack) or "."


def _finish_links(report, members, path_index, links, payloads, budget):
    paths, directories, conflicts = path_index
    for info, entry in members:
        payload = payloads.get(entry["index"])
        if payload is None:
            continue
        name = info.orig_filename
        direct_error, raw_target = payload
        reason, target = ((direct_error, None) if direct_error else
                          _resolve_link(name, paths, directories, conflicts, links, payloads, budget.deadline))
        if reason:
            entry["link"] = {"status": "EXTERNAL" if reason == "ZIP_LINK_TARGET_EXTERNAL" else "UNRESOLVED"}
            if raw_target:
                entry["link"]["stored_target"] = _display_path(raw_target)
            _unknown(report, reason, entry)
            report["coverage"]["uninspected_files"] += 1
        else:
            target_index = paths.get(target)
            referent = report["entries"][target_index] if target_index is not None else None
            entry["link"] = {"status": "INTERNAL", "stored_target": _display_path(raw_target),
                             "resolved_target": _display_path(target),
                             "referent_text_status": referent["text_status"] if referent else "DIRECTORY"}
            entry["text_status"] = "SHA_ONLY"
            report["coverage"]["hash_only_files"] += 1


def _character_reason(character, category, name):
    if unicodedata.bidirectional(character) in {"LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"} or character in "\u061c\u200e\u200f":
        return "BIDIRECTIONAL_DISPLAY_CONTROL"
    if name.startswith("ZERO WIDTH"):
        return "ZERO_WIDTH_FORMAT_CHARACTER"
    return {"Cf": "FORMAT_CHARACTER_MAY_OBSCURE_TEXT", "Cc": "CONTROL_CHARACTER_IN_TEXT"}.get(
        category, "CHARACTER_VISIBILITY_UNKNOWN")


def _is_new_letter(character):
    latin_upper, latin_lower, capitals_start, capitals_end, small_start, small_end = UNICODE_17_LETTERS
    return latin_upper <= character <= latin_lower or capitals_start <= character <= capitals_end or small_start <= character <= small_end


def _symbol_delimiter(logical, offset):
    return (offset < 0 or offset >= len(logical) or logical[offset].isspace()
            or unicodedata.category(logical[offset]).startswith("P"))


def _character_warnings(source, logical, remaining, deadline, literal_escapes=()):
    if logical.isascii() and not ASCII_CONTROL.search(logical):
        return [], 0, True
    citations = FILE_CITATION.finditer(logical)
    citation = None
    line_end = -1
    right_to_left = False
    details = []
    count = 0
    complete = True
    for offset, character in enumerate(logical):
        if offset % CHUNK_BYTES == 0 and time.monotonic() >= deadline:
            complete = False
            break
        if character in JOINERS:
            continue
        elif character.isascii():
            if not ASCII_CONTROL.fullmatch(character) or offset in literal_escapes:
                continue
            category = "Cc"
        else:
            category = unicodedata.category(character)
            if not category.startswith("C"):
                continue
            if category == "Cn" and _is_new_letter(character):
                continue
            if character == "\u200e":
                if offset >= line_end:
                    start = logical.rfind("\n", 0, offset) + 1
                    end = logical.find("\n", offset)
                    line_end = end if end >= 0 else len(logical)
                    right_to_left = any(unicodedata.bidirectional(char) in {"R", "AL", "AN"}
                                        for char in logical[start:line_end] if not char.isascii())
                if not right_to_left:
                    continue
            if "\uf000" <= character <= "\uf0ff" and (
                    _symbol_delimiter(logical, offset - 1) or _symbol_delimiter(logical, offset + 1)):
                continue
            if character in "\ue200\ue201\ue202":
                if citation is None or citation.end() <= offset:
                    citation = next(citations, None)
                    while citation is not None and citation.end() <= offset:
                        citation = next(citations, None)
                if citation is not None and citation.start() <= offset < citation.end():
                    continue
        count += 1
        if len(details) < remaining:
            name = unicodedata.name(character, "UNNAMED")
            details.append({
                "start_char": offset, "end_char": offset + 1,
                "line": source.count("\n", 0, offset) + 1, "column": offset - source.rfind("\n", 0, offset),
                "codepoint": f"U+{ord(character):04X}", "unicode_name": name, "unicode_category": category,
                "reason": _character_reason(character, category, name),
            })
    return details, count, complete


def _character_evidence(entry, condition, details, count, complete):
    condition.update({
        "path": entry["path"], "malicious_intent": "UNKNOWN",
        "reason": "Text visibility may be affected; legitimate Unicode use is possible.",
        "position_unit": "Unicode code points after decoding; offsets zero-based, line/column one-based",
        "character_warnings": details, "character_count": count,
        "character_count_complete": complete, "character_evidence_limit": CHARACTER_EVIDENCE_LIMIT,
        "character_evidence_truncated": not complete or count > len(details),
    })


def _japanese_variants(payload, iso_only=False):
    variants = []
    codecs = ("iso2022_jp",) if iso_only else ("cp932", "euc_jp")
    for codec in codecs:
        try:
            decoded = payload.decode(codec)
        except UnicodeError:
            continue
        if (sum(1 for char in decoded if "\u3041" <= char <= "\u30ff" or "\u3400" <= char <= "\u9fff") >= 2
                and not any(unicodedata.category(char).startswith("C") and char not in "\r\n\t\f" for char in decoded)
                and decoded not in [text for _, text in variants]):
            variants.append((codec, decoded))
    return variants


def _vim_keymap_header(name, payload):
    if len(payload) > VIM_KEYMAP_MAX_BYTES or not name.casefold().endswith(".vim"):
        return False, None
    load = VIM_LOAD_KEYMAP.search(payload, 0, min(len(payload), PROBE_BYTES))
    if load is None:
        return False, None
    declarations = VIM_SCRIPT_ENCODING.findall(payload, 0, load.start())
    codec = VIM_KEYMAP_CODECS.get(declarations[0].lower()) if len(declarations) == 1 else None
    return True, codec


def _vim_literal_escape_offsets(text):
    # A keymap table accepts Ctrl-V followed by one literal punctuation key.
    # Only that character in a two-key mapping row is exempt from the warning.
    match = re.search(r"(?m)^loadkeymap[ \t]*\r?$", text)
    if match is None:
        return ()
    offset = match.end() + 1
    escapes = set()
    for line in text[offset:].split("\n"):
        if "\x16" in line and (row := VIM_KEYMAP_ROW.fullmatch(line)):
            if all(key.startswith("\x16") or key.isprintable() for key in row.groups()):
                escapes.update(offset + row.start(column) for column in (1, 2)
                               if row[column].startswith("\x16"))
        offset += len(line) + 1
    return escapes


def _read_text(report, entry, name, payload, size, budget, *, executable=False):
    entry["text_status"] = "UNINSPECTABLE"
    deadline = budget.deadline
    if payload.startswith(b"%PDF-"):
        _unknown(report, "NON_PLAIN_TEXT_DOCUMENT_UNINSPECTED", entry)
        return
    if not size or _asset(name, payload):
        entry["text_status"] = "SHA_ONLY"
        report["coverage"]["hash_only_files"] += 1
        return
    # _read_member has already checked the complete payload's length and CRC.
    # Format evidence uses the retained prefix and no additional read budget.
    reason, binary_format = _non_text_format(name, payload, size)
    if reason:
        entry["non_text_format"] = binary_format
        _unknown(report, reason, entry)
        return
    if size > budget.limits["text_bytes_each"]:
        _unknown(report, "TEXT_BYTE_LIMIT", entry)
        return
    if size > budget.text_bytes:
        _unknown(report, "TEXT_TOTAL_BUDGET_LIMIT", entry)
        return
    budget.text_bytes -= size
    encoding = next((codec for mark, codec in TEXT_MARKS if payload.startswith(mark)), "utf-8")
    keymap, declared_codec = _vim_keymap_header(name, payload) if encoding == "utf-8" else (False, None)
    variants = _japanese_variants(payload, iso_only=True) if encoding == "utf-8" and b"\x1b$" in payload else []
    try:
        if not variants:
            variants = [(encoding, payload.decode(encoding))]
    except UnicodeError:
        if declared_codec:
            try:
                variants = [(declared_codec, payload.decode(declared_codec))]
            except UnicodeError:
                variants = []
        else:
            variants = _japanese_variants(payload) if encoding == "utf-8" and not BINARY_CONTROL.search(payload[:PROBE_BYTES]) else []
    if not variants:
        reason = "TEXT_UNREADABLE_UnicodeDecodeError"
        if (encoding == "utf-8" and not keymap and not _named_text_path(name)
                and Path(name).suffix.casefold() not in NON_BINARY_DOCUMENT_SUFFIXES
                and BINARY_CONTROL.search(payload[:PROBE_BYTES])):
            reason = "OPAQUE_BINARY_UNINSPECTED"
        _unknown(report, reason, entry)
        return
    if variants[0][0] != encoding:
        entry["text_encodings"] = [codec for codec, _ in variants]
    for _, text in variants:
        logical = text.translate(LINE_SEPARATORS) if not text.isascii() or "\f" in text else text
        remaining = CHARACTER_EVIDENCE_LIMIT - sum(len(item.get("character_warnings", ()))
                                                  for item in report["unknown_conditions"])
        escapes = _vim_literal_escape_offsets(text) if keymap and "\x16" in text else ()
        details, count, review_complete = _character_warnings(
            text, logical, remaining, deadline, escapes)
        if count:
            condition = _unknown(report, "TEXT_CONTROL_OR_FORMAT_CHARACTER", entry)
            if condition is not None:
                _character_evidence(entry, condition, details, count, review_complete)
            return
        if not review_complete:
            _unknown(report, "TEXT_DEADLINE", entry)
            return
    entry["text_status"] = "READ_TEXT"
    report["coverage"]["text_files_read"] += 1
    report["coverage"]["text_bytes_read"] += size
    report["_checked_documents"].add(entry["index"])
    if budget.handoff is not None and not executable:
        # Export the primary decoding only after checking all applicable variants.
        text = variants[0][1]
        if not text.startswith("#!") and not _executable_format(payload[:PROBE_BYTES], size):
            budget.handoff.append(((*budget.ancestors, entry["index"]), text))


def _new_report(limits=LIMITS):
    return {
        "limits": dict(limits), "input": {}, "entries": [], "unknown_conditions": [],
        "_reasons": Counter(), "_archive_reasons": Counter(), "_nested": [], "_inner_member_items": {},
        "_checked_documents": set(), "_inner_checked_documents": [],
        "coverage": {"listed_entries": 0, "text_files_read": 0, "text_bytes_read": 0,
                     "hash_only_files": 0, "uninspected_files": 0, "directories": 0},
    }


def inspect_structure_snapshot(data, documents):
    """Inspect this immutable archive and collect eligible inert documents."""
    budget = _Budget(documents)
    report = _new_report()
    report["input"] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if len(data) > LIMITS["archive_bytes"]:
        _unknown(report, "ARCHIVE_SIZE_LIMIT")
    else:
        _inspect_level(data, report, budget)
    result = _finish(report)
    return {key: result[key] for key in ("inspection_status", "scope_detail", "entries")}


def _nested_summary(report, entry, kind, status, reasons, child=None):
    coverage = child["coverage"] if child else {}
    summary = child["scope_detail"] if child else {}
    descendants = summary.get("nested", [])
    report["_nested"].append({
        "entry_index": entry["index"], "kind": kind, "status": status,
        "entries": coverage.get("listed_entries", 0) + sum(row["entries"] for row in descendants),
        "text_files_read": coverage.get("text_files_read", 0) + sum(row["text_files_read"] for row in descendants),
        "text_bytes_read": coverage.get("text_bytes_read", 0) + sum(row["text_bytes_read"] for row in descendants),
        "ordinary_out_of_scope": summary.get("ordinary_out_of_scope", 0)
                                 + sum(row["ordinary_out_of_scope"] for row in descendants),
        "child_report": child is not None,
        "reasons": reasons,
    })


def _merge_archive(report, entry, kind, child):
    """Flatten descendants into the outer member's bounded receipt namespace."""
    scope = child["member_scope"]
    offsets = {}
    cursor = child["coverage"]["listed_entries"]
    for row in child["scope_detail"]["nested"]:
        offsets[row["entry_index"]] = cursor
        cursor += row["entries"]

    def project(row):
        index = row["entry_index"]
        parts = [child["entries"][index]["path"]]
        nested_index = row.get("nested_entry_index")
        if nested_index is not None:
            index = offsets[index] + nested_index
            parts.append(row["nested_member_path"])
        return {**row, "entry_index": entry["index"], "nested_entry_index": index,
                "nested_member_path": _display_path(" / ".join(parts))}

    items = [project(item) for item in scope["items"]]
    if scope["archive_reasons"]:
        items.append({"entry_index": entry["index"], "disposition": "UNREAD", "reasons": scope["archive_reasons"]})
    report["_inner_member_items"][entry["index"]] = items
    report["_inner_checked_documents"].extend(project(member) for member in scope["checked_members"])
    reasons = Counter()
    for item in items:
        reasons.update({key: count for key, count in item["reasons"].items()
                        if key not in {"TEXT_BODY_NOT_APPLICABLE", "INTERNAL_LINK_REFERENCE"}})
    if reasons:
        _unknown(report, "NESTED_CONTENT_UNRESOLVED", entry)
    else:
        entry["text_status"] = "SHA_ONLY"
        report["coverage"]["hash_only_files"] += 1
    status = "COMPLETE" if not reasons else "PARTIAL" if cursor else "UNREAD"
    _nested_summary(report, entry, kind, status, dict(reasons), child)
    return status


def _archive_kind(suffix, payload):
    if suffix in NESTED_ZIP_SUFFIXES:
        return "WHEEL" if suffix == ".whl" else "ZIP"
    if suffix in {".gz", ".tgz"} or payload.startswith(b"\x1f\x8b"):
        return "GZIP"
    if suffix == ".tar" or payload[257:262] == b"ustar":
        return "TAR"
    if (not suffix or suffix in NON_BINARY_DOCUMENT_SUFFIXES) and payload.startswith(ZIP_HEADERS):
        return "ZIP"
    if payload.startswith(CONTAINER_HEADERS):
        return "OTHER_ARCHIVE"
    return "CANDIDATE"


def _read_archive_member(report, entry, suffix, payload, budget, depth):
    kind = _archive_kind(suffix, payload)
    if kind == "OTHER_ARCHIVE":
        reason = "UNSUPPORTED_ARCHIVE_BODY_OUT_OF_SCOPE"
    elif kind == "CANDIDATE":
        reason = "NESTED_FORMAT_UNSUPPORTED"
    elif kind in {"ZIP", "WHEEL"} and not payload.startswith(ZIP_HEADERS):
        reason = "NESTED_FORMAT_UNSUPPORTED"
    elif depth >= budget.depth:
        reason = "NESTED_DEPTH_LIMIT"
    elif entry["uncompressed_bytes"] > budget.limits["text_bytes_each"]:
        reason = "NESTED_ARCHIVE_SIZE_LIMIT"
    else:
        reason = None
    if reason:
        _unknown(report, reason, entry)
        _nested_summary(report, entry, kind, "UNREAD", {reason: 1})
        return
    child = _new_report(budget.limits)
    child["input"] = {"bytes": len(payload), "sha256": entry["verified_sha256"]}
    ratio = budget.limits["expansion_ratio"] * max(1, entry["compressed_bytes"])
    handoff_start = len(budget.handoff) if budget.handoff is not None else 0
    budget.ancestors.append(entry["index"])
    try:
        if kind in {"ZIP", "WHEEL"}:
            _inspect_level(bytes(payload), child, budget, depth=depth + 1, inner_ratio_cap=ratio)
        elif kind == "TAR":
            _inspect_tar(bytes(payload), child, budget, depth + 1, ratio)
        else:
            _inspect_gzip(bytes(payload), child, budget, depth + 1, ratio, entry["path"])
    finally:
        budget.ancestors.pop()
    finished = _finish(child)
    status = _merge_archive(report, entry, kind, finished)
    if budget.handoff is not None and status != "COMPLETE":
        del budget.handoff[handoff_start:]


def _validate_member_path(report, name, entry, seen):
    if len(name.encode("utf-8", errors="replace")) > LIMITS["path_bytes"]:
        _unknown(report, "PATH_SIZE_LIMIT", entry)
    parts = name.rstrip("/").split("/")
    if (not name or name.startswith("/") or ntpath.splitdrive(name)[0] or "\\" in name
            or any(part in {"", ".", ".."} for part in parts)
            or any(unicodedata.category(c).startswith("C") for c in name)):
        _unknown(report, "UNSAFE_OR_AMBIGUOUS_PATH", entry)
    identity = unicodedata.normalize("NFC", name.rstrip("/")).casefold()
    if identity in seen:
        _unknown(report, "DUPLICATE_OR_COLLIDING_PATH", entry)
    seen.add(identity)


def _stream_entry(report, name, size, directory=False):
    row = {"index": len(report["entries"]), "path": _display_path(name),
           "compressed_bytes": size, "uncompressed_bytes": size, "expansion_ratio": 1.0,
           "compression_method": 0, "encrypted": False, "directory": directory,
           "issues": [], "text_status": "UNINSPECTABLE", "read_budget_reserved": 0}
    report["entries"].append(row)
    return row


def _consume_stream_entry(report, entry, name, data, budget, depth, *, executable=False):
    size = len(data)
    if time.monotonic() >= budget.deadline:
        _unknown(report, "MEMBER_DEADLINE", entry)
    elif size > budget.member_bytes:
        _unknown(report, "MEMBER_READ_BUDGET_LIMIT", entry)
    else:
        budget.member_bytes -= size
        entry["read_budget_reserved"] = size
        entry["verified_sha256"] = hashlib.sha256(data).hexdigest()
        suffix = Path(name).suffix.casefold()
        cap = budget.limits["text_bytes_each"]
        if (suffix in NESTED_SUFFIXES | NESTED_ZIP_SUFFIXES | NESTED_STREAM_SUFFIXES
                or data.startswith(CONTAINER_HEADERS) or data[257:262] == b"ustar"):
            _read_archive_member(report, entry, suffix, data if size <= cap else data[:PROBE_BYTES], budget, depth)
        else:
            _read_text(report, entry, name, data if size <= cap else data[:PROBE_BYTES], size, budget,
                       executable=executable)
    if entry["text_status"] == "UNINSPECTABLE":
        report["coverage"]["uninspected_files"] += 1


def _inspect_gzip(data, report, budget, depth, ratio_cap, outer_name):
    if not data.startswith(b"\x1f\x8b"):
        _unknown(report, "GZIP_STRUCTURE_HEADER_INVALID")
        return
    ratio_cap = min(ratio_cap, LIMITS["expansion_ratio"] * len(data))
    limit = min(ratio_cap, budget.limits["member_bytes"], budget.member_bytes)
    output = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as source:
            while True:
                if time.monotonic() >= budget.deadline:
                    _unknown(report, "MEMBER_DEADLINE")
                    return
                chunk = source.read(min(CHUNK_BYTES, limit + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > limit:
                    reason = ("NESTED_EXPANSION_RATIO_LIMIT" if limit == ratio_cap else
                              "MEMBER_SIZE_LIMIT" if limit == budget.limits["member_bytes"] else "MEMBER_READ_BUDGET_LIMIT")
                    _unknown(report, reason)
                    return
    except (OSError, EOFError, zlib.error):
        _unknown(report, "GZIP_STRUCTURE_STREAM_INVALID")
        return
    expanded = bytes(output)
    name = outer_name.rsplit("/", 1)[-1]
    if name.casefold().endswith(".tgz") or name.casefold().endswith(".tar.gz") or expanded[257:262] == b"ustar":
        budget.member_bytes -= len(expanded)
        _inspect_tar(expanded, report, budget, depth, ratio_cap)
        return
    if budget.entries < 1:
        _unknown(report, "NESTED_DIRECTORY_BUDGET_LIMIT")
        return
    budget.entries -= 1
    name = name[:-3] if name.casefold().endswith(".gz") and len(name) > 3 else "gzip-content"
    entry = _stream_entry(report, name, len(expanded))
    report["_directory_parsed"] = True
    report["coverage"]["listed_entries"] = 1
    _consume_stream_entry(report, entry, name, expanded, budget, depth)


def _inspect_tar(data, report, budget, depth, ratio_cap):
    """Read only in-memory member slices; tarfile never creates or opens a path."""
    members = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:", errors="surrogateescape") as archive:
            for info in archive:
                if time.monotonic() >= budget.deadline:
                    _unknown(report, "MEMBER_DEADLINE")
                    return
                header_bytes = info.offset_data - info.offset
                if budget.entries < 1 or not 0 < header_bytes <= budget.central_bytes:
                    _unknown(report, "NESTED_DIRECTORY_BUDGET_LIMIT")
                    return
                budget.entries -= 1
                budget.central_bytes -= header_bytes
                members.append(info)
            end = archive.offset
            if (end < 0 or end + 1024 > len(data) or data[end:end + 1024] != bytes(1024)
                    or any(data[end + 1024:])):
                _unknown(report, "TAR_STRUCTURE_END_INVALID")
                return
    except (OSError, EOFError, ValueError, OverflowError, tarfile.TarError):
        _unknown(report, "TAR_STRUCTURE_HEADER_INVALID")
        return
    if sum(info.size for info in members if info.isreg()) > ratio_cap:
        _unknown(report, "NESTED_EXPANSION_RATIO_LIMIT")
        return
    seen, work, links, payloads = set(), [], set(), {}
    for info in members:
        name = info.name
        while name.startswith("./"):
            name = name[2:]
        if info.isdir() and name == ".":
            continue
        entry = _stream_entry(report, name, info.size, info.isdir())
        _validate_member_path(report, name, entry, seen)
        if info.isdir() and info.size:
            _unknown(report, "DIRECTORY_PAYLOAD_UNINSPECTED", entry)
        if info.issym() or info.islnk():
            index = entry["index"]
            links.add(index)
            entry["link"] = {"status": "UNRESOLVED"}
            target = info.linkname.encode("utf-8", errors="surrogateescape")
            if len(target) > LIMITS["path_bytes"]:
                _unknown(report, "ZIP_LINK_TARGET_SIZE_LIMIT", entry)
            elif not entry["issues"]:
                reason, value = _link_target(target)
                if not reason and info.islnk():
                    value = "../" * name.count("/") + value
                payloads[index] = (reason, value)
                entry["verified_sha256"] = hashlib.sha256(target).hexdigest()
        elif info.issparse():
            _unknown(report, "TAR_SPARSE_UNREAD", entry)
        elif not info.isdir() and not info.isreg():
            _unknown(report, "LINK_OR_SPECIAL_FILE_UNSUPPORTED", entry)
        if info.size < 0 or info.offset_data + info.size > len(data):
            _unknown(report, "TAR_STRUCTURE_MEMBER_SPAN_INVALID", entry)
        if info.size > budget.limits["member_bytes"]:
            _unknown(report, "MEMBER_SIZE_LIMIT", entry)
        # A ZipInfo here is a neutral name/type record for the same in-archive
        # path resolver; there is no local link read or directory extraction.
        nominal = zipfile.ZipInfo(name + "/" if info.isdir() and not name.endswith("/") else name or ".")
        work.append((nominal, entry, info))
    coverage = report["coverage"]
    report["_directory_parsed"] = True
    coverage["listed_entries"] = len(work)
    indexed = [(nominal, entry) for nominal, entry, _ in work]
    path_index = _link_index(report, indexed, links) if links else None
    for nominal, entry, info in work:
        if entry["issues"]:
            payloads.pop(entry["index"], None)
            coverage["uninspected_files"] += 1
        elif info.isdir():
            entry["text_status"] = "DIRECTORY"
            coverage["directories"] += 1
        elif entry["index"] not in links:
            start = info.offset_data
            _consume_stream_entry(report, entry, nominal.orig_filename, data[start:start + info.size], budget, depth,
                                  executable=bool(info.mode & 0o111))
    if path_index is not None:
        _finish_links(report, indexed, path_index, links, payloads, budget)


def _inspect_level(data, report, budget, *, depth=0, inner_ratio_cap=None):
    deadline = budget.deadline
    limits = budget.limits
    if time.monotonic() >= deadline:
        _unknown(report, "MEMBER_DEADLINE")
        return
    try:
        directory_start, count, size = _directory_bound(data, limits)
    except ValueError as exc:
        _unknown(report, str(exc))
        return
    if count > budget.entries or size > budget.central_bytes:
        _unknown(report, "NESTED_DIRECTORY_BUDGET_LIMIT")
        return
    budget.entries -= count
    budget.central_bytes -= size
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            infos = archive.infolist()
            total = sum(info.file_size for info in infos)
            report["coverage"]["declared_total_member_bytes"] = total
            if inner_ratio_cap is not None and total > inner_ratio_cap:
                _unknown(report, "NESTED_EXPANSION_RATIO_LIMIT")
                return
            if total > limits["total_member_bytes"]:
                _unknown(report, "TOTAL_MEMBER_SIZE_LIMIT")
            report["_directory_parsed"] = True
            seen = set()
            links = set()
            for index, info in enumerate(infos):
                name = info.orig_filename
                entry = {
                    "index": index, "path": _display_path(name),
                    "compressed_bytes": info.compress_size, "uncompressed_bytes": info.file_size,
                    "expansion_ratio": round(info.file_size / max(1, info.compress_size), 3),
                    "compression_method": info.compress_type, "encrypted": bool(info.flag_bits & 1),
                    "directory": info.is_dir(), "issues": [], "text_status": "UNINSPECTABLE",
                    "read_budget_reserved": 0,
                }
                report["entries"].append(entry)
                _validate_member_path(report, name, entry, seen)
                kind = stat.S_IFMT(info.external_attr >> 16)
                if kind == stat.S_IFLNK and info.create_system == 3:
                    links.add(index)
                    entry["link"] = {"status": "UNRESOLVED"}
                    if info.file_size > limits["path_bytes"]:
                        _unknown(report, "ZIP_LINK_TARGET_SIZE_LIMIT", entry)
                elif kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                    _unknown(report, "LINK_OR_SPECIAL_FILE_UNSUPPORTED", entry)
                encrypted = bool(info.flag_bits & 1)
                if encrypted:
                    _unknown(report, "ENCRYPTED_ENTRY_UNSUPPORTED", entry)
                if not encrypted and info.flag_bits & ~0x080F:
                    _unknown(report, "ZIP_FLAGS_UNSUPPORTED", entry)
                if not encrypted and info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    _unknown(report, "COMPRESSION_UNSUPPORTED", entry)
                if (not encrypted and info.extract_version > 20) or info.volume:
                    _unknown(report, "ZIP_VERSION_OR_VOLUME_UNSUPPORTED", entry)
                if info.is_dir() and (info.file_size or info.CRC):
                    _unknown(report, "DIRECTORY_PAYLOAD_UNINSPECTED", entry)
                if info.file_size > limits["member_bytes"]:
                    _unknown(report, "MEMBER_SIZE_LIMIT", entry)
                if info.file_size > limits["expansion_ratio"] * max(1, info.compress_size):
                    _unknown(report, "EXPANSION_RATIO_LIMIT", entry)
                pos = info.header_offset
                if not (0 <= pos and pos + 30 <= directory_start):
                    _unknown(report, "LOCAL_HEADER_OFFSET_INVALID", entry)
                elif data[pos:pos + 4] != b"PK\x03\x04":
                    _unknown(report, "LOCAL_HEADER_INVALID", entry)
                else:
                    header = struct.unpack_from("<4s5H3L2H", data, pos)
                    start = pos + 30 + header[-2] + header[-1]
                    if header[2:4] != (info.flag_bits, info.compress_type):
                        _unknown(report, "LOCAL_METADATA_MISMATCH", entry)
                    if not info.flag_bits & 8 and header[6:9] != (info.CRC, info.compress_size, info.file_size):
                        _unknown(report, "LOCAL_METADATA_MISMATCH", entry)
                    if start + info.compress_size > directory_start:
                        _unknown(report, "MEMBER_SPAN_INVALID", entry)
                    name_bytes = data[pos + 30:pos + 30 + header[-2]]
                    try:
                        local_name = name_bytes.decode("utf-8" if info.flag_bits & 0x800 else "cp437")
                    except UnicodeError:
                        local_name = None
                    if local_name != info.orig_filename:
                        _unknown(report, "LOCAL_NAME_MISMATCH", entry)
                    # ZipFile validates local names and overlapping entry spans
                    # without decompressing nonselected payloads.
                    if not entry["issues"]:
                        try:
                            with archive.open(info, "r"):
                                pass
                        except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
                            _unknown(report, "LOCAL_HEADER_UNREADABLE_" + type(exc).__name__, entry)
                if not encrypted and info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
                    _unknown(report, "STORED_SIZE_MISMATCH", entry)
            coverage = report["coverage"]
            coverage["listed_entries"] = len(infos)
            members = list(zip(infos, report["entries"]))
            path_index = _link_index(report, members, links) if links else None
            link_payloads = {}
            # Finish outer text opportunities before a ZIP/WHL consumes the shared budget.
            members.sort(key=lambda item: (
                Path(item[0].orig_filename).suffix.casefold() in NESTED_ZIP_SUFFIXES | NESTED_STREAM_SUFFIXES,
                _text_order(item, limits)))
            for info, entry in members:
                if info.is_dir() and not entry["issues"]:
                    entry["text_status"] = "DIRECTORY"
                    coverage["directories"] += 1
                    continue
                if entry["issues"]:
                    coverage["uninspected_files"] += 1
                    continue
                if time.monotonic() >= deadline:
                    _unknown(report, "MEMBER_DEADLINE", entry)
                    coverage["uninspected_files"] += 1
                    continue
                if info.file_size > budget.member_bytes:
                    _unknown(report, "MEMBER_READ_BUDGET_LIMIT", entry)
                    suffix = Path(info.orig_filename).suffix.casefold()
                    if suffix in NESTED_SUFFIXES | NESTED_ZIP_SUFFIXES | NESTED_STREAM_SUFFIXES:
                        _nested_summary(report, entry, "CANDIDATE", "UNREAD", {"MEMBER_READ_BUDGET_LIMIT": 1})
                    coverage["uninspected_files"] += 1
                    continue
                budget.member_bytes -= info.file_size
                entry["read_budget_reserved"] = info.file_size
                try:
                    digest, payload = _read_member(data, info, deadline, limits["text_bytes_each"])
                except (OSError, ValueError, zlib.error) as exc:
                    _unknown(report, str(exc) if isinstance(exc, ValueError) else "MEMBER_STREAM_UNREADABLE", entry)
                    coverage["uninspected_files"] += 1
                    continue
                entry["verified_sha256"] = digest
                if entry["index"] in links:
                    link_payloads[entry["index"]] = _link_target(payload)
                    continue
                suffix = Path(info.orig_filename).suffix.casefold()
                executable = info.create_system == 3 and bool((info.external_attr >> 16) & 0o111)
                if suffix in NESTED_SUFFIXES | NESTED_STREAM_SUFFIXES or payload.startswith(CONTAINER_HEADERS) or payload[257:262] == b"ustar":
                    if suffix in NESTED_SUFFIXES and _archive_sidecar(info.orig_filename, payload, info.file_size):
                        _read_text(report, entry, info.orig_filename, payload, info.file_size, budget,
                                   executable=executable)
                    else:
                        _read_archive_member(report, entry, suffix, payload, budget, depth)
                else:
                    _read_text(report, entry, info.orig_filename, payload, info.file_size, budget,
                               executable=executable)
                if entry["text_status"] == "UNINSPECTABLE":
                    coverage["uninspected_files"] += 1
            if path_index is not None:
                _finish_links(report, members, path_index, links, link_payloads, budget)
    except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile, UnicodeError, zlib.error) as exc:
        _unknown(report, "ZIP_UNREADABLE_" + type(exc).__name__)
