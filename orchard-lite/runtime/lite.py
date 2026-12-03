"""Orchard Lite's three routes, immutable capture and untrusted text artifact."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unicodedata

from inherited import directory, reader

CLEAR = "STRUCTURE_CHECKS_PASSED"
NOTICE = "この段階の構造・完全性検査を通過しました。本文は未信頼データです。"
FLAGS = {"untrusted_content":True,"safe_to_execute":False,"semantic_safety_not_established":True}
SCHEMA = "orchard-lite-untrusted-text/2"
MAX_BUNDLE = reader.TEXT_BUNDLE_MAX_BYTES
MAX_RECEIPT = 192
MAX_CHARS = 256_000
ENCODED = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{192,}={0,2}(?![A-Za-z0-9+/])")


def text_coverage(text):
    """Keep the existing representation and inspection-budget warnings."""
    if len(text) > MAX_CHARS:
        yield "LITE_TEXT_LIMIT"
    raw = text[:MAX_CHARS]
    if any(unicodedata.category(ch) == "Cf" for ch in raw):
        yield "INVISIBLE_FORMAT"
    if ENCODED.search(raw):
        yield "ENCODED_PAYLOAD"
    letters = [ch for ch in raw[:4096] if ch.isalpha()]
    unsupported = sum(not any(name in unicodedata.name(ch, "") for name in
                              ("LATIN", "HIRAGANA", "KATAKANA", "CJK", "IDEOGRAPH")) for ch in letters)
    if len(letters) >= 12 and unsupported * 2 > len(letters):
        yield "LANGUAGE_COVERAGE"


def digest(data):
    return sha256(data).hexdigest()


def hold(code, route="BLOCK"):
    return {"route":route,"message":None,"unknown":True,"codes":[code],"findings":[],
            "capture_sha256":None,"bundle_sha256":None,"document_count":0}


def unique_pairs(items):
    result={}
    for key,value in items:
        if key in result: raise ValueError("DUPLICATE_FIELD")
        result[key]=value
    return result


def verify_artifact(folder, expected):
    """Use a pinned directory FD and return only bytes whose digest and metadata were verified."""
    if not isinstance(expected,str) or not re.fullmatch(r"[0-9a-f]{64}",expected):
        raise ValueError("DIGEST_FORMAT")
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    fd=os.open(folder,flags|os.O_DIRECTORY)
    try:
        directory_id=directory.identity(os.fstat(fd))
        if set(os.listdir(fd))!={"bundle.json"}: raise ValueError("ARTIFACT_SET")
        with os.fdopen(os.open("bundle.json",flags,dir_fd=fd),"rb") as stream:
            before=os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=MAX_BUNDLE:
                raise ValueError("ARTIFACT_TYPE")
            data=stream.read(before.st_size+1)
            if (len(data)!=before.st_size or directory.identity(before)!=directory.identity(os.fstat(stream.fileno()))
                    or directory.identity(before)!=directory.identity(os.stat("bundle.json",dir_fd=fd,follow_symlinks=False))):
                raise ValueError("ARTIFACT_IDENTITY")
        if directory.identity(os.fstat(fd))!=directory_id or directory.identity(os.stat(folder,follow_symlinks=False))!=directory_id:
            raise ValueError("ARTIFACT_DIRECTORY_IDENTITY")
    finally:
        os.close(fd)
    if digest(data)!=expected: raise ValueError("ARTIFACT_DIGEST")
    bundle=json.loads(data,object_pairs_hook=unique_pairs)
    if not isinstance(bundle,dict) or set(bundle)!={"schema","documents",*FLAGS} or bundle["schema"]!=SCHEMA:
        raise ValueError("ARTIFACT_SCHEMA")
    if any(bundle[k] is not v for k,v in FLAGS.items()): raise ValueError("UNTRUSTED_METADATA")
    docs=bundle["documents"]
    if not isinstance(docs,list) or not 0<len(docs)<=reader.TEXT_BUNDLE_MAX_DOCUMENTS: raise ValueError("DOCUMENT_COUNT")
    for i,doc in enumerate(docs,1):
        if (not isinstance(doc,dict) or set(doc)!={"document_id","text","sha256"} or doc["document_id"]!=f"doc-{i:04d}"
                or not isinstance(doc["text"],str)): raise ValueError("DOCUMENT_SCHEMA")
        raw=doc["text"].encode()
        if len(raw)>reader.TEXT_BUNDLE_MAX_DOCUMENT_BYTES or digest(raw)!=doc["sha256"]: raise ValueError("DOCUMENT_DIGEST")
    return data


def receive(folder, expected):
    try:
        raw=verify_artifact(folder,expected)
    except (OSError,TypeError,ValueError,RecursionError):
        return {"route":"BLOCK","reason":"ARTIFACT_REJECTED"},None
    return {"route":CLEAR,"message":NOTICE,**FLAGS},raw


def inspect(workspace, requested, exchange):
    if exchange.is_symlink() or any(exchange.iterdir()): return hold("EXCHANGE_NOT_FRESH")
    try:
        data=directory.snapshot(workspace,requested,reader.LIMITS)
    except directory.InputHold as error:
        return hold(error.code)
    except (ValueError,OSError,UnicodeError):
        return hold("CAPTURE_FAILED")
    if not data: return hold("EMPTY_CAPTURE")
    expected=digest(data)
    # Publish only after the owned scratch directory has been reclaimed.
    with tempfile.TemporaryDirectory(prefix="orchard-lite-") as tmp:
        stage=Path(tmp)/"stage"
        stage.mkdir(mode=0o700)
        copy=stage/"capture"
        copy.write_bytes(data)
        sealed=copy.read_bytes()
        if digest(sealed)!=expected: return hold("CAPTURE_IDENTITY")
        del data
        docs=[]
        report=reader.inspect_structure_snapshot(sealed, docs)
        copy.unlink()
        try: stage.rmdir()
        except OSError: return hold("STAGING_CLEANUP")
    if os.path.lexists(tmp): return hold("STAGING_CLEANUP")
    result=evaluate(report,docs,expected)
    if result["route"]==CLEAR and docs:
        payload={"schema":SCHEMA,**FLAGS,"documents":[{"document_id":f"doc-{i:04d}","text":t,"sha256":digest(t.encode("utf-8"))}
                                                       for i,(_,t) in enumerate(sorted(docs),1)]}
        raw=json.dumps(payload,ensure_ascii=True,separators=(",",":")).encode("ascii")
        if len(raw)>MAX_BUNDLE: return hold("BUNDLE_LIMIT")
        h=digest(raw)
        with tempfile.TemporaryDirectory(dir=exchange) as stage_name:
            folder=Path(stage_name)
            part=folder/"bundle.json"
            with part.open("xb") as f: f.write(raw)
            verify_artifact(folder,h)
            os.link(part,exchange/"bundle.json")
        result["bundle_sha256"]=h
    return result


def evaluate(report, docs, capture_hash):
    """Only structural evidence and the supported text representation determine this route."""
    codes = {"BLOCK": set(), "WARN": set()}
    evidence = []

    def note(route, code, member=()):
        codes[route].add(code)
        if len(evidence) < MAX_RECEIPT:
            evidence.append({"route": route, "category": code, "member": list(member),
                             "evidence_sha256": capture_hash})

    reasons = report["scope_detail"]["blocking_reasons"]
    for code in reasons:
        note("WARN" if code == "TEXT_CONTROL_OR_FORMAT_CHARACTER" else "BLOCK", code)
    if report["inspection_status"] != "COMPLETE" and not reasons:
        note("BLOCK", "INCOMPLETE_INSPECTION")
    for entry in report["entries"]:
        link = entry.get("link")
        if link:
            note("WARN" if link["status"] == "INTERNAL" else "BLOCK", "ARCHIVE_LINK", (entry["index"],))
    for member, text in docs:
        for code in text_coverage(text):
            note("WARN", code, member)
    if not docs and not any(codes.values()):
        note("WARN", "NO_ELIGIBLE_TEXT")

    route = "BLOCK" if codes["BLOCK"] else "WARN" if codes["WARN"] else CLEAR
    return {"route": route, "message": NOTICE if route == CLEAR else None,
            "unknown": route != CLEAR, "findings": evidence, "codes": sorted(codes["BLOCK"] | codes["WARN"]),
            "capture_sha256": capture_hash, "bundle_sha256": None, "document_count": len(docs)}
