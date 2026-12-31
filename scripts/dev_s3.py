#!/usr/bin/env python3
"""Minimal local HTTPS S3-compatible object store for NineLives dev clusters.

FOR DEVELOPMENT ONLY. Runs on the host side of the dev-cluster network
(10.77.0.1:9443) with a TLS certificate signed by the dev cluster's own CA so
both `fx image upload` (on the host) and `nl-backup` (inside compute workers)
can upload and fetch encrypted VM/container images and backups without an
external S3 service.

Supported path-style S3 operations (matching `plugins/vm-backup` & `nl-links`):
  - POST   /<bucket>/<key>?uploads                              CreateMultipartUpload
  - PUT    /<bucket>/<key>?partNumber=N&uploadId=ID             UploadPart (verifies x-amz-checksum-sha256)
  - GET    /<bucket>/<key>?uploadId=ID[&part-number-marker=...] ListParts
  - POST   /<bucket>/<key>?uploadId=ID                          CompleteMultipartUpload
  - DELETE /<bucket>/<key>?uploadId=ID                          AbortMultipartUpload
  - PUT    /<bucket>/<key>                                      PutObject (honors If-None-Match: *)
  - GET    /<bucket>/<key>                                      GetObject (full or Range: bytes=start-end -> 206)
  - HEAD   /<bucket>/<key>                                      HeadObject
  - DELETE /<bucket>/<key>                                      DeleteObject
  - GET    /<bucket>?list-type=2[&prefix=...&max-keys=...]      ListObjectsV2

Standard library only (Python 3.9+, macOS and Linux).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import sys
import threading
import traceback
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

CHUNK_SIZE = 1 << 20  # 1 MiB streaming copy/read chunks
DEFAULT_PORT = 9443
DEFAULT_BUCKET = "ninelives"
S3_XMLNS = "http://s3.amazonaws.com/doc/2006-03-01/"


def _safe_key(raw: str) -> str | None:
    """Validate and normalize an S3 object key against path traversal."""
    key = urllib.parse.unquote(raw).lstrip("/")
    if not key or "\x00" in key:
        return None
    parts = key.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    return "/".join(parts)


def _safe_upload_id(upload_id: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", upload_id))


def _parse_range(header: str, size: int) -> tuple[int, int] | None:
    """Parse a single `Range: bytes=start-end` header against `size`."""
    m = re.fullmatch(r"\s*bytes=(\d*)-(\d*)\s*", header)
    if not m or size <= 0:
        return None
    s_raw, e_raw = m.group(1), m.group(2)
    if not s_raw and not e_raw:
        return None
    if not s_raw:
        suffix = int(e_raw)
        if suffix <= 0:
            return None
        start = max(0, size - suffix)
        end = size - 1
    else:
        start = int(s_raw)
        end = int(e_raw) if e_raw else size - 1
    if start >= size or end < start:
        return None
    return start, min(end, size - 1)


def _xml_error(code: str, message: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<Error><Code>{xml_escape(code)}</Code>"
        f"<Message>{xml_escape(message)}</Message></Error>"
    ).encode("utf-8")


class Store:
    """Filesystem-backed bucket store with atomic object & multipart writes."""

    def __init__(self, root: pathlib.Path, bucket: str, access_key: str | None = None):
        self.root = root.resolve()
        self.bucket = bucket
        self.access_key = access_key
        self.objects = self.root / "objects" / bucket
        self.uploads = self.root / "uploads"
        self.objects.mkdir(parents=True, exist_ok=True)
        self.uploads.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def object_path(self, key: str) -> pathlib.Path:
        path = (self.objects / key).resolve()
        try:
            path.relative_to(self.objects)
        except ValueError as e:
            raise ValueError("key escapes bucket") from e
        return path

    def upload_dir(self, upload_id: str) -> pathlib.Path:
        if not _safe_upload_id(upload_id):
            raise ValueError("invalid upload id")
        return self.uploads / upload_id

    def create_multipart(self, key: str) -> str:
        upload_id = secrets.token_hex(16)
        udir = self.upload_dir(upload_id)
        udir.mkdir(parents=True, exist_ok=False)
        (udir / "meta.json").write_text(json.dumps({"key": key}), encoding="utf-8")
        return upload_id

    def _check_upload(self, upload_id: str, key: str) -> pathlib.Path | None:
        if not _safe_upload_id(upload_id):
            return None
        udir = self.uploads / upload_id
        meta = udir / "meta.json"
        if not meta.is_file():
            return None
        try:
            info = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if info.get("key") != key:
            return None
        return udir

    def put_part(
        self,
        upload_id: str,
        key: str,
        part_number: int,
        stream,
        length: int,
        expected_sha256_b64: str | None = None,
    ) -> tuple[str, str] | tuple[None, str]:
        """Write one multipart part, returning `(etag, sha256_b64)` or `(None, err_code)`."""
        udir = self._check_upload(upload_id, key)
        if udir is None:
            return None, "NoSuchUpload"
        if not 1 <= part_number <= 10000:
            return None, "InvalidArgument"

        part_path = udir / f"part-{part_number:05d}"
        tmp_path = udir / f"part-{part_number:05d}.tmp.{secrets.token_hex(4)}"
        md5 = hashlib.md5()
        sha = hashlib.sha256()
        remaining = length
        try:
            with tmp_path.open("wb") as out:
                while remaining > 0:
                    chunk = stream.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        tmp_path.unlink(missing_ok=True)
                        return None, "IncompleteBody"
                    out.write(chunk)
                    md5.update(chunk)
                    sha.update(chunk)
                    remaining -= len(chunk)
            sha_b64 = base64.b64encode(sha.digest()).decode("ascii")
            if expected_sha256_b64 is not None and sha_b64 != expected_sha256_b64.strip():
                tmp_path.unlink(missing_ok=True)
                return None, "BadDigest"
            etag = f'"{md5.hexdigest()}"'
            meta = {"number": part_number, "etag": etag, "sha256": sha_b64, "size": length}
            meta_tmp = udir / f"part-{part_number:05d}.json.tmp.{secrets.token_hex(4)}"
            meta_tmp.write_text(json.dumps(meta), encoding="utf-8")
            tmp_path.replace(part_path)
            meta_tmp.replace(udir / f"part-{part_number:05d}.json")
            return etag, sha_b64
        except OSError:
            tmp_path.unlink(missing_ok=True)
            return None, "InternalError"

    def list_parts(
        self, upload_id: str, key: str, marker: int = 0, max_parts: int = 1000
    ) -> tuple[list[dict], bool] | None:
        udir = self._check_upload(upload_id, key)
        if udir is None:
            return None
        found: list[dict] = []
        for meta_file in sorted(udir.glob("part-*.json")):
            try:
                item = json.loads(meta_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if item.get("number", 0) > marker:
                found.append(item)
        found.sort(key=lambda item: item["number"])
        truncated = len(found) > max_parts
        return found[:max_parts], truncated

    def complete_multipart(self, upload_id: str, key: str, xml_body: bytes) -> tuple[str | None, str]:
        udir = self._check_upload(upload_id, key)
        if udir is None:
            return None, "NoSuchUpload"
        try:
            root = ET.fromstring(xml_body)
        except ET.ParseError:
            return None, "MalformedXML"

        wanted: list[tuple[int, str, str | None]] = []
        for elem in root:
            if elem.tag.split("}")[-1] != "Part":
                continue
            num_txt = etag_txt = sha_txt = None
            for child in elem:
                tag = child.tag.split("}")[-1]
                text = (child.text or "").strip()
                if tag == "PartNumber":
                    num_txt = text
                elif tag == "ETag":
                    etag_txt = text
                elif tag == "ChecksumSHA256":
                    sha_txt = text
            if not num_txt or not num_txt.isdigit() or not etag_txt:
                return None, "MalformedXML"
            wanted.append((int(num_txt), etag_txt, sha_txt))

        if not wanted:
            return None, "MalformedXML"
        wanted.sort(key=lambda item: item[0])

        part_paths: list[pathlib.Path] = []
        etags_md5 = hashlib.md5()
        for num, want_etag, want_sha in wanted:
            p_path = udir / f"part-{num:05d}"
            m_path = udir / f"part-{num:05d}.json"
            if not p_path.is_file() or not m_path.is_file():
                return None, "InvalidPart"
            try:
                info = json.loads(m_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None, "InvalidPart"
            stored_etag = info.get("etag", "")
            if stored_etag.strip('"') != want_etag.strip('"'):
                return None, "InvalidPart"
            if want_sha and info.get("sha256") != want_sha:
                return None, "InvalidPart"
            etags_md5.update(bytes.fromhex(stored_etag.strip('"')))
            part_paths.append(p_path)

        target = self.object_path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_obj = target.parent / f".{target.name}.tmp.{secrets.token_hex(6)}"
        try:
            with tmp_obj.open("wb") as out:
                for p_path in part_paths:
                    with p_path.open("rb") as src:
                        shutil.copyfileobj(src, out, length=CHUNK_SIZE)
            with self._lock:
                tmp_obj.replace(target)
        except OSError:
            tmp_obj.unlink(missing_ok=True)
            return None, "InternalError"

        shutil.rmtree(udir, ignore_errors=True)
        return f'"{etags_md5.hexdigest()}-{len(part_paths)}"', ""

    def abort_multipart(self, upload_id: str, key: str) -> bool:
        udir = self._check_upload(upload_id, key)
        if udir is None:
            return False
        shutil.rmtree(udir, ignore_errors=True)
        return True

    def put_object(self, key: str, stream, length: int, if_none_match: str | None = None) -> tuple[str | None, int, str]:
        target = self.object_path(key)
        if if_none_match == "*" and target.is_file():
            # Drain small bodies so closing the connection doesn't trigger a TCP RST
            # before the client reads the 412 response.
            if 0 < length <= (64 << 10):
                left = length
                while left > 0:
                    chunk = stream.read(min(CHUNK_SIZE, left))
                    if not chunk:
                        break
                    left -= len(chunk)
            return None, 412, "PreconditionFailed"
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_obj = target.parent / f".{target.name}.tmp.{secrets.token_hex(6)}"
        md5 = hashlib.md5()
        remaining = length
        try:
            with tmp_obj.open("wb") as out:
                while remaining > 0:
                    chunk = stream.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        tmp_obj.unlink(missing_ok=True)
                        return None, 400, "IncompleteBody"
                    out.write(chunk)
                    md5.update(chunk)
                    remaining -= len(chunk)
            with self._lock:
                if if_none_match == "*" and target.is_file():
                    tmp_obj.unlink(missing_ok=True)
                    return None, 412, "PreconditionFailed"
                tmp_obj.replace(target)
            return f'"{md5.hexdigest()}"', 200, ""
        except OSError:
            tmp_obj.unlink(missing_ok=True)
            return None, 500, "InternalError"

    def delete_object(self, key: str) -> None:
        target = self.object_path(key)
        with self._lock:
            target.unlink(missing_ok=True)

    def list_objects(self, prefix: str = "", after: str | None = None, max_keys: int = 1000) -> tuple[list[tuple[str, int]], bool, str | None]:
        items: list[tuple[str, int]] = []
        if self.objects.is_dir():
            for path in self.objects.rglob("*"):
                if not path.is_file() or path.name.startswith("."):
                    continue
                rel = path.relative_to(self.objects).as_posix()
                if prefix and not rel.startswith(prefix):
                    continue
                if after is not None and rel <= after:
                    continue
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                items.append((rel, size))
        items.sort(key=lambda item: item[0])
        truncated = len(items) > max_keys
        page = items[:max_keys]
        next_token = page[-1][0] if truncated and page else None
        return page, truncated, next_token


class DevS3Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], store: Store, ssl_context: ssl.SSLContext | None = None):
        self.store = store
        self.ssl_context = ssl_context
        super().__init__(addr, Handler)

    def server_bind(self) -> None:
        # Bypass http.server.HTTPServer.server_bind()'s socket.getfqdn(host),
        # which runs a reverse-DNS PTR lookup on 10.77.0.1 and routinely blocks
        # for 10-30s on macOS mDNSResponder before listen() is ever called.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    def finish_request(self, request, client_address) -> None:
        if self.ssl_context is None:
            super().finish_request(request, client_address)
            return
        tls_sock = None
        try:
            request.settimeout(15.0)
            tls_sock = self.ssl_context.wrap_socket(request, server_side=True)
            tls_sock.settimeout(None)
        except (ssl.SSLError, OSError):
            # Plain TCP readiness probes or non-TLS/aborted peers disconnect cleanly
            # inside the worker thread without ever blocking accept().
            return
        try:
            super().finish_request(tls_sock, client_address)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                tls_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                tls_sock.close()
            except OSError:
                pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(f"dev_s3: {self.address_string()} - {fmt % args}\n")
        sys.stderr.flush()

    def _send_bytes(
        self,
        status: int,
        body: bytes = b"",
        content_type: str | None = None,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _send_error(self, status: int, code: str, message: str) -> None:
        self._send_bytes(status, _xml_error(code, message), "application/xml")

    def _split_target(self) -> tuple[str | None, str | None, dict[str, list[str]]]:
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        raw_path = parsed.path.lstrip("/")
        if "/" in raw_path:
            bucket, rest = raw_path.split("/", 1)
            key = _safe_key(rest) if rest else ""
        else:
            bucket, key = raw_path, ""
        return (bucket or None), key, query

    def _check_auth(self, query: dict[str, list[str]]) -> bool:
        """Require SigV4 query or Authorization header, matching configured access key if set."""
        store: Store = self.server.store  # type: ignore[attr-defined]
        auth = self.headers.get("Authorization", "")
        if auth.startswith("AWS4-HMAC-SHA256"):
            if store.access_key and f"Credential={store.access_key}/" not in auth:
                return False
            return True
        if "X-Amz-Signature" in query:
            if store.access_key:
                cred = (query.get("X-Amz-Credential") or [""])[0]
                if not cred.startswith(f"{store.access_key}/"):
                    return False
            return True
        return False

    def _content_length(self) -> int:
        raw = self.headers.get("Content-Length", "0")
        try:
            n = int(raw)
        except ValueError:
            return -1
        return n if n >= 0 else -1

    def do_GET(self) -> None:
        self._handle_get_or_head(head=False)

    def do_HEAD(self) -> None:
        self._handle_get_or_head(head=True)

    def _handle_get_or_head(self, head: bool) -> None:
        store: Store = self.server.store  # type: ignore[attr-defined]
        bucket, key, query = self._split_target()
        if not self._check_auth(query):
            self._send_error(403, "AccessDenied", "missing or invalid SigV4 credentials")
            return
        if bucket != store.bucket:
            self._send_error(404, "NoSuchBucket", "bucket not found")
            return

        # ListObjectsV2 on /<bucket>?list-type=2
        if not head and not key and (query.get("list-type") or [""])[0] == "2":
            prefix = (query.get("prefix") or [""])[0]
            after = (query.get("continuation-token") or [None])[0]
            try:
                max_keys = max(1, min(1000, int((query.get("max-keys") or ["1000"])[0])))
            except ValueError:
                max_keys = 1000
            page, truncated, next_token = store.list_objects(prefix=prefix, after=after, max_keys=max_keys)
            parts = [
                '<?xml version="1.0" encoding="UTF-8"?>',
                f'<ListBucketResult xmlns="{S3_XMLNS}">',
                f"<Name>{xml_escape(store.bucket)}</Name>",
                f"<Prefix>{xml_escape(prefix)}</Prefix>",
                f"<KeyCount>{len(page)}</KeyCount>",
                f"<MaxKeys>{max_keys}</MaxKeys>",
                f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>",
            ]
            if next_token is not None:
                parts.append(f"<NextContinuationToken>{xml_escape(next_token)}</NextContinuationToken>")
            for obj_key, size in page:
                parts.append(
                    f"<Contents><Key>{xml_escape(obj_key)}</Key><Size>{size}</Size></Contents>"
                )
            parts.append("</ListBucketResult>")
            self._send_bytes(200, "".join(parts).encode("utf-8"), "application/xml")
            return

        if key is None or key == "":
            self._send_error(400, "InvalidURI", "missing or invalid object key")
            return

        # ListParts: GET /<bucket>/<key>?uploadId=<id>
        if not head and "uploadId" in query:
            upload_id = query["uploadId"][0]
            try:
                marker = int((query.get("part-number-marker") or ["0"])[0])
                max_parts = max(1, min(1000, int((query.get("max-parts") or ["1000"])[0])))
            except ValueError:
                self._send_error(400, "InvalidArgument", "invalid part listing parameters")
                return
            listed = store.list_parts(upload_id, key, marker=marker, max_parts=max_parts)
            if listed is None:
                self._send_error(404, "NoSuchUpload", "multipart upload not found")
                return
            items, truncated = listed
            xml = [
                '<?xml version="1.0" encoding="UTF-8"?>',
                f'<ListPartsResult xmlns="{S3_XMLNS}">',
                f"<Bucket>{xml_escape(store.bucket)}</Bucket>",
                f"<Key>{xml_escape(key)}</Key>",
                f"<UploadId>{xml_escape(upload_id)}</UploadId>",
                f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>",
            ]
            for item in items:
                xml.append(
                    "<Part>"
                    f"<PartNumber>{item['number']}</PartNumber>"
                    f"<ETag>{xml_escape(item['etag'])}</ETag>"
                    f"<ChecksumSHA256>{xml_escape(item['sha256'])}</ChecksumSHA256>"
                    f"<Size>{item['size']}</Size>"
                    "</Part>"
                )
            xml.append("</ListPartsResult>")
            self._send_bytes(200, "".join(xml).encode("utf-8"), "application/xml")
            return

        # GetObject / HeadObject
        target = store.object_path(key)
        if not target.is_file():
            self._send_error(404, "NoSuchKey", "object not found")
            return
        size = target.stat().st_size
        range_hdr = self.headers.get("Range")
        if range_hdr and not head:
            span = _parse_range(range_hdr, size)
            if span is None:
                self._send_bytes(
                    416,
                    _xml_error("InvalidRange", "requested range not satisfiable"),
                    "application/xml",
                    [("Content-Range", f"bytes */{size}")],
                )
                return
            start, end = span
            length = end - start + 1
            self.send_response(206)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.send_header("Content-Length", str(length))
            self.send_header("Connection", "close")
            self.end_headers()
            with target.open("rb") as f:
                f.seek(start)
                left = length
                while left > 0:
                    buf = f.read(min(CHUNK_SIZE, left))
                    if not buf:
                        break
                    self.wfile.write(buf)
                    left -= len(buf)
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(size))
        self.send_header("Connection", "close")
        self.end_headers()
        if not head:
            with target.open("rb") as f:
                while buf := f.read(CHUNK_SIZE):
                    self.wfile.write(buf)

    def do_POST(self) -> None:
        store: Store = self.server.store  # type: ignore[attr-defined]
        bucket, key, query = self._split_target()
        if not self._check_auth(query):
            self._send_error(403, "AccessDenied", "missing or invalid SigV4 credentials")
            return
        if bucket != store.bucket:
            self._send_error(404, "NoSuchBucket", "bucket not found")
            return
        if not key:
            self._send_error(400, "InvalidURI", "missing or invalid object key")
            return

        # CreateMultipartUpload: POST /<bucket>/<key>?uploads
        if "uploads" in query:
            length = self._content_length()
            if length > 0:
                self.rfile.read(length)
            upload_id = store.create_multipart(key)
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<InitiateMultipartUploadResult xmlns="{S3_XMLNS}">'
                f"<Bucket>{xml_escape(store.bucket)}</Bucket>"
                f"<Key>{xml_escape(key)}</Key>"
                f"<UploadId>{xml_escape(upload_id)}</UploadId>"
                "</InitiateMultipartUploadResult>"
            ).encode("utf-8")
            self._send_bytes(200, body, "application/xml")
            return

        # CompleteMultipartUpload: POST /<bucket>/<key>?uploadId=<id>
        if "uploadId" in query:
            length = self._content_length()
            if length < 0 or length > (16 << 20):
                self._send_error(400, "InvalidRequest", "invalid complete body length")
                return
            xml_body = self.rfile.read(length)
            etag, err = store.complete_multipart(query["uploadId"][0], key, xml_body)
            if etag is None:
                status = 404 if err == "NoSuchUpload" else 400
                self._send_error(status, err, "could not complete multipart upload")
                return
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<CompleteMultipartUploadResult xmlns="{S3_XMLNS}">'
                f"<Bucket>{xml_escape(store.bucket)}</Bucket>"
                f"<Key>{xml_escape(key)}</Key>"
                f"<ETag>{xml_escape(etag)}</ETag>"
                "</CompleteMultipartUploadResult>"
            ).encode("utf-8")
            self._send_bytes(200, body, "application/xml")
            return

        self._send_error(400, "InvalidRequest", "unsupported POST operation")

    def do_PUT(self) -> None:
        store: Store = self.server.store  # type: ignore[attr-defined]
        bucket, key, query = self._split_target()
        if not self._check_auth(query):
            self._send_error(403, "AccessDenied", "missing or invalid SigV4 credentials")
            return
        if bucket != store.bucket:
            self._send_error(404, "NoSuchBucket", "bucket not found")
            return
        if not key:
            self._send_error(400, "InvalidURI", "missing or invalid object key")
            return

        length = self._content_length()
        if length < 0:
            self._send_error(411, "MissingContentLength", "Content-Length required")
            return

        # UploadPart: PUT /<bucket>/<key>?partNumber=N&uploadId=ID
        if "uploadId" in query and "partNumber" in query:
            try:
                part_num = int(query["partNumber"][0])
            except ValueError:
                self._send_error(400, "InvalidArgument", "invalid partNumber")
                return
            expected_sha = self.headers.get("x-amz-checksum-sha256")
            etag, result = store.put_part(
                query["uploadId"][0], key, part_num, self.rfile, length, expected_sha
            )
            if etag is None:
                status = 404 if result == "NoSuchUpload" else 400
                self._send_error(status, result, "part upload rejected")
                return
            self._send_bytes(
                200,
                b"",
                extra_headers=[("ETag", etag), ("x-amz-checksum-sha256", result)],
            )
            return

        # PutObject: PUT /<bucket>/<key>
        etag, status, err = store.put_object(
            key, self.rfile, length, if_none_match=self.headers.get("If-None-Match")
        )
        if etag is None:
            self._send_error(status, err, "put failed")
            return
        self._send_bytes(200, b"", extra_headers=[("ETag", etag)])

    def do_DELETE(self) -> None:
        store: Store = self.server.store  # type: ignore[attr-defined]
        bucket, key, query = self._split_target()
        if not self._check_auth(query):
            self._send_error(403, "AccessDenied", "missing or invalid SigV4 credentials")
            return
        if bucket != store.bucket:
            self._send_error(404, "NoSuchBucket", "bucket not found")
            return
        if not key:
            self._send_error(400, "InvalidURI", "missing or invalid object key")
            return

        if "uploadId" in query:
            store.abort_multipart(query["uploadId"][0], key)
            self._send_bytes(204)
            return

        store.delete_object(key)
        self._send_bytes(204)


def make_ssl_context(cert: pathlib.Path, key: pathlib.Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return ctx


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="10.77.0.1", help="address to listen on (default: 10.77.0.1)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"TLS port (default: {DEFAULT_PORT})")
    ap.add_argument("--dir", type=pathlib.Path, required=True, help="data directory for bucket objects")
    ap.add_argument("--bucket", default=DEFAULT_BUCKET, help=f"bucket name (default: {DEFAULT_BUCKET})")
    ap.add_argument("--cert", type=pathlib.Path, required=True, help="TLS server certificate PEM")
    ap.add_argument("--key", type=pathlib.Path, required=True, help="TLS server private key PEM")
    ap.add_argument("--access-key", help="optional SigV4 access key to require")
    args = ap.parse_args(argv)

    try:
        store = Store(args.dir, args.bucket, access_key=args.access_key)
        ctx = make_ssl_context(args.cert, args.key)
        server = DevS3Server((args.bind, args.port), store, ssl_context=ctx)
    except Exception:
        traceback.print_exc(file=sys.stderr)
        sys.stderr.flush()
        return 1

    def _stop(_sig, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    sys.stderr.write(f"dev_s3: serving https://{args.bind}:{args.port}/{args.bucket} at {args.dir}\n")
    sys.stderr.flush()
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
