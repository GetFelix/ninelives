"""Tests for scripts/dev_s3.py: local HTTPS S3 object store for dev clusters."""
from __future__ import annotations

import base64
import hashlib
import http.client
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import dev_s3  # noqa: E402


def _make_self_signed_tls(directory: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    key = directory / "server.key"
    cert = directory / "server.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class TestDevS3(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._td.name)
        self.cert, self.key = _make_self_signed_tls(self.root)
        self.store = dev_s3.Store(self.root / "data", "ninelives", access_key="dev-key")
        ctx = dev_s3.make_ssl_context(self.cert, self.key)
        self.server = dev_s3.DevS3Server(("127.0.0.1", 0), self.store, ssl_context=ctx)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.client_ctx = ssl.create_default_context(cafile=str(self.cert))

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)
        self._td.cleanup()

    def _req(self, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.client_ctx, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def test_multipart_upload_list_complete_range_and_delete(self) -> None:
        sig = "X-Amz-Credential=dev-key/20261231/us-east-1/s3/aws4_request&X-Amz-Signature=deadbeef"
        key = "ninelives/images/system/abc123"

        # Unauthenticated request is rejected.
        st, _, _ = self._req("POST", f"/ninelives/{key}?uploads")
        self.assertEqual(st, 403)

        # CreateMultipartUpload
        st, _, body = self._req(
            "POST",
            f"/ninelives/{key}?uploads=&{sig}",
            headers={"x-amz-checksum-algorithm": "SHA256"},
        )
        self.assertEqual(st, 200, body)
        self.assertIn(b"<InitiateMultipartUploadResult", body)
        root = ET.fromstring(body)
        upload_id = root.findtext(f"{{{dev_s3.S3_XMLNS}}}UploadId")
        self.assertTrue(upload_id)

        part1 = b"A" * 8192
        part2 = b"B" * 4096
        sha1 = base64.b64encode(hashlib.sha256(part1).digest()).decode()
        sha2 = base64.b64encode(hashlib.sha256(part2).digest()).decode()

        # Bad checksum is rejected with 400 BadDigest.
        st, _, err = self._req(
            "PUT",
            f"/ninelives/{key}?partNumber=1&uploadId={upload_id}&{sig}",
            body=part1,
            headers={"x-amz-checksum-sha256": sha2},
        )
        self.assertEqual(st, 400)
        self.assertIn(b"BadDigest", err)

        # UploadPart 1 & 2
        st, hdr1, _ = self._req(
            "PUT",
            f"/ninelives/{key}?partNumber=1&uploadId={upload_id}&{sig}",
            body=part1,
            headers={"x-amz-checksum-sha256": sha1},
        )
        self.assertEqual(st, 200)
        etag1 = hdr1.get("ETag")
        self.assertTrue(etag1)

        st, hdr2, _ = self._req(
            "PUT",
            f"/ninelives/{key}?partNumber=2&uploadId={upload_id}&{sig}",
            body=part2,
            headers={"x-amz-checksum-sha256": sha2},
        )
        self.assertEqual(st, 200)
        etag2 = hdr2.get("ETag")
        self.assertTrue(etag2)

        # ListParts
        st, _, body = self._req(
            "GET",
            f"/ninelives/{key}?max-parts=1000&part-number-marker=0&uploadId={upload_id}&{sig}",
        )
        self.assertEqual(st, 200)
        self.assertIn(b"<ListPartsResult", body)
        self.assertIn(sha1.encode(), body)
        self.assertIn(sha2.encode(), body)

        # CompleteMultipartUpload
        complete_xml = (
            "<CompleteMultipartUpload>"
            f"<Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag><ChecksumSHA256>{sha1}</ChecksumSHA256></Part>"
            f"<Part><PartNumber>2</PartNumber><ETag>{etag2}</ETag><ChecksumSHA256>{sha2}</ChecksumSHA256></Part>"
            "</CompleteMultipartUpload>"
        ).encode("utf-8")
        st, _, body = self._req(
            "POST",
            f"/ninelives/{key}?uploadId={upload_id}&{sig}",
            body=complete_xml,
        )
        self.assertEqual(st, 200, body)
        self.assertIn(b"<CompleteMultipartUploadResult", body)

        # Range GET (206 Partial Content), as nl-backup image-fetch uses.
        st, hdr, data = self._req(
            "GET",
            f"/ninelives/{key}?{sig}",
            headers={"Range": "bytes=8190-8195"},
        )
        self.assertEqual(st, 206)
        self.assertEqual(data, b"AABBBB")
        self.assertEqual(hdr.get("Content-Range"), "bytes 8190-8195/12288")

        # Full GET & HEAD
        st, _, data = self._req("GET", f"/ninelives/{key}?{sig}")
        self.assertEqual(st, 200)
        self.assertEqual(data, part1 + part2)

        st, hdr, data = self._req("HEAD", f"/ninelives/{key}?{sig}")
        self.assertEqual(st, 200)
        self.assertEqual(hdr.get("Content-Length"), str(len(part1) + len(part2)))
        self.assertEqual(data, b"")

        # DELETE
        st, _, _ = self._req("DELETE", f"/ninelives/{key}?{sig}")
        self.assertEqual(st, 204)
        st, _, _ = self._req("GET", f"/ninelives/{key}?{sig}")
        self.assertEqual(st, 404)

    def test_put_if_none_match_and_list_v2(self) -> None:
        auth = {"Authorization": "AWS4-HMAC-SHA256 Credential=dev-key/20261231/us-east-1/s3/aws4_request"}
        st, _, _ = self._req("PUT", "/ninelives/repo/config", body=b"v1", headers={**auth, "If-None-Match": "*"})
        self.assertEqual(st, 200)
        st, _, _ = self._req("PUT", "/ninelives/repo/config", body=b"v2", headers={**auth, "If-None-Match": "*"})
        self.assertEqual(st, 412)
        st, _, _ = self._req("PUT", "/ninelives/repo/chunks/aa", body=b"chunk", headers=auth)
        self.assertEqual(st, 200)

        st, _, body = self._req("GET", "/ninelives?list-type=2&prefix=repo/&max-keys=10", headers=auth)
        self.assertEqual(st, 200)
        self.assertIn(b"<Key>repo/chunks/aa</Key>", body)
        self.assertIn(b"<Key>repo/config</Key>", body)

    def test_rejects_traversal_and_wrong_access_key(self) -> None:
        bad_auth = {"Authorization": "AWS4-HMAC-SHA256 Credential=wrong/20261231/us-east-1/s3/aws4_request"}
        st, _, _ = self._req("GET", "/ninelives/a", headers=bad_auth)
        self.assertEqual(st, 403)
        good_auth = {"Authorization": "AWS4-HMAC-SHA256 Credential=dev-key/20261231/us-east-1/s3/aws4_request"}
        st, _, _ = self._req("GET", "/ninelives/..%2Fescape", headers=good_auth)
        self.assertEqual(st, 400)

    def test_server_bind_skips_reverse_dns_getfqdn(self) -> None:
        import socket
        from unittest import mock

        ctx = dev_s3.make_ssl_context(self.cert, self.key)
        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("must not call getfqdn")):
            srv = dev_s3.DevS3Server(("127.0.0.1", 0), self.store, ssl_context=ctx)
            try:
                self.assertEqual(srv.server_name, "127.0.0.1")
                self.assertGreater(srv.server_port, 0)
            finally:
                srv.server_close()

    def test_plain_tcp_probe_and_non_tls_client_do_not_stall_server(self) -> None:
        import socket

        # Readiness probe: open plain TCP connection and close without TLS ClientHello.
        with socket.create_connection(("127.0.0.1", self.port), timeout=2):
            pass
        # Non-TLS client sending plaintext bytes.
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        # Subsequent real HTTPS request still succeeds cleanly.
        auth = {"Authorization": "AWS4-HMAC-SHA256 Credential=dev-key/20261231/us-east-1/s3/aws4_request"}
        st, _, _ = self._req("PUT", "/ninelives/probe/ok", body=b"ok", headers=auth)
        self.assertEqual(st, 200)
        st, _, data = self._req("GET", "/ninelives/probe/ok", headers=auth)
        self.assertEqual(st, 200)
        self.assertEqual(data, b"ok")


if __name__ == "__main__":
    unittest.main()
