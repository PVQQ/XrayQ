import base64
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.parse
import zipfile

import lab


def vector(data):
    return len(data).to_bytes(2, 'big') + data


def hello(grease, order, share, name=b"example.invalid"):
    exts = {
        0: vector(b"\x00" + vector(name)),
        10: vector(grease + b"\x11\xec\x00\x1d"),
        51: vector(share + vector(b"synthetic")),
    }
    params = b"".join(i.to_bytes(2, "big") + vector(exts[i]) for i in order)
    return bytes(34) + b"\x00" + vector(grease + b"\x13\x01") + b"\x01\x00" + vector(params)


class TestVisionLab(unittest.TestCase):
    @patch("lab.platform.machine", return_value="x86_64")
    @patch("lab.platform.system", return_value="Linux")
    def test_latest_package(self, *_):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("xrayq", b"test executable")
        data = buf.getvalue()
        digest = hashlib.sha256(data).hexdigest().encode()
        checksum = digest + b"  XrayQ-linux-64.zip\n"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with patch.object(lab, "download") as request:
                for owner in (None, "../invalid", "bad/name", "-owner", "owner-", "x" * 40):
                    with self.assertRaises(SystemExit):
                        lab.binary(folder, None, owner)
                request.assert_not_called()
            for bad in (b"", checksum + checksum, checksum.replace(b"64.zip", b"other.zip")):
                with patch.object(lab, "download", return_value=bad), self.assertRaises(SystemExit):
                    lab.binary(folder, None, "test-org")
            with patch.object(lab, "download", side_effect=[checksum, data + b"changed"]), self.assertRaises(SystemExit):
                lab.binary(folder, None, "test-org")
            self.assertFalse((folder / "xrayq").exists())
            with patch.object(lab, "download", side_effect=[checksum, data]) as fetch:
                exe = lab.binary(folder, None, "test-org")
                self.assertEqual(exe.read_bytes(), b"test executable")
                self.assertEqual(lab.binary(folder, exe), exe)
                urls = [call.args[0] for call in fetch.call_args_list]
                url = "https://github.com/test-org/XrayQ/releases/latest/download/XrayQ-linux-64.zip"
                self.assertEqual(urls, [url + ".sha256", url])

    def test_https_redirect(self):
        with self.assertRaises(SystemExit):
            lab.HTTPSRedirect().redirect_request(None, None, 302, "", {}, "http://invalid.test/")

    def test_summary(self):
        a = hello(b"\x1a\x1a", [0, 10, 51], b"\x00\x1d")
        b = hello(b"\x2a\x2a", [51, 0, 10], b"\x00\x1d")
        c = hello(b"\x2a\x2a", [51, 0, 10], b"\x11\xec")
        name = "example.invalid"
        self.assertEqual(lab.summarize(a, name), lab.summarize(b, name))
        self.assertNotEqual(lab.summarize(b, name), lab.summarize(c, name))
        self.assertNotIn(name, lab.summarize(a, name))
        self.assertNotIn("synthetic", lab.summarize(a, name))
        for invalid in [b"", a[:-1], a[:20], c[:40]]:
            with self.assertRaises(ValueError):
                lab.summarize(invalid, name)
        with self.assertRaises(ValueError):
            lab.summarize(a, "other.invalid")

    def test_server_hello(self):
        def hello(group, key):
            fields = b"\x00\x2b" + vector(b"\x03\x04") + b"\x00\x33" + vector(group + key)
            body = bytes(34) + b"\x00\x13\x01\x00" + vector(fields)
            return b"\x02" + len(body).to_bytes(3, "big") + body

        def record(data):
            return b"\x16\x03\x03" + vector(data)

        for group in (4588, 29):
            message = hello(group.to_bytes(2, "big"), vector(b"synthetic"))
            first, last = record(message[:12]), record(message[12:])
            observer = lab.ServerObserver()
            for b in first + last[:-1]:
                self.assertIsNone(observer.feed(bytes([b])))
            self.assertEqual(observer.feed(last[-1:] + b"trailing"), f"SERVER_HELLO selected_group={group}")
        retry = record(hello(b"\x00\x1d", b""))
        self.assertEqual(lab.ServerObserver().feed(retry), "HELLO_RETRY_REQUEST")
        for invalid in [record(hello(b"\x00\x1d", b"\x00\x09bad")), record(b"\x01"),
                        b"\x15\x03\x03\x00\x02xx", b"\x16\x03\x03\xff\xff"]:
            with self.assertRaises(ValueError):
                lab.ServerObserver().feed(invalid)

    def test_feed(self):
        raw = lab.subscription("127.0.0.1:18443", "id", "name", "public", "abcdef")
        lines = base64.b64decode(raw).decode().splitlines()
        self.assertEqual(len(lines), 3)
        for row, fp in zip(lines, [None, "chrome", "safari"]):
            credentials, params = row[8:].split("?")
            self.assertEqual(base64.b64decode(credentials), b"auto:id@127.0.0.1:18443")
            settings = dict(urllib.parse.parse_qsl(params))
            self.assertEqual(settings.get("fp"), fp)
            self.assertEqual(settings["xtls"], "2")


if __name__ == "__main__":
    unittest.main()
