from __future__ import annotations

import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import castreg  # noqa: E402


class CastregTests(unittest.TestCase):
    def _run(self, *argv: str, reply: object) -> tuple[int, str, str]:
        """Run the command with ``reply`` as the body of every response, or as its error."""
        response = mock.MagicMock()
        read = response.__enter__.return_value.read
        if isinstance(reply, Exception):
            read.side_effect = reply
        else:
            read.return_value = b")]}'\n" + json.dumps(reply).encode()
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(castreg.urllib.request, "urlopen", return_value=response),
            mock.patch.object(sys, "argv", ["castreg.py", *argv]),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            return castreg.main(), out.getvalue(), err.getvalue()

    def test_failed_lookups_are_reported(self) -> None:
        for argv in (("app", "CA5E8412"), ("baseconfig",)):
            for reply in (TimeoutError("timed out"), ["no object"]):
                status, _out, err = self._run(*argv, reply=reply)
                self.assertEqual(status, 1)
                self.assertIn("lookup failed", err)

    def test_scan_fails_only_if_every_lookup_fails(self) -> None:
        for flags in ((), ("--json",)):
            self.assertEqual(self._run("scan", *flags, reply=TimeoutError("timed out"))[0], 1)
            self.assertEqual(self._run("scan", *flags, reply={"display_name": "x"})[0], 0)

    def test_scan_keeps_the_order_of_the_ids(self) -> None:
        _status, out, _err = self._run("scan", "bb", "aa", "cc", reply={"display_name": "x"})
        self.assertEqual([line[:2] for line in out.splitlines()[2:]], ["BB", "AA", "CC"])

    def test_registry_text_cannot_control_the_terminal(self) -> None:
        reply = {"display_name": "Caf\u00e9\x1b[2J", "whitelisting": None}
        for argv in (("app", "aa"), ("app", "aa", "--raw"), ("scan", "aa"), ("scan", "--json")):
            status, out, _err = self._run(*argv, reply=reply)
            self.assertEqual(status, 0)
            self.assertNotIn("\x1b", out)


if __name__ == "__main__":
    unittest.main()
