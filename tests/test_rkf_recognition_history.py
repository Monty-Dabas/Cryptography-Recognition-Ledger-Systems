"""Interface tests on the actual signed ledger, with no change to evidence."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from crypto_native_ledger_pro.ledger import CryptoNativeLedger, VerificationError, load_secret

ROOT = Path(__file__).resolve().parents[1]
# The repository's published demonstration secret is for this fixture only.
DEMO = ROOT / "CRYPTO_NATIVE_LEDGER_PRO_EVIDENCE/demo-ledger.jsonl"
DEMO_SECRET = "b64:Y3J5cHRvLW5hdGl2ZS1sZWRnZXItcHJvLWRlbW8tc2VjcmV0LTIwMjY"


@unittest.skipUnless(os.environ.get("CRYPTO_RKF_ROOT"), "explicit pinned RKF checkout required")
class TestRecognitionHistory(unittest.TestCase):
    def setUp(self):
        self.rkf = Path(os.environ["CRYPTO_RKF_ROOT"]).resolve()

    def test_existing_verified_demo(self):
        original = DEMO.read_bytes()
        ledger = CryptoNativeLedger(DEMO, load_secret(DEMO_SECRET))
        for width, sequence, values in ((3,[1,2,3],[124,125,134]),
                                         (2,[2,3],[125,134]),(1,[3],[134])):
            report = ledger.recognition_history(self.rkf, width)
            self.assertEqual(report["verification"], ledger.verify_chain())
            h = report["recognition_history"]
            self.assertEqual(h["sequence_window"], sequence)
            self.assertEqual(h["residue_bits_by_sequence"], values)
            self.assertEqual(h["initial_residue_bits"], values[0])
            self.assertEqual(h["latest_residue_bits"], values[-1])
            self.assertEqual(h["adjacent_changes_bits"], [b-a for a,b in zip(values,values[1:])])
            self.assertEqual(h["net_change_bits"], values[-1]-values[0])
        self.assertEqual(original, DEMO.read_bytes())
        args = [sys.executable, "-B", "-m", "crypto_native_ledger_pro.cli", "verify",
                "--ledger", str(DEMO), "--secret", DEMO_SECRET]
        legacy = json.loads(subprocess.check_output(args,cwd=ROOT))
        new = json.loads(subprocess.check_output(args+["--rkf-checkout",str(self.rkf),
                                                      "--residue-window","3"],cwd=ROOT))
        self.assertEqual(legacy,new["verification"])

    def test_same_endpoints_different_paths_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            ledgers = [CryptoNativeLedger(Path(d)/f"{i}.jsonl", b"local-test-only") for i in range(2)]
            reports=[]
            for i,ledger in enumerate(ledgers):
                for payload in ("start", f"middle-{i}", "end"):
                    ledger.append(payload,"template","phase",observed="fixed-reference")
                reports.append(ledger.recognition_history(self.rkf)["recognition_history"])
            a,b=reports
            self.assertEqual(a["net_change_bits"],b["net_change_bits"])
            self.assertEqual(a["latest_residue_bits"],b["latest_residue_bits"])
            self.assertNotEqual(a["adjacent_changes_bits"], b["adjacent_changes_bits"])
            # The projection is not an authentication substitute: with the
            # default observed=payload, this particular metric cancels root
            # and cannot distinguish different payloads under fixed context.
            blind=CryptoNativeLedger(Path(d)/"blind.jsonl",b"local-test-only")
            first=blind.append("one","template","phase")
            second=blind.append("two","template","phase")
            self.assertNotEqual(first.root_hash,second.root_hash)
            self.assertEqual(blind.recognition_history(self.rkf)["recognition_history"]
                             ["adjacent_changes_bits"],[0])
            # An unverified snapshot must never reach the engine.
            lines=ledgers[0].path.read_text().splitlines()
            bad=json.loads(lines[0]);bad["metadata"]["tampered"]=True
            lines[0]=json.dumps(bad)
            ledgers[0].path.write_text("\n".join(lines)+"\n")
            with self.assertRaises(VerificationError):
                ledgers[0].recognition_history(Path(d)/"missing-rkf")

    def test_empty_and_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            ledger=CryptoNativeLedger(Path(d)/"empty.jsonl", b"local-test-only")
            self.assertEqual(ledger.recognition_history(self.rkf)["recognition_history"]
                             ["residue_bits_by_sequence"], [])
            for width in (0,33,True):
                with self.assertRaises(ValueError):
                    ledger.recognition_history(self.rkf,width)
            with self.assertRaises(FileNotFoundError):
                ledger.recognition_history(Path(d)/"missing")
            for i in range(33):
                ledger.append(str(i),"template","phase")
            result=ledger.recognition_history(self.rkf,32)
            self.assertEqual(result["recognition_history"]["sequence_window"],list(range(2,34)))
            self.assertEqual(result["verification"]["records"],33)


if __name__ == "__main__":
    unittest.main()
