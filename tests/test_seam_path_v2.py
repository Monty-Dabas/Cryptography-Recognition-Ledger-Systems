"""Offline synthetic tests for the exact lifted path and ML-DSA adapter."""
import itertools
import json
import unittest
from dataclasses import replace
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from crypto_native_ledger_pro.seam_path_v2 import (
    SeamPath, encode_path, decode_path, sign_path, verify_path,
)


class SeamPathTests(unittest.TestCase):
    def path(self, phases, connection=()):
        return SeamPath(phases, connection, 8, "synthetic", "record-1", "0"*64)

    def test_prior_collision_and_winding(self):
        a = self.path((0,1,2),(1,-1))
        b = self.path((0,2,4),(3,-3))
        self.assertNotEqual(encode_path(a), encode_path(b))
        for path in (a,b,self.path((0,8,0)),self.path((0,0,0)),self.path((-9,-8,-7))):
            self.assertEqual(decode_path(encode_path(path)), path)

    def test_exhaustive_finite_path_roundtrip_and_distinction(self):
        seen = set()
        for length in range(1,5):
            for phases in itertools.product(range(-2,3), repeat=length):
                for n in range(3):
                    for steps in itertools.product((-1,0,1), repeat=n):
                        path = self.path(phases,steps)
                        data = encode_path(path)
                        self.assertNotIn(data, seen)
                        seen.add(data)
                        self.assertEqual(decode_path(data),path)
        self.assertEqual(len(seen),10140)

    def test_mldsa_integrity_and_context(self):
        key = mldsa.MLDSA65PrivateKey.generate()
        other = mldsa.MLDSA65PrivateKey.generate()
        p = self.path((0,1,2),(1,-1))
        data,sig = sign_path(key,p)
        kw = dict(expected_scope=p.scope,expected_record_id=p.record_id,
                  expected_payload_anchor=p.payload_anchor)
        self.assertEqual(verify_path(key.public_key(),data,sig,**kw),p)
        for changed in (replace(p,phase_ticks=(0,2,4)),replace(p,connection_ticks=(2,-2))):
            with self.assertRaises(InvalidSignature):
                verify_path(key.public_key(),encode_path(changed),sig,**kw)
        with self.assertRaises(InvalidSignature):
            verify_path(other.public_key(),data,sig,**kw)
        with self.assertRaises(InvalidSignature):
            verify_path(key.public_key(),data,bytes([sig[0]^1])+sig[1:],**kw)
        with self.assertRaises(ValueError):
            verify_path(key.public_key(),data,sig,**dict(kw,expected_record_id="other"))
        changed = json.loads(data);changed["visible"]["end_phase"] ^= 1
        with self.assertRaises(ValueError):
            decode_path(json.dumps(changed,sort_keys=True,separators=(",",":")).encode())

    def test_invalid_and_noncanonical(self):
        for p in ((),(True,),(1.0,),(2**31,)):
            with self.assertRaises(ValueError):
                self.path(p)
        data = encode_path(self.path((0,)))
        for bad in (data+b" ",data[:-1],b"{}",b"null",b"[]"):
            with self.assertRaises(ValueError):
                decode_path(bad)


if __name__ == "__main__":
    unittest.main()
