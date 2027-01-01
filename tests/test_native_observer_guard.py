import itertools
import unittest
from crypto_native_ledger_pro.native_observer_guard import (
    I,K,R,RK,mul,inverse,prefix_records,relative_observer_memory,
    compare_observer_paths,change_reference
)


class NativeObserverGuardTests(unittest.TestCase):
    def test_native_algebra_and_inverse(self):
        minus_i=tuple(-x for x in I)
        self.assertEqual(mul(R,R),minus_i)
        self.assertEqual(mul(K,K),I)
        self.assertEqual(mul(K,R),tuple(-x for x in RK))
        for x in (I,K,R,RK,(2,1,1,0)):
            self.assertEqual(mul(x,inverse(x)),I)
            self.assertEqual(mul(inverse(x),x),I)

    def test_cancelled_loop_and_reference_control(self):
        a=(I,I)
        b=(R,inverse(R))
        self.assertEqual(prefix_records(a)[-1],prefix_records(b)[-1])
        self.assertNotEqual(relative_observer_memory(a,b)[0],I)
        self.assertEqual(compare_observer_paths(a,b),"HOLD_OBSERVED_INTERVENTION")
        gauge=((2,1,0,0),R,K)
        ga,gb=change_reference(a,gauge),change_reference(b,gauge)
        residues=relative_observer_memory(a,b)
        self.assertEqual(relative_observer_memory(ga,gb),
                         tuple(mul(mul(inverse(gauge[0]),x),gauge[0]) for x in residues))
        self.assertEqual(compare_observer_paths(ga,gb),"HOLD_OBSERVED_INTERVENTION")
        self.assertEqual(compare_observer_paths(ga,ga),"MATCH")

    def test_finite_observer_substitution_campaign(self):
        alphabet=(I,K,R,RK)
        positives=negatives=0
        for seq in itertools.product(alphabet,repeat=4):
            self.assertEqual(compare_observer_paths(seq,seq),"MATCH")
            positives+=1
            for i in range(4):
                for x in alphabet:
                    if x==seq[i]:continue
                    changed=seq[:i]+(x,)+seq[i+1:]
                    self.assertEqual(compare_observer_paths(seq,changed),"HOLD_OBSERVED_INTERVENTION")
                    negatives+=1
        self.assertEqual((positives,negatives),(256,3072))

    def test_refusals(self):
        self.assertEqual(compare_observer_paths((I,),(I,K)),"HOLD_EVENT_SCHEDULE_MISMATCH")
        with self.assertRaises(ValueError):
            compare_observer_paths(((0,0,0,0),),(I,))
        with self.assertRaises(ValueError):
            compare_observer_paths(((1.0,0,0,0),),(I,))


if __name__=="__main__":
    unittest.main()
