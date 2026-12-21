# Tests for pyasn.convert_asdot_to_32bit_asn (asdot parsing, RFC 5396).
from unittest import TestCase

from pyasn import pyasn


class TestAsdot(TestCase):
    def test_valid_asdot(self):
        self.assertEqual(pyasn.convert_asdot_to_32bit_asn("AS123"), 123)
        self.assertEqual(pyasn.convert_asdot_to_32bit_asn("as123"), 123)
        self.assertEqual(pyasn.convert_asdot_to_32bit_asn("AS1.234"), 65536 + 234)
        self.assertEqual(pyasn.convert_asdot_to_32bit_asn("As1.0"), 65536)

    def test_roundtrip(self):
        for asn in (1, 65535, 65536, 4200000000):
            asdot = pyasn.convert_32bit_to_asdot_asn_format(asn)
            self.assertEqual(pyasn.convert_asdot_to_32bit_asn(asdot), asn)

    def test_invalid_asdot_raises_valueerror(self):
        for bad in ("A", "AS", "ASx", "AS1.", "AS.5", "xxAS123", "AS12abc", "AS1.2.3", "S123", "123"):
            with self.assertRaises(ValueError, msg=bad):
                pyasn.convert_asdot_to_32bit_asn(bad)
