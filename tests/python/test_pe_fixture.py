import importlib.util
import unittest
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "scripts"
    / "validate_pe_fixture.py"
)

SPEC = importlib.util.spec_from_file_location(
    "validate_pe_fixture",
    SCRIPT,
)

if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Cannot load PE fixture validation helper")

MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class PEFixtureValidationTests(unittest.TestCase):
    def test_pe32_rva_mapping(self):
        section = MODULE.Section(0x1000, 0x1000, 0x200, 0x1000)
        self.assertEqual(
            MODULE.rva_to_offset(0x10C0, section),
            0x2C0,
        )

    def test_pe32_plus_uses_eight_byte_thunks(self):
        MODULE.validate_thunk_table(0x400, 8, 2, 0x500)

    def test_pe32_uses_four_byte_thunks(self):
        MODULE.validate_thunk_table(0x400, 4, 2, 0x500)

    def test_pe32_ordinal_flag(self):
        self.assertTrue(
            MODULE.validate_ordinal(0x80000007, 4)
        )

    def test_pe32_plus_ordinal_flag(self):
        self.assertTrue(
            MODULE.validate_ordinal(
                0x8000000000000007,
                8,
            )
        )

    def test_named_import_is_not_ordinal(self):
        self.assertFalse(
            MODULE.validate_ordinal(0x10C0, 4)
        )

    def test_rejects_invalid_thunk_width(self):
        with self.assertRaises(ValueError):
            MODULE.validate_thunk_table(0x100, 2, 1, 0x500)

    def test_rejects_out_of_bounds_thunk_table(self):
        with self.assertRaises(ValueError):
            MODULE.validate_thunk_table(0x4F8, 8, 2, 0x500)

    def test_rejects_unbacked_rva(self):
        section = MODULE.Section(0x1000, 0x1000, 0x200, 0x1000)

        with self.assertRaises(ValueError):
            MODULE.rva_to_offset(0x2000, section)


if __name__ == "__main__":
    unittest.main()
