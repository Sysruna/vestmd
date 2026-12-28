import unittest
from vestmd.psl_guard import is_safe_wildcard_domain, registrable_domain

class PslGuardTests(unittest.TestCase):
    def test_registrable_domain(self):
        self.assertEqual(registrable_domain("a.b.github.io"), "b.github.io")
        self.assertEqual(registrable_domain("sub.example.co.kr"), "example.co.kr")
        self.assertEqual(registrable_domain("api.example.com"), "example.com")
    def test_wildcard_blocks_public_suffix(self):
        for bad in ("*", "*.github.io", "*.co.kr", "*.com"):
            self.assertFalse(is_safe_wildcard_domain(bad), bad)
        self.assertTrue(is_safe_wildcard_domain("*.example.com"))
