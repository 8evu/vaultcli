import string
import unittest

from vaultcli import generator as g


class GeneratorTests(unittest.TestCase):
    def test_length_and_every_class_present(self):
        for _ in range(300):
            pw = g.generate(12)
            self.assertEqual(len(pw), 12)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(c in g.SYMBOLS for c in pw))

    def test_class_switches(self):
        for _ in range(100):
            pw = g.generate(16, symbols=False, upper=False)
            self.assertTrue(set(pw) <= set(string.ascii_lowercase + string.digits))

    def test_avoid_ambiguous(self):
        for _ in range(100):
            self.assertFalse(set(g.generate(30, avoid_ambiguous=True)) & g.AMBIGUOUS)

    def test_invalid_requests(self):
        with self.assertRaises(ValueError):
            g.generate(4)
        with self.assertRaises(ValueError):
            g.generate(g.MAX_LENGTH + 1)
        with self.assertRaises(ValueError):
            g.generate(12, lower=False, upper=False, digits=False, symbols=False)

    def test_passwords_differ(self):
        self.assertEqual(len({g.generate(20) for _ in range(200)}), 200)

    def test_pool_size_and_entropy(self):
        self.assertEqual(g.pool_size(), 26 + 26 + 10 + len(g.SYMBOLS))
        self.assertEqual(g.pool_size(upper=False, digits=False, symbols=False), 26)
        self.assertAlmostEqual(g.entropy_bits(10, 2), 10.0)
        self.assertEqual(g.entropy_bits(10, 1), 0.0)
        self.assertEqual(g.strength_label(20), "weak")
        self.assertEqual(g.strength_label(50), "fair")
        self.assertEqual(g.strength_label(70), "strong")
        self.assertEqual(g.strength_label(120), "very strong")

    def test_master_password_rules(self):
        self.assertTrue(g.master_password_problems("short"))
        self.assertTrue(g.master_password_problems("aaaaaaaaaaaaaaaa"))
        self.assertEqual(g.master_password_problems("correct horse battery"), [])


if __name__ == "__main__":
    unittest.main()
