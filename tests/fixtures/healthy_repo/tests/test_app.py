import unittest


class TestHealthyApp(unittest.TestCase):
    def test_math_sanity(self):
        self.assertEqual(2 + 2, 4)


if __name__ == "__main__":
    unittest.main()
