import contextlib
import io
import unittest
from unittest.mock import patch
import decrypto


class InteractiveTests(unittest.TestCase):
    def run_menu(self, answers):
        output = io.StringIO()
        with patch("builtins.input", side_effect=answers), contextlib.redirect_stdout(output):
            self.assertEqual(decrypto.main([]), 0)
        return output.getvalue()

    def test_invalid_selection_then_exit(self):
        self.assertIn("Choose a listed number", self.run_menu(["invalid", "0"]))

    def test_factor_then_continue(self):
        text = self.run_menu(["1", "3233", "1", "0"])
        self.assertIn("Product verified", text)
        self.assertIn("53 * 61", text)

    def test_recover_and_decrypt_then_continue(self):
        text = self.run_menu(["2", "", "3233", "17", "3763", "1", "1", "2790", "0"])
        self.assertIn("Verified plaintext integer: 65", text)

    def test_peer_modulus_accepts_decimal_and_validates_range(self):
        self.assertIsNone(decrypto.peer_modulus(""))
        self.assertEqual(decrypto.peer_modulus("3763"), 3763)
        with self.assertRaises(ValueError):
            decrypto.peer_modulus("3")

    def test_recovery_from_two_local_pems_with_shared_prime(self):
        import tempfile
        from pathlib import Path
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        first = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        peer_n = first.private_numbers().p * other.private_numbers().q
        peer = rsa.RSAPublicNumbers(65537, peer_n).public_key()
        with tempfile.TemporaryDirectory() as directory:
            first_path, peer_path = Path(directory) / "first.pem", Path(directory) / "peer.pem"
            for path, key in ((first_path, first.public_key()), (peer_path, peer)):
                path.write_bytes(key.public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo))
            text = self.run_menu(["2", str(first_path), str(peer_path), "10", "", "0"])
        self.assertIn("Result: recovered | Method: shared prime GCD", text)
        self.assertIn('"status": "recovered"', text)

    def test_unsupported_private_key_returns_to_menu_without_diagnostic(self):
        from cryptography.exceptions import UnsupportedAlgorithm
        with patch("pathlib.Path.read_bytes", return_value=b"test"), \
             patch("decrypto.getpass.getpass", return_value=""), \
             patch("cryptography.hazmat.primitives.serialization.load_pem_private_key",
                   side_effect=UnsupportedAlgorithm("sensitive diagnostic")):
            output = self.run_menu(["3", "test.pem", "0"])
        self.assertIn("Operation failed: Invalid or unsupported private key or passphrase", output)
        self.assertNotIn("sensitive diagnostic", output)

    def test_bad_budget_returns_to_menu(self):
        self.assertIn("Operation failed", self.run_menu(["1", "3233", "nan", "0"]))

    def test_end_of_input_exits_cleanly(self):
        output = io.StringIO()
        with patch("builtins.input", side_effect=EOFError), contextlib.redirect_stdout(output):
            self.assertEqual(decrypto.main([]), 0)
        self.assertIn("Returned from workbench", output.getvalue())

    def test_saving_does_not_overwrite(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plaintext.bin"
            path.write_bytes(b"original")
            with patch("builtins.input", return_value=str(path)), self.assertRaises(FileExistsError):
                decrypto.write_new(b"replacement")
            self.assertEqual(path.read_bytes(), b"original")
