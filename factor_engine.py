"""Load the factorisation engine through a standard Python import."""
import importlib


def load_engine(name="decrypto_factor_engine"):
    # Keep the legacy argument for existing callers.
    return importlib.import_module("factorisation_engine")
