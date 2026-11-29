# Optional cryptographic research dependency inventory

Run python dependency_inventory.py to report whether GMP-ECM and CADO-NFS executables are on PATH. On Debian-compatible systems, dpkg-query reports installed package version metadata when available. Other installation methods may return null versions. The version belongs to the package database and does not authenticate a binary found on PATH.

Run python -m unittest test_dependency_inventory -v for simulated present, absent, uninstalled and timeout cases. These are inventory compatibility checks, not operational tests of factorisation engines. No external factorer is installed or invoked, no keys are accepted, and no factorisation backend is added. Actual binary compatibility remains untested.
