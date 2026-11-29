"""Inventory optional local tools without running them or processing keys."""
import json
import re
import shutil
import subprocess

TOOLS = (("gmp-ecm", "ecm"), ("cado-nfs", "cado-nfs.py"))
VERSION = re.compile(r"[A-Za-z0-9.+:~_-]{1,128}")


def package_version(package):
    """Report Debian package metadata only; not executable identity."""
    query = shutil.which("dpkg-query")
    if query is None:
        return None
    try:
        result = subprocess.run(
            [query, "-W", "-f=${db:Status-Status} ${Version}", package],
            capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return None
    fields = result.stdout.strip().split()
    if result.returncode != 0 or len(fields) != 2 or fields[0] != "installed":
        return None
    return fields[1] if VERSION.fullmatch(fields[1]) else None


def inventory():
    return [
        {"package": package, "executable_on_path": shutil.which(executable) is not None,
         "package_version": package_version(package),
         "compatibility": "not_tested"}
        for package, executable in TOOLS
    ]


if __name__ == "__main__":
    print(json.dumps({"tools": inventory(), "scope": "dependency inventory only"}, indent=2))
