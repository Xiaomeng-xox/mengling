"""Inspect Conscrypt's public socket API without loading any dependency classes."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


def inspect(aar):
    with zipfile.ZipFile(aar) as archive, tempfile.TemporaryDirectory() as folder:
        jar = Path(folder) / "classes.jar"
        jar.write_bytes(archive.read("classes.jar"))
        result = subprocess.run([
            "java", "-m", "jdk.jdeps/com.sun.tools.javap.Main", "-public", "-classpath",
            str(jar), "org.conscrypt.Conscrypt"
        ], capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    socket = "javax.net.ssl.SSLSocket"
    methods = [line.strip() for line in result.stdout.splitlines()
               if socket in line and "ech" in line.lower()]
    setter = re.compile(r"public static (?:final )?void setEchConfigList\("
                        r"javax\.net\.ssl\.SSLSocket, byte\[\]\)(?: throws [^;]+)?;")
    print("aar_sha256", hashlib.sha256(aar.read_bytes()).hexdigest())
    print("socket_setter", "present" if any(setter.fullmatch(m) for m in methods) else "absent")
    for method in methods:
        print(method)
    print("ech_acceptance unverified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path)
    inspect(parser.parse_args().aar)
