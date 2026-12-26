"""Portable integration check; pass path to native binary. No external network."""
import subprocess,sys
exe=sys.argv[1]
subprocess.run([exe,'--self-test'],check=True)
for target in ['https://example.test','bad..host','name@other.test','bad:443']:
    assert subprocess.run([exe,target],capture_output=True).returncode==2
assert subprocess.run([exe,'example.test','--control','example.test'],capture_output=True).returncode==2
assert subprocess.run([exe,'example.test','--timeout','21'],capture_output=True).returncode==2
assert subprocess.run([exe,'--help'],capture_output=True).returncode==0
print('CLI validation parity passed (no probes sent)')
