#!/usr/bin/env python3
"""Make old service_facts discover the controlled service adapter.

This is NOT systemd. The disposable fixture uses a fixed process name solely
for old Ansible discovery, plus a documented controlled systemctl executable.
"""
import ctypes
import time
if ctypes.CDLL(None).prctl(15, b"systemd", 0, 0, 0) != 0:
    raise RuntimeError("Cannot set controlled fixture process name")
while True:
    time.sleep(60)
