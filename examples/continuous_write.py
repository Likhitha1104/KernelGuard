import os
import time

test_file = open("/tmp/kg_check.txt", "a")

print("Target PID:", os.getpid(), flush=True)

while True:
    test_file.write("KernelGuard test\n")
    test_file.flush()
    time.sleep(1)
