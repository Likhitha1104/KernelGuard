import os
import time

test_file = "/tmp/kernelguard_target_test.txt"

print(f"[TEST] Target process PID: {os.getpid()}", flush=True)
print("[TEST] Waiting 5 seconds before writing...", flush=True)

time.sleep(5)

with open(test_file, "w") as file:
    for i in range(5):
        message = f"KernelGuard monitored write {i + 1}\n"
        file.write(message)
        file.flush()

        print(f"[TEST] Wrote message {i + 1}", flush=True)
        time.sleep(1)

print("[TEST] File writing completed.", flush=True)
time.sleep(5)
