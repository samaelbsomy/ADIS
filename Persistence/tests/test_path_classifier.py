from core.path_classifier import classify_path

scenarios = [
    ("/tests/watch_target/systemd/example.service", "systemd_service"),
    ("/tests/watch_target/cron/example", "cron"),
    ("/tests/watch_target/shell/.bashrc", "shell_startup"),
    ("/tests/watch_target/ssh/authorized_keys", "ssh_keys"),
    ("/tests/watch_target/timers/example.timer", "systemd_timer"),
    ("/tests/watch_target/test.txt", "unknown")
]

passed = 0

for path, expected in scenarios:
    result = classify_path(path)
    status = "PASS" if result == expected else "FAIL"

    print(f"{path} -> {result} [{status}]")

    if result == expected:
        passed += 1

print("\nTest Summary")
print("Total:", len(scenarios))
print("Passed:", passed)
print("Failed:", len(scenarios) - passed)

assert passed == len(scenarios), "Path classification test failed!"

print("TEST PASSED")
