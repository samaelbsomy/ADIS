from core.systemd_timer_analyzer import SystemdTimerAnalyzer


def check(name, condition):
    print(name, "PASS" if condition else "FAIL")
    if not condition:
        raise AssertionError(name)


analyzer = SystemdTimerAnalyzer()

content = """
# Main comment
[Unit]
Description=Example timer

[Timer]
OnCalendar=Mon *-*-* 03:00:00
OnCalendar=Tue *-*-* 04:00:00
Persistent=true
Unit=backup.service

[Install]
WantedBy=timers.target
"""

data = analyzer._extract_timer_data(content)

check(
    "Unit section parsed",
    data["Unit"].get("Description") == ["Example timer"],
)

check(
    "Repeated OnCalendar values preserved",
    data["Timer"].get("OnCalendar") == [
        "Mon *-*-* 03:00:00",
        "Tue *-*-* 04:00:00",
    ],
)

check(
    "Persistent value parsed",
    data["Timer"].get("Persistent") == ["true"],
)

check(
    "Linked service parsed",
    data["Timer"].get("Unit") == ["backup.service"],
)

check(
    "Unrelated sections ignored",
    "WantedBy" not in data["Unit"]
    and "WantedBy" not in data["Timer"],
)

continued = """
[Timer]
OnCalendar=Mon *-*-* 03:00:00 \\
    Tue *-*-* 04:00:00
"""

continued_data = analyzer._extract_timer_data(continued)

check(
    "Single-backslash continuation parsed",
    continued_data["Timer"].get("OnCalendar") == [
        "Mon *-*-* 03:00:00 Tue *-*-* 04:00:00"
    ],
)

comments = """
[Timer]
# comment
; another comment
Persistent=true

InvalidLine
=empty-key
"""

comment_data = analyzer._extract_timer_data(comments)

check(
    "Comments and blank lines ignored",
    comment_data["Timer"].get("Persistent") == ["true"],
)

check(
    "Empty keys ignored",
    "" not in comment_data["Timer"],
)

print("ALL TIMER PARSER TESTS PASSED")
