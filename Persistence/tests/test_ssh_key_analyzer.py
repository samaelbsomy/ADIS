import base64
import struct
import tempfile

from pathlib import Path

from core.ssh_key_analyzer import (
    SSHKeyAnalyzer,
    MAX_SSH_FILE_SIZE,
)


def check(name, condition):
    print(name, "PASS" if condition else "FAIL")
    if not condition:
        raise AssertionError(name)


def ssh_string(value):
    return struct.pack(">I", len(value)) + value


def make_ed25519_key(seed):
    blob = (
        ssh_string(b"ssh-ed25519")
        + ssh_string(seed)
    )
    return base64.b64encode(blob).decode("ascii")


def write_file(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)
    return path


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    analyzer = SSHKeyAnalyzer()

    key = make_ed25519_key(b"A" * 32)

    # Valid public key.
    normal = write_file(
        root / ".ssh" / "authorized_keys",
        f"ssh-ed25519 {key} test-key\n",
    )

    result = analyzer.analyze(normal)

    check("Valid Ed25519 key analyzed",
          result["analysis_status"] == "analyzed")
    check("Valid key counted",
          result["entries_analyzed"] == 1)
    check("Valid key has low risk",
          result["risk_level"] == "low")

    # Duplicate key.
    duplicate = write_file(
        root / "duplicate" / "authorized_keys",
        f"ssh-ed25519 {key} first\n"
        f"ssh-ed25519 {key} second\n",
    )

    result = analyzer.analyze(duplicate)

    check("Duplicate key detected",
          "ssh_key_duplicate_entry" in result["indicators"])
    check("Duplicate entries counted",
          result["entries_analyzed"] == 2)

    # Invalid Base64.
    invalid = write_file(
        root / "invalid" / "authorized_keys",
        "ssh-ed25519 !!!invalid!!! test\n",
    )

    result = analyzer.analyze(invalid)

    check("Invalid Base64 detected",
          "ssh_key_invalid_public_key" in result["indicators"])
    check("Invalid key not counted",
          result["entries_analyzed"] == 0)

    # Wrong embedded key type.
    wrong_type_blob = (
        ssh_string(b"ssh-rsa")
        + ssh_string(b"exponent")
        + ssh_string(b"modulus")
    )
    wrong_type = base64.b64encode(
        wrong_type_blob
    ).decode("ascii")

    mismatch = write_file(
        root / "mismatch" / "authorized_keys",
        f"ssh-ed25519 {wrong_type} mismatch\n",
    )

    result = analyzer.analyze(mismatch)

    check("Embedded key type mismatch detected",
          "ssh_key_invalid_public_key" in result["indicators"])

    # Invalid Ed25519 length.
    short_blob = (
        ssh_string(b"ssh-ed25519")
        + ssh_string(b"SHORT")
    )
    short_key = base64.b64encode(
        short_blob
    ).decode("ascii")

    short_file = write_file(
        root / "short" / "authorized_keys",
        f"ssh-ed25519 {short_key} short\n",
    )

    result = analyzer.analyze(short_file)

    check("Invalid Ed25519 length detected",
          "ssh_key_invalid_public_key" in result["indicators"])

    # Legitimate command option is not automatically malicious.
    command_file = write_file(
        root / "command" / "authorized_keys",
        f'command="echo restricted" ssh-ed25519 {key} restricted\n',
    )

    result = analyzer.analyze(command_file)

    check("Command option is not automatically flagged",
          "ssh_key_unknown_option" not in result["indicators"])
    check("Command option key remains valid",
          result["entries_analyzed"] == 1)

    # Unknown option.
    unknown = write_file(
        root / "unknown" / "authorized_keys",
        f'unknown-option="value" ssh-ed25519 {key} test\n',
    )

    result = analyzer.analyze(unknown)

    check("Unknown option detected",
          "ssh_key_unknown_option" in result["indicators"])


    # Commas inside quoted option values must not split options.
    quoted_comma = write_file(
        root / "quoted_comma" / "authorized_keys",
        f'from="host1,host2" ssh-ed25519 {key} test\\n',
    )

    result = analyzer.analyze(quoted_comma)

    check("Quoted comma does not create false unknown option",
          "ssh_key_unknown_option" not in result["indicators"])
    check("Quoted comma key remains valid",
          result["entries_analyzed"] == 1)

    # Unknown options outside quotes must still be detected.
    mixed_options = write_file(
        root / "mixed_options" / "authorized_keys",
        f'from="host1,host2",unknown-option="value" '
        f'ssh-ed25519 {key} test\\n',
    )

    result = analyzer.analyze(mixed_options)

    check("Unknown option after quoted comma detected",
          "ssh_key_unknown_option" in result["indicators"])

    # Unterminated quoted option must be reported.
    malformed_quote = write_file(
        root / "malformed_quote" / "authorized_keys",
        f'from="host1,host2 ssh-ed25519 {key} test\\n',
    )

    result = analyzer.analyze(malformed_quote)

    check("Unterminated quoted option detected",
          "ssh_key_malformed_option" in result["indicators"])

    # World-writable file.
    writable = write_file(
        root / "writable" / "authorized_keys",
        f"ssh-ed25519 {key} test\n",
        mode=0o666,
    )

    result = analyzer.analyze(writable)

    check("World-writable file detected",
          "ssh_key_file_is_world_writable" in result["indicators"])

    # Symbolic link.
    target = write_file(
        root / "target" / "authorized_keys",
        f"ssh-ed25519 {key} test\n",
    )
    link = root / "link" / "authorized_keys"
    link.parent.mkdir(parents=True)

    try:
        link.symlink_to(target)
        result = analyzer.analyze(link)

        check("Symbolic link rejected",
              result["analysis_status"] == "rejected")
    except OSError:
        print("Symbolic link test SKIPPED")

    # Directory rejection.
    directory_path = root / "directory" / "authorized_keys"
    directory_path.mkdir(parents=True)

    result = analyzer.analyze(directory_path)

    check("Directory rejected",
          result["analysis_status"] == "rejected")

    # Oversized file.
    oversized = root / "oversized" / "authorized_keys"
    oversized.parent.mkdir(parents=True)
    oversized.write_bytes(b"A" * (MAX_SSH_FILE_SIZE + 1))

    result = analyzer.analyze(oversized)

    check("Oversized file rejected",
          result["analysis_status"] == "rejected")

    # Wrong filename.
    wrong_name = write_file(
        root / "wrong_name",
        f"ssh-ed25519 {key} test\n",
    )

    result = analyzer.analyze(wrong_name)

    check("Wrong filename rejected",
          result["analysis_status"] == "rejected")

print("\nALL SSH KEY ANALYZER TESTS PASSED")
