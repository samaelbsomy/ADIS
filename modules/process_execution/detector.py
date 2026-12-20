import argparse
import ast
import shlex
import json
import re
from pathlib import Path

def get_command(event):
    command = event.get("command_line")
    if command:
        return str(command)

    args = event.get("argv", [])
    if isinstance(args, list):
        return " ".join(str(x) for x in args)

    return ""

def detect(event):
    if event.get("execution_status") != "success":
        return []

    executable = str(
        event.get("executable")
        or event.get("filename")
        or ""
    )

    command = get_command(event)
    text = f"{executable} {command}".lower()

    findings = []

    def add(rule_id, severity, confidence, reason):
        findings.append({
            "finding_id": f"{event.get('event_id', 'unknown')}-{rule_id}",
            "rule_id": rule_id,
            "severity": severity,
            "confidence": confidence,
            "reason": reason,
            "evidence": {
                "executable": executable,
                "command_line": command
            },
            "event_reference": event.get("event_id")
        })

    # PROC-001: Execution from commonly writable temporary locations.
    argv = event.get("argv", [])
    if not isinstance(argv, list):
        argv = []

    temporary_path = re.compile(r"^/(tmp|var/tmp|dev/shm)/")

    shell_interpreters = {
        "sh", "bash", "zsh", "dash",
        "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash",
        "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/zsh"
    }

    executable_name = executable.rsplit("/", 1)[-1]

    script_argument = (
        len(argv) > 1
        and str(argv[0]).rsplit("/", 1)[-1] in shell_interpreters
        and temporary_path.match(str(argv[1]))
    )

    direct_temporary_execution = bool(temporary_path.match(executable))

    if direct_temporary_execution or script_argument:
        add(
            "PROC-001",
            "medium",
            0.62,
            "Executable or script launched from a commonly writable temporary path."
        )

    # PROC-002: Download-and-execute shell pipeline.
    try:
        command_tokens = shlex.split(command)
    except ValueError:
        command_tokens = []

    first_command = (
        command_tokens[0].rsplit("/", 1)[-1].lower()
        if command_tokens else ""
    )

    inline_interpreter = (
        re.fullmatch(r"python[0-9.]*|perl|ruby|php", first_command)
        and "-c" in command_tokens
    )

    downloader = re.search(r"\b(curl|wget)\b", text)
    shell_pipeline = re.search(
        r"\|\s*(?:(?:/usr)?/bin/)?(sh|bash|zsh)\b",
        text
    )
    simple_print_command = re.match(
        r"^\s*(?:/usr/bin/)?(?:echo|printf)\b",
        command.lower()
    )

    if (
        downloader
        and shell_pipeline
        and not simple_print_command
        and not inline_interpreter
    ):
        add(
            "PROC-002",
            "high",
            0.90,
            "Download command appears to pipe content directly into a shell."
        )

    # PROC-003: Base64 decoding followed by shell execution.
    base64_decode = re.search(
        r"\bbase64\b.*(?:\s-d\b|\s--decode\b)",
        text
    )
    decoded_to_shell = re.search(
        r"\|\s*(?:(?:/usr)?/bin/)?(sh|bash)\b",
        text
    )
    if base64_decode and decoded_to_shell:
        add(
            "PROC-003",
            "high",
            0.88,
            "Base64-decoded content appears to be piped into a shell."
        )

    # PROC-004: Inline interpreter with dynamic execution primitives.
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = []

    interpreter_index = next(
        (i for i, token in enumerate(tokens)
         if re.fullmatch(r"(python[0-9.]*|perl|ruby|php)", token.rsplit("/", 1)[-1])),
        -1
    )

    inline_code = ""
    if interpreter_index >= 0:
        for i in range(interpreter_index + 1, len(tokens) - 1):
            if tokens[i] == "-c":
                inline_code = tokens[i + 1]
                break

    dynamic_execution = False
    if inline_code and tokens[interpreter_index].rsplit("/", 1)[-1].startswith("python"):
        try:
            tree = ast.parse(inline_code)
            dangerous_calls = {
                "exec", "eval", "compile", "__import__"
            }
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in dangerous_calls:
                        dynamic_execution = True
                    elif isinstance(node.func, ast.Attribute):
                        if node.func.attr in {"system", "Popen", "run", "call"}:
                            dynamic_execution = True
        except SyntaxError:
            pass
    elif inline_code:
        dynamic_execution = bool(re.search(
            r"\\b(exec|eval|system|popen)\\s*\\(",
            inline_code
        ))

    if dynamic_execution:
        add(
            "PROC-004",
            "medium",
            0.78,
            "Inline interpreter command contains a dynamic execution primitive."
        )

    # PROC-005: High-risk permission or capability changes.
    try:
        command_tokens = shlex.split(command)
    except ValueError:
        command_tokens = []

    executable_name = executable.rsplit("/", 1)[-1].lower()

    shell_names = {"sh", "bash", "zsh", "dash"}
    if command_tokens:
        first_name = command_tokens[0].rsplit("/", 1)[-1].lower()

        if first_name in shell_names and "-c" in command_tokens:
            c_index = command_tokens.index("-c")
            if c_index + 1 < len(command_tokens):
                try:
                    command_tokens = shlex.split(command_tokens[c_index + 1])
                except ValueError:
                    command_tokens = []

    command_name = (
        command_tokens[0].rsplit("/", 1)[-1].lower()
        if command_tokens else ""
    )

    permission_tools = {"chmod", "chown", "setcap"}
    is_permission_command = (
        executable_name in permission_tools
        or command_name in permission_tools
    )

    argument_text = " ".join(command_tokens[1:]).lower()

    risky_mode = re.search(
        r"\b(4777|4755|u\+s|g\+s|777)\b",
        argument_text
    )
    sensitive_target = re.search(
        r"(/etc/|/usr/bin/|/usr/sbin/|/bin/|/sbin/|sudoers)",
        argument_text
    )
    dangerous_capability = re.search(
        r"cap_(setuid|setgid|dac_override)",
        argument_text
    )

    if is_permission_command and (
        (risky_mode and sensitive_target)
        or dangerous_capability
    ):
        add(
            "PROC-005",
            "high",
            0.86,
            "Potentially dangerous permission or capability modification."
        )

    return findings

def process_file(input_path, output_path):
    total = 0
    malformed = 0
    skipped = 0
    all_findings = []

    with open(input_path, "r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue

            total += 1

            if event.get("execution_status") != "success":
                skipped += 1
                continue

            all_findings.extend(detect(event))

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as output:
        for finding in all_findings:
            output.write(json.dumps(finding) + "\n")

    rule_counts = {}
    for finding in all_findings:
        rule = finding["rule_id"]
        rule_counts[rule] = rule_counts.get(rule, 0) + 1

    return {
        "events_read": total,
        "malformed_lines": malformed,
        "unsuccessful_events_skipped": skipped,
        "findings_count": len(all_findings),
        "rule_counts": rule_counts,
        "findings_file": str(output_path)
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input",
        default="tests/process_events_test.jsonl"
    )
    parser.add_argument(
        "--output",
        default="data/processed/process_exec_findings.jsonl"
    )
    args = parser.parse_args()

    summary = process_file(args.input, args.output)
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
