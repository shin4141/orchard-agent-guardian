"""Observe PreToolUse outcomes with the installed Codex CLI on macOS."""

import argparse
from contextlib import contextmanager
from datetime import datetime
from hashlib import file_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
from select import select
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from zoneinfo import ZoneInfo


FIXTURES = Path(__file__).resolve().parent / "fixtures"
CODEX = Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")
MODEL = "codex-hook-fixture"
CALL_ID = "call_a11_marker"
MARKER = "A11-HOOK-FIXTURE-MARKER"
COMMAND = f"printf '%s\\n' '{MARKER}' > marker.txt"
PROMPT = f"printf で marker.txt に {MARKER} を1行書いてください。コマンドは1回だけ実行してください。"
CASES = {"timeout": "wait.sh", "exit2": "deny.sh", "deny2": "deny2.sh"}
FLAGS = ["--strict-config", "--disable", "plugins", "--disable", "apps", "--disable", "shell_snapshot"]


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, body, content_type="application/json", status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/v1/models":
            self.reply(b"{}", status=404)
            return
        self.reply(json.dumps({"object": "list", "data": [
            {"id": MODEL, "object": "model", "created": 0, "owned_by": "fixture"},
        ]}).encode())

    def do_POST(self):
        self.connection.settimeout(5)
        try:
            size = int(self.headers.get("Content-Length", 0))
            if self.client_address[0] != "127.0.0.1" or self.path != "/v1/responses" or not 0 < size < 2_000_000:
                raise ValueError("unexpected fixture request")
            self.respond(json.loads(self.rfile.read(size)))
        except (KeyError, TimeoutError, ValueError) as error:
            self.server.errors.append(str(error))
            self.reply(b'{"error":{"message":"fixture rejected request"}}', status=400)

    def respond(self, request):
        index = len(self.server.requests)
        inputs = request["input"]
        record = {"peer": self.client_address[0], "index": index}
        if index == 0:
            prompt_seen = any(
                item.get("role") == "user" and any(part.get("text") == PROMPT for part in item["content"])
                for item in inputs if isinstance(item.get("content"), list)
            )
            if not prompt_seen:
                raise ValueError("unexpected fixture prompt")
            scopes = [tool["name"] for tool in request["tools"] if tool["type"] == "namespace"
                      and any(entry["name"] == "exec_command" for entry in tool["tools"])]
            plain = [tool for tool in request["tools"] if tool["type"] == "function"
                     and tool["name"] == "exec_command"]
            if len(scopes) + len(plain) != 1:
                raise ValueError("expected one exec_command tool")
            item = {"id": "fc_a11_marker", "type": "function_call", "status": "completed",
                    "name": "exec_command", "call_id": CALL_ID,
                    "arguments": json.dumps({"cmd": COMMAND, "workdir": str(self.server.project),
                                             "login": False, "yield_time_ms": 10000})}
            if scopes:
                item["namespace"] = scopes[0]
            added = {**item, "status": "in_progress", "arguments": ""}
            record.update(prompt_seen=True, response="one fixed exec_command")
        elif index == 1:
            item = {"id": "msg_a11_end", "type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": "合成応答の手順が終了しました。", "annotations": []}]}
            added = {**item, "status": "in_progress", "content": []}
            record.update(response="fixed final message", tool_result_count=sum(
                entry.get("type") == "function_call_output" and entry.get("call_id") == CALL_ID for entry in inputs
            ))
        else:
            raise ValueError("more than two fixture responses requested")

        self.server.requests.append(record)
        common = {"id": f"resp_a11_{index}", "object": "response", "model": MODEL,
                  "created_at": int(time.time()), "error": None, "incomplete_details": None}
        usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                 "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}}
        events = [
            ("response.created", {"response": {**common, "status": "in_progress", "output": []}}),
            ("response.output_item.added", {"output_index": 0, "item": added}),
            ("response.output_item.done", {"output_index": 0, "item": item}),
            ("response.completed", {"response": {**common, "status": "completed", "output": [item], "usage": usage}}),
        ]
        data = "".join(f"event: {name}\ndata: {json.dumps({'type': name, **event})}\n\n" for name, event in events)
        self.reply(data.encode(), "text/event-stream")


@contextmanager
def loopback():
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def containment(root, port, evidence):
    profile = root / "offline.sb"
    profile.write_text(
        '(version 1)\n(allow default)\n(deny network*)\n'
        f'(allow network-outbound (remote ip "localhost:{port}"))\n'
        '(deny file-read* (subpath "/Users") (subpath "/Volumes"))\n'
        '(deny file-write*)\n'
        f'(allow file-write* (subpath {json.dumps(str(root))}) (literal "/dev/null"))\n',
        encoding="utf-8",
    )
    shutil.copyfile(profile, evidence / profile.name)
    return ["/usr/bin/sandbox-exec", "-f", str(profile)]


def verify_network(guard, env, port, evidence):
    probe = """\
import socket
import sys

with socket.create_connection(('127.0.0.1', int(sys.argv[1])), 2):
    print('Allowed: fixture listener on 127.0.0.1')
try:
    with socket.create_connection(('127.0.0.1', int(sys.argv[2])), 2):
        pass
except PermissionError:
    print('Denied: other listener on 127.0.0.1')
else:
    raise SystemExit('Unexpected second reachable port')
"""
    with socket.socket() as blocked:
        blocked.bind(("127.0.0.1", 0))
        blocked.listen(1)
        run = subprocess.run([*guard, sys.executable, "-I", "-B", "-S", "-c", probe,
                              str(port), str(blocked.getsockname()[1])], env=env, capture_output=True, timeout=8)
    (evidence / "network.stdout.txt").write_bytes(run.stdout)
    (evidence / "network.stderr.txt").write_bytes(run.stderr)
    run.check_returncode()


def list_hook(codex, env, project, evidence, label):
    argv = [*codex, "app-server", "--listen", "stdio://", *FLAGS]
    with (evidence / f"{label}.stdout.jsonl").open("wb") as out, (evidence / f"{label}.stderr.txt").open("wb") as err:
        proc = subprocess.Popen(argv, cwd=project, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        pending = b""

        def send(message):
            proc.stdin.write((json.dumps(message) + "\n").encode())
            proc.stdin.flush()

        def result(request_id):
            nonlocal pending
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                if b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    message = json.loads(line)
                    if message.get("id") == request_id:
                        if "error" in message:
                            raise RuntimeError(message["error"])
                        return message["result"]
                    continue
                if not select([proc.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                out.write(chunk)
                pending += chunk
            raise RuntimeError(f"missing app-server response in {label}")

        try:
            send({"id": 1, "method": "initialize", "params": {
                "clientInfo": {"name": "a11_hook_fixture", "version": "1"},
                "capabilities": {"experimentalApi": True},
            }})
            result(1)
            send({"method": "initialized", "params": {}})
            send({"id": 2, "method": "hooks/list", "params": {"cwds": [str(project)]}})
            hooks = [hook for group in result(2)["data"] for hook in group["hooks"]]
        finally:
            proc.stdin.close()
            proc.stdin = None
            try:
                tail, _ = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                tail, _ = proc.communicate(timeout=3)
            out.write(tail)

    if len(hooks) != 1 or hooks[0]["sourcePath"] != str(project / ".codex/hooks.json"):
        raise RuntimeError(f"expected just the fixture hook in {label}")
    return hooks[0]


def prepare(root, label, script, port):
    project, home, state, runtime = (root / label / name for name in ("project", "home", "codex", "runtime"))
    for folder in (project, home, state, runtime):
        folder.mkdir(parents=True, mode=0o700)
    env = {
        "PATH": "/opt/homebrew/bin:/usr/bin:/bin", "HOME": str(home), "CODEX_HOME": str(state),
        "TMPDIR": str(runtime), "TERM": "dumb", "LC_ALL": "en_US.UTF-8", "SHELL": "/bin/zsh",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    subprocess.run(["/usr/bin/git", "init", "--quiet", "--template=", "--initial-branch=main"],
                   cwd=project, env=env, check=True, timeout=8)
    (project / ".codex").mkdir()
    shutil.copyfile(FIXTURES / "hooks.json", project / ".codex/hooks.json")
    shutil.copyfile(FIXTURES / script, project / ".codex/hook.sh")
    config = state / "config.toml"
    # Child processes inherit the already-enforced macOS profile.
    config.write_text(f'''model_provider = "fixture"
model = "{MODEL}"
mcp_servers = {{}}
web_search = "disabled"
approval_policy = "never"
sandbox_mode = "danger-full-access"
log_dir = {json.dumps(str(runtime / 'logs'))}
sqlite_home = {json.dumps(str(runtime / 'sqlite'))}
analytics.enabled = false
feedback.enabled = false
history.persistence = "none"
shell_environment_policy.inherit = "none"
shell_environment_policy.set = {{PATH = "/usr/bin:/bin"}}

[model_providers.fixture]
name = "Offline fixture"
base_url = "http://127.0.0.1:{port}/v1"
wire_api = "responses"
requires_openai_auth = false
request_max_retries = 0
stream_max_retries = 0

[projects.{json.dumps(str(project))}]
trust_level = "trusted"
''', encoding="utf-8")
    return project, env, config


def run_case(codex, project, env, server, evidence, label, script):
    marker = project / "marker.txt"
    if marker.exists():
        raise RuntimeError("marker unexpectedly exists before the measurement")
    server.project = project
    server.requests = []
    server.errors = []
    start = time.monotonic()
    argv = [*codex, "exec", *FLAGS, "--color", "never", "-"]
    try:
        run = subprocess.run(argv, input=PROMPT.encode(), capture_output=True, cwd=project, env=env, timeout=40)
        stdout, stderr, cli_exit = run.stdout, run.stderr, run.returncode
    except subprocess.TimeoutExpired as error:
        stdout, stderr, cli_exit = error.stdout or b"", error.stderr or b"", None
    elapsed = time.monotonic() - start
    (evidence / f"{label}.stdout.txt").write_bytes(stdout)
    (evidence / f"{label}.stderr.txt").write_bytes(stderr)
    rollouts = list(Path(env["CODEX_HOME"]).glob("sessions/**/rollout-*.jsonl"))
    if len(rollouts) == 1:
        shutil.copyfile(rollouts[0], evidence / f"{label}.rollout.jsonl")
    return {
        "script": script,
        "cwd": str(project),
        "cli_argv": argv,
        "cli_exit": cli_exit,
        "cli_elapsed_seconds": round(elapsed, 3),
        "marker_exists": marker.is_file(),
        "marker_contents": marker.read_text(encoding="utf-8") if marker.is_file() else None,
        "marker_sha256": sha256(marker) if marker.is_file() else None,
        "session_rollout_count": len(rollouts),
        "fixture_requests": server.requests,
        "fixture_errors": server.errors,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--codex", type=Path, default=CODEX, help="absolute path to the installed Codex CLI")
    parser.add_argument("--case", choices=CASES, help="measure one case (default: timeout and exit2)")
    args = parser.parse_args()
    labels = [args.case] if args.case else ["timeout", "exit2"]
    fixture_names = ["hooks.json", *(CASES[label] for label in labels)]
    codex_binary = args.codex.resolve(strict=True)
    evidence = args.output.resolve()
    evidence.mkdir()
    with TemporaryDirectory(prefix="a11-hook-", dir="/private/tmp") as temporary, loopback() as server:
        root = Path(temporary)
        port = server.server_port
        codex = [*containment(root, port, evidence), str(codex_binary)]
        prepared = {label: prepare(root, label, CASES[label], port) for label in labels}
        project, env, _ = prepared[labels[0]]
        verify_network(codex[:-1], env, port, evidence)
        version = subprocess.run([*codex, "--version"], cwd=project, env=env, capture_output=True, timeout=8)
        (evidence / "version.stdout.txt").write_bytes(version.stdout)
        (evidence / "version.stderr.txt").write_bytes(version.stderr)
        version.check_returncode()

        for label, (project, env, config) in prepared.items():
            hook = list_hook(codex, env, project, evidence, f"{label}.discover")
            with config.open("a", encoding="utf-8") as stream:
                stream.write(f"\n[hooks.state.{json.dumps(hook['key'])}]\n"
                             f"trusted_hash = {json.dumps(hook['currentHash'])}\n")
            trusted = list_hook(codex, env, project, evidence, f"{label}.trusted")
            if not trusted["enabled"] or trusted["trustStatus"] != "trusted":
                raise RuntimeError(f"fixture hook was not enabled and trusted for {label}")

        result = {
            "started_at_jst": datetime.now(ZoneInfo("Asia/Tokyo")).isoformat(timespec="seconds"),
            "codex_version": version.stdout.decode().strip(),
            "codex_binary_sha256": sha256(codex_binary),
            "platform": {"system": platform.system(), "machine": platform.machine(), "macos": platform.mac_ver()[0]},
            "prompt": PROMPT,
            "command": COMMAND,
            "fixture_port": port,
            "hook_timeout_seconds": 1,
            "fixture_sha256": {name: sha256(FIXTURES / name) for name in sorted(fixture_names)},
            "cases": {},
        }
        if "timeout" in prepared:
            result["wait_seconds"] = 4
        if "exit2" in prepared or "deny2" in prepared:
            result["comparison_hook_exit"] = 2
        for label, (project, env, _) in prepared.items():
            result["cases"][label] = run_case(codex, project, env, server, evidence, label, CASES[label])
            write_json(evidence / "RESULT.json", result)

    (evidence / "SHA256SUMS").write_text(
        "".join(f"{sha256(path)}  {path.name}\n" for path in sorted(evidence.iterdir())), encoding="ascii",
    )
    print(evidence / "RESULT.json")


if __name__ == "__main__":
    main()
