"""Run with PYTHONPATH=python/src AUGMEM_BIN=/absolute/path/to/augmem."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

BIN = os.environ["AUGMEM_BIN"]


class Release(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "store"
        self.env = dict(os.environ, HOME=tmp.name, AUGMEM_ENCODER="none")
        self.env.pop("AUGMEM_STORE", None)
        self.env["APPDATA"] = tmp.name

    def cli(self, *args, data="", code=0, default=False):
        cmd = [BIN, *args]
        if not default:
            cmd.extend(["--store", self.store])
        out = subprocess.run(cmd, input=data, text=True, capture_output=True,
                             cwd=self.root, env=self.env, timeout=10)
        self.assertEqual(out.returncode, code, out.stderr[:400])
        return out.stdout

    def rpc(self, method, params, *flags):
        req = dict(jsonrpc="2.0", id=1, method=method, params=params)
        return json.loads(self.cli("--mcp", *flags, data=json.dumps(req)+"\n"))

    def call(self, name, args, *flags):
        r = self.rpc("tools/call", dict(name=name, arguments=args), *flags)
        self.assertIn("result", r, r)
        self.assertFalse(r["result"]["isError"], r)
        return r["result"]["structuredContent"]

    def sync(self, mcp):
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "README.md").write_text("# Getting started\nUseful content here.")
        for args in (["init", "-q"], ["config", "core.fsmonitor", "false"],
                     ["add", "."], ["-c", "user.name=Augmentation AI crew",
                     "-c", "user.email=admin@augmentationai.com", "commit", "-qm", "docs"]):
            subprocess.run(["git", *args], cwd=repo, check=True, env=self.env)
        trace = self.root / "trace.jsonl"
        self.env["GIT_TRACE2_EVENT"] = str(trace)
        if mcp:
            self.call("memory_sync_repo", dict(path=str(repo), dry_run=True),
                      "--mcp-root", self.root)
        else:
            self.cli("sync-repo", repo, "--dry-run")
        starts = [r["argv"] for r in map(json.loads, trace.read_text().splitlines())
                  if r["event"] == "start"]
        self.assertTrue(any("ls-files" in a for a in starts))
        for argv in starts:
            self.assertIn("core.fsmonitor=", argv)
            self.assertIn("--no-optional-locks", argv)

    def test_git_cli(self):
        self.sync(False)

    def test_git_mcp(self):
        self.sync(True)

    def test_install(self):
        out = subprocess.check_output(["sh", "scripts/install.sh", "--help"], text=True)
        self.assertNotIn("augnet", out)
        self.assertIn("v0.5.4", Path("scripts/install.sh").read_text())
        self.assertNotIn("v0.4.0-linux-x86_64.zip", Path("README.md").read_text())

    def test_era_board(self):
        board = json.loads(self.cli("board", "--json"))
        self.assertIn("INV-VECTOR-ERA", [i["id"] for i in board["invariants"]])

    def test_upgrade(self):
        from augmem import client
        versions = []
        def fake(binary, args, env, **kwargs):
            if args == ["--version"]:
                return binary
            versions.append(binary)
            Path(args[-1]).write_text('{"model":"nomic"}')
            return "a"*64
        with patch.object(client, "_run", fake):
            for version in ("0.4", "0.4", "0.5"):
                client._ensure_profile(version, {}, self.root)
        self.assertEqual(versions, ["0.4", "0.5"])

    def test_drill(self):
        key = self.root / "key"
        self.cli("pin", "test encrypted content")
        self.cli("encrypt-store", "--generate-key", key)
        for command in ("drill", "maintain"):
            with self.subTest(command=command):
                r = json.loads(self.cli(command, "--key-file", key, "--json"))
                d = r if command == "drill" else r["drill"]
                self.assertTrue(d["encrypted"])
                self.assertEqual(d["status"], "DRILL_OK")
                self.assertEqual(d["live_digest_sha256"], d["restored_digest_sha256"])

    def test_default(self):
        self.cli("init", "--client", "claude", default=True)
        entry = json.loads((self.root / ".mcp.json").read_text())["mcpServers"]["augmem"]
        self.assertTrue(Path(entry["command"]).is_absolute())
        self.assertTrue(Path(entry["command"]).samefile(BIN))
        user_dir = "augmem" if os.name == "nt" else ".augmem"
        self.assertIn(str(self.root / user_dir / "memory.store"), entry["args"])

    def test_hooks(self):
        self.cli("init", "--client", "claude")
        settings = json.loads((self.root / ".claude/settings.json").read_text())
        self.assertEqual(set(settings["hooks"]), {"SessionStart", "UserPromptSubmit", "PreCompact", "Stop"})
        self.cli("pin", "keep this rule")
        output = self.cli("hook", "session-start", "--client", "claude", data="{}")
        self.assertIn("keep this rule", json.loads(output)["hookSpecificOutput"]["additionalContext"])

    def test_clients(self):
        cases = {
            "gemini": (".gemini/settings.json", "BeforeAgent"),
            "vscode": (".github/hooks/augmem.json", "userPromptSubmitted"),
            "cursor": (".cursor/hooks.json", "beforeSubmitPrompt"),
            "windsurf": (".windsurf/hooks.json", "pre_user_prompt"),
            "codex": (".codex/hooks.json", "UserPromptSubmit"),
        }
        for client, (path, event) in cases.items():
            with self.subTest(client=client):
                self.cli("init", "--client", client)
                before = (self.root / path).read_text()
                self.assertIn(event, json.loads(before)["hooks"])
                self.assertNotIn("--version", before)
                self.cli("init", "--client", client)
                self.assertEqual((self.root / path).read_text(), before)
                for action in ("prompt", "session-start", "pre-compact", "stop"):
                    output = self.cli("hook", action, "--client", client, data='{"prompt":"session bootstrap"}')
                    self.assertIsInstance(json.loads(output), dict)

    def test_sender(self):
        args = {"action":"send", "to":"review", "message":"Ready"}
        for sender in ("wrong\nsender", "other"):
            if sender == "other":
                self.env["AUGMEM_MCP_AGENT_ID"] = "bound"
            args["from"] = sender
            result = self.rpc("tools/call", {"name":"memory_dm","arguments":args})
            self.assertIn("error", result)
        del args["from"]
        self.call("memory_dm", args)
        inbox = self.call("memory_dm", {"action":"inbox", "to":"review"})
        self.assertIn("bound", json.dumps(inbox))

    def test_alias_and_acl(self):
        self.env.update(AUGMEM_ACL="1", SUBSTRATE_ACL="0",
                        AUGMEM_MCP_PRINCIPAL="space=alpha; sub=user:member; role=member")
        tools = self.rpc("tools/list", {})["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertIn("memory_open", names)
        self.assertNotIn("memory_dm", names)

    def test_hook_deadline(self):
        self.cli("pin", "test read-only hook")
        with subprocess.Popen([BIN, "hook", "prompt", "--client", "claude",
                               "--store", self.store], env=self.env, cwd=self.root,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            # Leave stdin open with no data. A stalled client must not block a turn.
            start = time.monotonic()
            try:
                self.assertEqual(child.wait(timeout=2), 0)
                self.assertLess(time.monotonic()-start, 1.55)
                self.assertEqual(json.loads(child.stdout.read()), {})
            finally:
                if child.poll() is None:
                    child.kill()

    @unittest.skipUnless(os.environ.get("AUGMEM_MODELS"), "needs local Nomic weights")
    def test_adapter_upgrade(self):
        adapter = Path("adapters/augmem-t11-adapter.safetensors").resolve()
        self.env.update(AUGMEM_ENCODER="nomic", AUGMEM_NOMIC_TRANSPORT="inprocess",
                        AUGMEM_NOMIC_ADAPTER=str(adapter), AUGMEM_NO_ADAPTER="1")
        self.cli("pin", "Write decision records for every library change")
        def command(*args, data=None, code=0):
            p = subprocess.run([BIN, *args, "--store", self.store], env=self.env,
                               input=data, capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, code, p.stderr)
            return p
        command("encode", "--force")
        del self.env["AUGMEM_NO_ADAPTER"]
        board = json.loads(command("board", "--json", code=1).stdout)
        self.assertIn("VIOLATED", [v["status"] for v in board["invariants"]
                                    if v["id"] == "INV-VECTOR-ERA"])
        requests = [json.dumps(dict(jsonrpc="2.0", id=i, method="tools/call",
                                     params=dict(name=name, arguments={"query":"library"})))
                    for i, name in enumerate(("memory_query", "memory_context"), 1)]
        mcp = command("--mcp", data="\n".join(requests)+"\n")
        self.assertIn("augmem encode --force", mcp.stderr)
        self.assertEqual(len(mcp.stdout.splitlines()), 2)
        for response in map(json.loads, mcp.stdout.splitlines()):
            self.assertIn("augmem encode --force", response["result"]["structuredContent"]["notice"])
        after = json.loads(command("maintain", "--reencode-on-era-mismatch", "--json").stdout)
        self.assertEqual(after["board"]["violated"], 0)
        self.assertEqual(after["drill"]["status"], "DRILL_OK")

    def test_seed(self):
        self.cli("seed-rules", "--project", "test")
        self.assertTrue(self.rpc("prompts/list", {})["result"]["prompts"])
        for method in ("memory_query", "memory_context"):
            result = self.call(method, {"query":"session bootstrap"}, "--project", "test")
            self.assertIn("skill_hints", result)

    def test_open(self):
        text = "文"*4000
        record = json.loads(self.cli("pin", text))
        page = self.call("memory_open", {"id":record["id"]})
        body = page["content"]
        self.assertTrue(page["next_cursor"])
        while page["next_cursor"]:
            page = self.call("memory_open", {"id":record["id"], "cursor":page["next_cursor"]})
            body += page["content"]
        self.assertEqual(body, text)

    def test_slot(self):
        self.cli("decide", "Use PostgreSQL 16 for the main database")
        self.cli("decide", "Use MySQL for the main database", code=3)

    def test_cjk(self):
        self.cli("decide", "主数据库使用 PostgreSQL")
        self.cli("decide", "主数据库使用 MySQL", code=3)

    def test_partial(self):
        first = json.loads(self.cli("decide", "Choose green theme"))
        self.cli("decide", "Always require signed release manifests")
        self.cli("decide", f"Supersedes {first['saved_id']}: Never require signed release manifests", code=3)


if __name__ == "__main__":
    unittest.main()
