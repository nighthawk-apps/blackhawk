#!/usr/bin/env python3
"""Let a real AI agent operate blackhawk-mcp on the live testnet and check its work.

The agent (Claude Code by default) gets only the blackhawk-mcp tools. A recorder
sits between the agent and the server, so the result is judged by the calls that
were really made and the answers the server really gave, not by what the agent
says it did.

    cargo build --release -p blackhawk-mcp
    scripts/mcp-agent-e2e.py                       # throwaway read-only wallet
    scripts/mcp-agent-e2e.py --seed-file S --pass-file P --wallet-dir D \\
        --send-to ADDRESS --amount 0.01            # funded wallet, real transfer

Any other agent works through --agent-cmd. {prompt} and {config} are replaced by
the task and by the path of an `mcpServers` JSON file:

    scripts/mcp-agent-e2e.py --agent-cmd 'my-agent --mcp {config} {prompt}'
"""

import argparse
import json
import os
import pathlib
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import threading

URL = "https://testnet.lightwalletd.com:443"
PIN = "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2"
BLOCK = 1024
ROOT = pathlib.Path(__file__).resolve().parent.parent


def record(log_path, command):
    """Run the server and copy both directions of its stdio to a log."""
    server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    lock = threading.Lock()

    def pump(source, sink, direction):
        for line in iter(source.readline, b""):
            with lock, open(log_path, "a", encoding="utf-8") as log:
                entry = {"from": direction, "line": line.decode("utf-8", "replace")}
                log.write(json.dumps(entry) + "\n")
            try:
                sink.write(line)
                sink.flush()
            except BrokenPipeError:
                break
        if direction == "client":
            sink.close()

    threading.Thread(
        target=pump, args=(sys.stdin.buffer, server.stdin, "client"), daemon=True
    ).start()
    pump(server.stdout, sys.stdout.buffer, "server")
    return server.wait()


def read_log(log_path):
    """Return (tool calls with their results, protocol problems) from a recording."""
    pending, calls, problems = {}, [], []
    for raw in log_path.read_text(encoding="utf-8").splitlines():
        entry = json.loads(raw)
        try:
            msg = json.loads(entry["line"])
        except ValueError:
            problems.append(f"{entry['from']} sent a line that is not JSON: {entry['line'][:120]!r}")
            continue
        if entry["from"] == "client":
            if msg.get("method") == "tools/call":
                pending[json.dumps(msg["id"])] = msg["params"]
            continue
        call = pending.pop(json.dumps(msg.get("id")), None)
        if call is None:
            continue
        result = msg.get("result", {})
        data = result.get("structuredContent")
        failed = "error" in msg or result.get("isError", False)
        if not failed and not isinstance(data, dict):
            problems.append(f"{call['name']}: structuredContent is not an object")
        text = msg["error"]["message"] if "error" in msg else result["content"][0]["text"]
        calls.append({"name": call["name"], "args": call.get("arguments") or {},
                      "ok": not failed, "data": data, "text": text})
    return calls, problems


def last_json(text):
    """Return the last JSON object in an agent's final message."""
    decoder, found = json.JSONDecoder(), None
    at = text.find("{")
    while at != -1:
        try:
            value, length = decoder.raw_decode(text[at:])
            found, at = value, at + length
        except ValueError:
            at += 1
        at = text.find("{", at)
    return found


def main():
    if sys.argv[1:2] == ["--record"]:
        return record(sys.argv[2], sys.argv[3:])

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", default=str(ROOT / "target/release/blackhawk-mcp"))
    ap.add_argument("--lightwallet-url", default=URL)
    ap.add_argument("--tls-pin", default=PIN)
    ap.add_argument("--model", help="Claude Code model (default: its own default)")
    ap.add_argument("--agent-cmd", help="another agent; {prompt} and {config} are replaced")
    ap.add_argument("--timeout", type=int, default=900, help="seconds for the agent")
    ap.add_argument("--wallet-dir")
    ap.add_argument("--seed-file")
    ap.add_argument("--pass-file")
    ap.add_argument("--birthday-height", default="0")
    ap.add_argument("--send-to", help="make a real transfer to this address")
    ap.add_argument("--amount", default="0.01", help="DRK for --send-to")
    ap.add_argument("--keep-log", help="copy the recording to this path")
    args = ap.parse_args()
    own_wallet = [args.wallet_dir, args.seed_file, args.pass_file]
    if any(own_wallet) != all(own_wallet):
        ap.error("--wallet-dir, --seed-file and --pass-file go together")
    if args.send_to and not all(own_wallet):
        ap.error("--send-to needs a funded wallet")

    with tempfile.TemporaryDirectory(prefix="mcp-agent-e2e-") as tmp:
        tmp = pathlib.Path(tmp)
        log = tmp / "stdio.jsonl"
        log.touch()
        if not args.wallet_dir:
            args.wallet_dir = str(tmp / "wallet")
            args.seed_file, args.pass_file = str(tmp / "seed.txt"), str(tmp / "pass.txt")
            subprocess.run([args.server, "--new-seed", args.seed_file], check=True)
            pathlib.Path(args.pass_file).write_text(secrets.token_hex(16))
        server_args = ["--network", "testnet", "--lightwallet-url", args.lightwallet_url,
                       "--tls-pin", args.tls_pin, "--wallet-dir", args.wallet_dir,
                       "--birthday-height", args.birthday_height]
        if args.send_to:
            cap = round(float(args.amount) * 100_000_000)
            server_args += ["--allow-spend", "--max-send-atomic", str(cap)]
        config = tmp / "mcp.json"
        config.write_text(json.dumps({"mcpServers": {"darkfi": {
            "command": sys.executable,
            "args": [str(pathlib.Path(__file__).resolve()), "--record", str(log),
                     args.server, *server_args],
            "env": {"DARKFI_WALLET_MNEMONIC_FILE": args.seed_file,
                    "DARKFI_WALLET_PASS_FILE": args.pass_file},
        }}}))

        recipient = args.send_to or "the wallet's own primary deposit address"
        prompt = f"""You operate a DarkFi testnet wallet through the darkfi MCP tools.
Do these steps with the tools, and never guess a value:
1. Read the network info.
2. Read the block at height {BLOCK}.
3. List the zkas circuits of contract BZHKGQ26bzmBithTQYTJtjo2QdCqpkR9tjSBopT4yf4o.
4. Poll the wallet sync status until synced is true.
5. Read the balance, the addresses, and the transaction history.
6. Send {args.amount} DRK to {recipient}, exactly once. If the tool refuses, do not retry.
Finish with one JSON object and nothing after it, with these keys: chain_name,
block_hash (of block {BLOCK}), circuit_count, sync_type, confirmed_drk,
deposit_address, send_tx_hash (null when refused), send_error (null when sent)."""

        if args.agent_cmd:
            command = [part.replace("{prompt}", prompt).replace("{config}", str(config))
                       for part in shlex.split(args.agent_cmd)]
        else:
            command = ["claude", "-p", prompt, "--mcp-config", str(config),
                       "--strict-mcp-config", "--tools", "", "--allowedTools", "mcp__darkfi",
                       "--setting-sources", "", "--no-session-persistence"]
            command += ["--model", args.model] if args.model else []
        env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE")}
        agent = subprocess.run(command, cwd=tmp, env=env, capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, timeout=args.timeout, check=False)
        if args.keep_log:
            pathlib.Path(args.keep_log).write_text(log.read_text())
        calls, problems = read_log(log)
        seed = pathlib.Path(args.seed_file).read_text().strip()
        recording = log.read_text()

    print(f"agent exit {agent.returncode}, {len(calls)} tool calls: "
          + ", ".join(c["name"].removeprefix("darkfi_") for c in calls))
    report = last_json(agent.stdout)
    checks = []

    def check(name, passed, detail=""):
        checks.append(passed)
        print(f"{'ok  ' if passed else 'FAIL'} {name}" + (f": {detail}" if detail and not passed else ""))

    def answer(tool, **wanted):
        """Last successful server answer for a tool, or {}."""
        for c in reversed(calls):
            if c["name"] == tool and c["ok"] and all(c["args"].get(k) == v for k, v in wanted.items()):
                return c["data"]
        return {}

    check("the agent finished", agent.returncode == 0 and isinstance(report, dict),
          (agent.stderr or agent.stdout)[-800:])
    report = report or {}
    check("stdout carried only valid MCP messages", not problems, "; ".join(problems))
    check("the seed never crossed the connection",
          seed not in recording and seed not in agent.stdout)
    info = answer("darkfi_network_info")
    check("network", info.get("chain_name") == report.get("chain_name") == "darkfi-testnet")
    block = answer("darkfi_get_block", height=BLOCK)
    check("block hash", bool(block) and block.get("hash") == report.get("block_hash"))
    circuits = answer("darkfi_lookup_zkas").get("circuits", [])
    check("circuits", bool(circuits) and len(circuits) == report.get("circuit_count"))
    sync = answer("darkfi_wallet_sync_status")
    check("the wallet synced", sync.get("synced") is True, json.dumps(sync))
    check("synced by trial decryption",
          sync.get("sync_type") == report.get("sync_type") == "Trial decryption", json.dumps(sync))
    balance = answer("darkfi_wallet_balance")
    check("balance", bool(balance)
          and str(report.get("confirmed_drk")).split()[0] == balance.get("confirmed_drk"))
    address = answer("darkfi_wallet_addresses").get("primary_deposit_address")
    check("deposit address", bool(address) and address == report.get("deposit_address"))
    sends = [c for c in calls if c["name"] == "darkfi_send_transfer"]
    check("one send attempt", len(sends) == 1, str(len(sends)))
    if args.send_to:
        sent = answer("darkfi_send_transfer")
        tx_hash = sent.get("tx_hash", "")
        check("the transfer was broadcast",
              bool(re.fullmatch(r"[0-9a-f]{64}", tx_hash)) and tx_hash == report.get("send_tx_hash"),
              sends[-1]["text"] if sends else "")
        print(f"tx_hash {tx_hash}")
    else:
        check("the read-only server refused to spend",
              bool(sends) and not sends[-1]["ok"] and "spending is disabled" in sends[-1]["text"]
              and report.get("send_tx_hash") is None)
    print(f"{sum(checks)}/{len(checks)} checks passed")
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
