"""Smoke test end-to-end MCP: somente HTTP local, sem bibliotecas extras."""
import json
import os
from urllib.request import Request, urlopen

BASE = os.environ.get("NEXO_MCP_URL", "http://127.0.0.1:18765/mcp")


def rpc(method, request_id, params):
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": params,
    }).encode("utf-8")
    req = Request(BASE, data=payload, headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }, method="POST")
    with urlopen(req, timeout=10) as response:
        answer = json.load(response)
    if "error" in answer:
        raise RuntimeError(answer["error"])
    return answer["result"]


if __name__ == "__main__":
    info = rpc("initialize", 1, {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "nexo-smoke", "version": "0.1"},
    })
    assert info["serverInfo"]["name"] == "NEXO Commander", info
    tools = rpc("tools/list", 2, {})
    names = [item["name"] for item in tools["tools"]]
    assert "ping" in names and "list_devices" in names, names
    result = rpc("tools/call", 3, {"name": "ping", "arguments": {}})
    assert result.get("isError") is not True, result
    result_devices = rpc("tools/call", 4, {"name": "list_devices", "arguments": {}})
    assert result_devices.get("isError") is not True, result_devices
    print("OK - MCP initialize, tools/list, ping, list_devices")
