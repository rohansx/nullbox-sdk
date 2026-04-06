"""Sandbox instance — the main interface for interacting with a NullBox VM."""

import time
import socket


class Sandbox:
    """A running NullBox sandbox.

    Provides typed access to all NullBox services:
    - ctxgraph: Content-addressed shared memory
    - sentinel: LLM firewall (prompt injection, tool risk, rate limiting)
    - watcher: Tamper-proof audit log
    - warden: Encrypted secret vault
    - egress: Network firewall rules
    - cage: Agent VM lifecycle
    """

    def __init__(self, client, sandbox_id, ports, status):
        self._client = client
        self.id = sandbox_id
        self.ports = ports
        self.status = status

        # Service interfaces
        self.ctxgraph = CtxGraphAPI(self)
        self.sentinel = SentinelAPI(self)
        self.watcher = WatcherAPI(self)
        self.warden = WardenAPI(self)
        self.egress = EgressAPI(self)
        self.cage = CageAPI(self)

    def _exec(self, service, request):
        """Execute a command on a service inside this sandbox."""
        return self._client.exec(self.id, service, request)

    def wait_ready(self, timeout=60):
        """Wait for the sandbox to be ready (ctxgraph responding)."""
        ctxgraph_port = self.ports.get("ctxgraph")
        if not ctxgraph_port:
            return

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                sock = socket.create_connection(("127.0.0.1", ctxgraph_port), timeout=2)
                sock.sendall(b'{"method":"write","agent_id":"probe","key":"sdk.probe","value":"ok"}\n')
                data = sock.recv(4096)
                sock.close()
                if b'"hash"' in data:
                    self.status = "ready"
                    return
            except (ConnectionRefusedError, OSError, socket.timeout):
                pass
            time.sleep(1)

        raise TimeoutError(f"Sandbox {self.id} not ready after {timeout}s")

    def destroy(self):
        """Destroy this sandbox."""
        self._client.delete(self.id)
        self.status = "destroyed"

    def refresh(self):
        """Refresh sandbox status from the API."""
        data = self._client.get(self.id)
        self.status = data.get("status", self.status)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.destroy()

    def __repr__(self):
        return f"Sandbox(id={self.id!r}, status={self.status!r})"


class CtxGraphAPI:
    """Content-addressed shared memory."""

    def __init__(self, sandbox):
        self._sb = sandbox

    def write(self, agent_id, key, value):
        """Write an entry. Returns the content hash."""
        resp = self._sb._exec("ctxgraph", {
            "method": "write",
            "agent_id": agent_id,
            "key": key,
            "value": value,
        })
        return resp.get("hash")

    def read(self, hash):
        """Read an entry by hash."""
        return self._sb._exec("ctxgraph", {"method": "read", "hash": hash})

    def query(self, prefix):
        """Query entries by key prefix."""
        resp = self._sb._exec("ctxgraph", {"method": "query", "prefix": prefix})
        return resp.get("entries", [])

    def history(self, key):
        """Get history of a key."""
        resp = self._sb._exec("ctxgraph", {"method": "history", "key": key})
        return resp.get("entries", [])


class SentinelAPI:
    """LLM firewall — prompt injection, tool risk, rate limiting."""

    def __init__(self, sandbox):
        self._sb = sandbox

    def register(self, agent, max_api_calls_per_hour=0, max_tool_risk="medium", tools=None):
        """Register an agent with sentinel."""
        return self._sb._exec("sentinel", {
            "method": "register",
            "agent": agent,
            "max_api_calls_per_hour": max_api_calls_per_hour,
            "max_tool_risk": max_tool_risk,
            "tools": tools or {},
        })

    def inspect(self, agent, prompt, tools_called=None):
        """Inspect an outbound LLM request.

        Returns:
            dict with 'allowed' (bool) and optional 'reason' (str)
        """
        return self._sb._exec("sentinel", {
            "method": "inspect",
            "agent": agent,
            "messages": [{"role": "user", "content": prompt}],
            "tools_called": tools_called or [],
        })

    def check_rate(self, agent):
        """Check remaining API calls for an agent."""
        return self._sb._exec("sentinel", {
            "method": "check-rate",
            "agent": agent,
        })

    def deregister(self, agent):
        """Deregister an agent."""
        return self._sb._exec("sentinel", {
            "method": "deregister",
            "agent": agent,
        })

    def stats(self):
        """Get sentinel statistics."""
        return self._sb._exec("sentinel", {"method": "stats"})


class WatcherAPI:
    """Tamper-proof Merkle-chained audit log."""

    def __init__(self, sandbox):
        self._sb = sandbox

    def record(self, agent, action, outcome="success", detail=""):
        """Record an audit event. Returns the entry hash."""
        resp = self._sb._exec("watcher", {
            "method": "record",
            "agent": agent,
            "action": action,
            "outcome": outcome,
            "detail": detail,
        })
        return resp.get("hash")

    def query(self, agent, count=50):
        """Get recent audit entries for an agent."""
        resp = self._sb._exec("watcher", {
            "method": "query",
            "agent": agent,
            "count": count,
        })
        return resp.get("entries", [])

    def verify(self, agent):
        """Verify an agent's audit chain integrity.

        Returns:
            dict with 'valid' (bool), 'total_entries' (int), 'tampered_at' (int or None)
        """
        return self._sb._exec("watcher", {
            "method": "verify",
            "agent": agent,
        })

    def stats(self):
        """Get watcher statistics."""
        return self._sb._exec("watcher", {"method": "stats"})


class WardenAPI:
    """Encrypted secret vault (AES-256-GCM)."""

    def __init__(self, sandbox):
        self._sb = sandbox

    def set(self, key, value):
        """Store a secret."""
        return self._sb._exec("warden", {
            "method": "set",
            "key": key,
            "value": value,
        })

    def list(self):
        """List secret key names (not values)."""
        return self._sb._exec("warden", {"method": "list"})

    def delete(self, key):
        """Delete a secret."""
        return self._sb._exec("warden", {"method": "delete", "key": key})


class EgressAPI:
    """Network firewall rules."""

    def __init__(self, sandbox):
        self._sb = sandbox

    def list(self):
        """List active firewall rules per agent."""
        return self._sb._exec("egress", {"method": "list"})


class CageAPI:
    """Agent VM lifecycle."""

    def __init__(self, sandbox):
        self._sb = sandbox

    def list(self):
        """List running agent VMs."""
        resp = self._sb._exec("cage", {"method": "list"})
        return resp.get("agents", [])

    def start(self, agent):
        """Start an agent."""
        return self._sb._exec("cage", {"method": "start", "agent": agent})

    def stop(self, agent):
        """Stop an agent."""
        return self._sb._exec("cage", {"method": "stop", "agent": agent})
