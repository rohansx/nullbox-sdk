"""NullBox — Secure AI agent sandboxes.

Each sandbox is a hardware-isolated microVM running the full NullBox
security stack: LLM firewall (Sentinel), tamper-proof audit (Watcher),
encrypted secrets (Warden), default-deny networking (Egress), and
per-agent KVM isolation (Cage).

Usage:
    import nullbox

    sandbox = nullbox.create()
    sandbox.ctxgraph.write("agent-1", "status", "running")
    result = sandbox.sentinel.inspect("agent-1", "What is 2+2?")
    sandbox.destroy()
"""

from nullbox.client import NullBoxClient
from nullbox.sandbox import Sandbox

__version__ = "0.1.0"
__all__ = ["NullBoxClient", "Sandbox", "create", "list_sandboxes"]


# Default client (connects to localhost:3000)
_default_client = None


def _get_client():
    global _default_client
    if _default_client is None:
        _default_client = NullBoxClient()
    return _default_client


def create(memory_mb=4096, cpus=4, timeout_secs=3600, wait=True):
    """Create a new NullBox sandbox.

    Args:
        memory_mb: RAM allocation (default 4096)
        cpus: vCPU count (default 4)
        timeout_secs: Auto-destroy after this many seconds (default 3600)
        wait: Wait for sandbox to be ready before returning (default True)

    Returns:
        Sandbox instance with ctxgraph, sentinel, watcher, warden, egress APIs
    """
    return _get_client().create(
        memory_mb=memory_mb, cpus=cpus, timeout_secs=timeout_secs, wait=wait
    )


def list_sandboxes():
    """List all running sandboxes."""
    return _get_client().list()
