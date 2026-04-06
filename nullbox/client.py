"""NullBox API client."""

import requests
from nullbox.sandbox import Sandbox


class NullBoxClient:
    """Client for the NullBox Cloud API.

    Args:
        base_url: API base URL (default: http://localhost:3000)
        api_key: API key for authentication (not required in v0.1)
    """

    def __init__(self, base_url="http://localhost:3000", api_key=None):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        if api_key:
            self.session.headers["Authorization"] = f"Bearer {api_key}"

    def create(self, memory_mb=4096, cpus=4, timeout_secs=3600, wait=True):
        """Create a new sandbox.

        Returns:
            Sandbox instance
        """
        resp = self.session.post(
            f"{self.base_url}/v1/sandboxes",
            json={
                "memory_mb": memory_mb,
                "cpus": cpus,
                "timeout_secs": timeout_secs,
            },
        )
        resp.raise_for_status()
        data = resp.json()

        sandbox = Sandbox(
            client=self,
            sandbox_id=data["id"],
            ports=data.get("ports", {}),
            status=data.get("status", "unknown"),
        )

        if wait:
            sandbox.wait_ready(timeout=60)

        return sandbox

    def list(self):
        """List all sandboxes."""
        resp = self.session.get(f"{self.base_url}/v1/sandboxes")
        resp.raise_for_status()
        return resp.json().get("sandboxes", [])

    def get(self, sandbox_id):
        """Get sandbox status."""
        resp = self.session.get(f"{self.base_url}/v1/sandboxes/{sandbox_id}")
        resp.raise_for_status()
        return resp.json()

    def delete(self, sandbox_id):
        """Destroy a sandbox."""
        resp = self.session.delete(f"{self.base_url}/v1/sandboxes/{sandbox_id}")
        resp.raise_for_status()
        return resp.json()

    def exec(self, sandbox_id, service, request):
        """Execute a command inside a sandbox's service."""
        resp = self.session.post(
            f"{self.base_url}/v1/sandboxes/{sandbox_id}/exec",
            json={"service": service, "request": request},
        )
        resp.raise_for_status()
        return resp.json().get("response", resp.json())

    def health(self):
        """Check API health."""
        resp = self.session.get(f"{self.base_url}/health")
        resp.raise_for_status()
        return resp.json()
