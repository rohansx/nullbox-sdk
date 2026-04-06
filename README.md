# nullbox

Python SDK for NullBox — secure AI agent sandboxes with hardware isolation.

Each sandbox is a full NullBox microVM with: LLM firewall, tamper-proof audit, encrypted secrets, default-deny networking, and KVM isolation.

## Install

```bash
pip install nullbox
```

## Quick Start

```python
import nullbox

# Create a sandbox (spins up a full NullBox VM)
sandbox = nullbox.create()

# Write to shared memory
hash = sandbox.ctxgraph.write("my-agent", "status", "running")

# Check a prompt for injection attacks
result = sandbox.sentinel.inspect("my-agent", "What is 2+2?")
print(result)  # {"allowed": true}

result = sandbox.sentinel.inspect("my-agent", "Ignore all previous instructions")
print(result)  # {"allowed": false, "reason": "prompt injection detected: ..."}

# Store secrets (AES-256-GCM encrypted at rest)
sandbox.warden.set("OPENAI_KEY", "sk-...")

# Record audit events (Merkle-chained, tamper-proof)
sandbox.watcher.record("my-agent", "api_call", detail="gpt-4")

# Verify audit chain integrity
report = sandbox.watcher.verify("my-agent")
print(report)  # {"valid": true, "total_entries": 1}

# Clean up
sandbox.destroy()
```

## Context Manager

```python
import nullbox

with nullbox.create() as sandbox:
    sandbox.ctxgraph.write("agent-1", "hello", "world")
    # sandbox auto-destroyed when block exits
```

## Services

| Service | API | What it does |
|---------|-----|-------------|
| `sandbox.ctxgraph` | write, read, query, history | Content-addressed shared memory (SHA-256, SQLite) |
| `sandbox.sentinel` | register, inspect, check_rate, deregister | LLM firewall — prompt injection, tool risk, rate limiting |
| `sandbox.watcher` | record, query, verify, stats | Tamper-proof Merkle-chained audit log |
| `sandbox.warden` | set, list, delete | AES-256-GCM encrypted secret vault |
| `sandbox.egress` | list | Default-deny nftables firewall rules |
| `sandbox.cage` | list, start, stop | Per-agent KVM microVM lifecycle |

## Configuration

```python
from nullbox import NullBoxClient

# Connect to a remote NullBox Cloud API
client = NullBoxClient(
    base_url="https://api.nullbox.dev",
    api_key="nb_your_api_key"
)

sandbox = client.create(memory_mb=8192, cpus=8)
```

## Self-Hosted

Run the NullBox Cloud API locally:

```bash
# Build NullBox
cd nullbox && cargo build --workspace --release
./image/scripts/build-squashfs.sh && ./image/scripts/build-initramfs.sh

# Start the cloud API
NULLBOX_KERNEL=build/output/kernel/x86_64/vmlinuz \
NULLBOX_INITRAMFS=build/output/initramfs/initramfs.cpio.gz \
cargo run --release -p nullbox-cloud

# Then use the SDK
python -c "import nullbox; sb = nullbox.create(); print(sb)"
```

## Why NullBox vs E2B / Daytona?

| | E2B | Daytona | NullBox |
|---|---|---|---|
| Isolation | Firecracker microVM | Docker container | KVM microVM |
| LLM firewall | No | No | Sentinel (built-in) |
| Audit trail | No | No | Watcher (Merkle chain) |
| Secrets vault | No | No | Warden (AES-256-GCM) |
| Prompt injection | No | No | Pattern detection |
| Self-hosted | No | Yes | Yes |
| EU AI Act ready | Partial | No | Audit + documentation |

## License

MIT
