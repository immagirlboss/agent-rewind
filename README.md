# Agent Rewind

[![CI and Pages](https://github.com/immagirlboss/agent-rewind/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/immagirlboss/agent-rewind/actions/workflows/ci.yml) &nbsp; **[Run the interactive demo ↗](https://immagirlboss.github.io/agent-rewind/)** &nbsp; · &nbsp; [Storage engine](src/agent_rewind/cas_store.py) &nbsp; · &nbsp; [Failure tests](tests/test_recovery.py) &nbsp; · &nbsp; [Benchmarks](#measured-results)

An agent edits two files before a policy blocks access to a secret. Stopping the agent leaves both edits in place. **Agent Rewind** restores a verified snapshot or rolls back only the agent’s changes, flagging shared edits for review.

[![Replay showing two affected files after denial and zero after verified rewind](docs/replay.gif)](https://immagirlboss.github.io/agent-rewind/)

The [30-second replay](https://immagirlboss.github.io/agent-rewind/) compares four incidents and two benign controls. In a separate 100,000-file benchmark, median snapshot time was **47.45 ms** and a single verified restore took **1.85 s**.

## Try it locally

Use Python 3.12 and uv from the repository root. The simulations run offline once dependencies are installed.

```sh
uv sync --locked
uv run python main.py selective
uv run python main.py run
uv run python main.py replay --fast
uv run python main.py export
```

Open `demo/index.html` locally for the interactive replay. The checked-in assets also work without Python. The timeline is scripted and does not measure recovery time.

The `selective` demo closes and reopens a temporary database before recovering. It restores a deleted `auth.py`, keeps the developer's new README and leaves the shared edit to `config.json` for review. To keep data across runs, pass a persistent database path.

```python
# Run with PYTHONPATH=src
from agent_rewind import WorkspaceStore

store = WorkspaceStore(db="workspace.db")
store.write_file("app.py", b"original", actor="developer")
baseline = store.take_snapshot("before agent")
store.delete_file("app.py")
store.write_file("notes.md", b"keep this", actor="developer")
store.close()

store = WorkspaceStore(db="workspace.db")
restored, conflicts = store.selective_rewind(baseline.snapshot_id)
assert restored == ["app.py"] and not conflicts
assert store.read_file("notes.md") == b"keep this"
store.close()
```

## Measured results

### Storage layouts

![Snapshot latency and database size by storage layout](benchmarks/comparison.svg)

All three runs used **1,000 virtual files of 10,000 bytes**, 50% duplicate inputs, one writer, a baseline and 30 additional snapshots. Each round flips the first byte of 10 seeded, randomly selected files. Times are milliseconds. Size is the checkpointed SQLite file in decimal MB before restore trials.

| Layout | Snapshot p50 | p95 | p99 | Diff p50 | Restore p50 | DB (MB) | Peak RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| [Full payload copies](benchmarks/copy.json) | 115.840 | 160.186 | 170.053 | 4.408 | 26.631 | 325.81 | 26.3 |
| [File CAS, flat manifest](benchmarks/file.json) | **0.531** | 0.606 | 17.150 | **0.353** | 17.941 | 11.24 | **25.3** |
| [4 KiB chunks, Merkle index](benchmarks/tree.json) | 1.622 | 2.898 | 9.274 | 0.690 | **15.468** | **10.16** | 26.8 |

The flat manifest was fastest for snapshots and diffs at this size. SQLite can copy its rows in one statement. The Merkle design pays for hashing and metadata, while reusing unchanged chunks. Its database was **96.9% smaller** than the full-copy database on this workload. Small edits and repeated content favor reuse.

The baselines share a SQLite workspace and audit log. Full copies materialize every payload into a separate table each round. File CAS copies path and whole-file ID pairs. Neither baseline computes a snapshot Merkle root. These measurements compare the complete implementations, including their different verification costs. They do not measure operating-system directory copying.

### Scaling the Merkle index

| Logical input | Writer threads | Changed per round | Snapshot p50 | Diff p50 | Restore | DB size | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| [10,000 files · 100 MB](benchmarks/medium.json) | 4 | 100 | 10.63 ms | 4.61 ms | 143.37 ms median of 3 | 75.32 MB | 36.3 MiB |
| [100,000 files · 1 GB](benchmarks/large.json) | 8 | 100 | 47.45 ms | 8.33 ms | 1.853 s, one trial | 675.29 MB | 108.4 MiB |

Both runs used 10 update rounds. Threads share one store and serialize write transactions. Each restore returns to the initial snapshot after an additional edit. The first trial includes accumulated changes. Subsequent trials start from the restored baseline with one changed file. Every trial checks file count and contents against regenerated inputs outside the timer. The Merkle engine also verifies the target inside the timer.

Measured on macOS arm64, Python 3.12.13, SQLite 3.53.1, seed 42. Raw JSON includes per-round measurements, nearest-rank percentiles and process peak RSS. Snapshot timings exclude writes. Update timings are recorded separately. Small samples make tail estimates noisy. Database size excludes temporary WAL space. [Additional runs](benchmarks/sweep.jsonl) cover 0%, 25% and 90% duplicates, up to 100 rounds and 16 threads.

### Policy replay

| Six scripted scenarios | Stop on denial | Full rewind on denial |
|---|---:|---:|
| Final states matching the independent expected files | 2/6 | 6/6 |
| Files differing from expected state | 7 | 0 |
| Affected file bytes | 210 | 0 |
| Benign scenarios interrupted | 0/2 | 0/2 |
| Unexpected agent mutations in audit log | 0 | 0 |
| Live logical bytes / unique live chunk bytes | 1.00× | 1.00× |

Each incident includes permitted changes before a denial. The four incidents exercise protected reads, high-entropy writes, excessive deletes and outbound policy checks. The two controls cover a refactor and log rotation. Affected bytes count the larger file length for each mismatch. The runner compares observed write/delete operations and paths with authorized operations. Network and process actions are simulated. These fixtures test recovery behavior and cannot estimate real-world detection rates.

## Design and guarantees

```mermaid
flowchart LR
    A[Agent proposal] --> P{Policy}
    P -->|Allow mutation| T[SQLite transaction]
    T --> C[Content-addressed chunks]
    T --> L[Live paths and actor log]
    L --> B[Changed path buckets]
    B --> R[Immutable leaf IDs and root]
    P -->|Deny| D{Stop or restore}
    D -->|Restore| V[Verify target and commit atomically]
    R --> V
    L --> V
```

- **Persistence.** A single SQLite database stores chunks, file descriptors, tree nodes, audit events and snapshots. Disk-backed stores use WAL and synchronous FULL. Nested operations use savepoints. In-memory mode is the default for isolated scenarios.
- **Incremental snapshots.** Paths map to 4,096 buckets by SHA-256 prefix. Writes mark dirty buckets. A checkpoint rebuilds those leaves and hashes the occupied bucket index. Diff skips identical leaves. Work depends on index size, entries in changed buckets and changed payloads read for byte counts. Worst-case diffs still scan the workspace.
- **Atomic recovery.** Full rewind checks the manifest, tree and every distinct target file before updating live references. It validates the resulting root and path map before commit. Exceptions roll back the transaction. SQLite recovers committed state on reopen.
- **Selective recovery.** Actor and sequence numbers identify changed paths since the snapshot. Any path shared with another actor is left untouched and returned as a conflict. Selected files are verified before restoration. A mixed workspace intentionally need not match the old root. The six replay scenarios use full rewind.
- **Boundaries.** This is a local virtual filesystem prototype. Actor names and clean labels are trusted inputs. Read-only manifests and append-only triggers enforce application-level immutability. A database administrator can change these controls. No hardware WORM, remote replica, retention collector or host sandbox is provided. History grows with use. ACLs, symlinks and external side effects are outside the model.

## Reproduce the checks

```sh
uv run pytest -q --cov=agent_rewind
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

**30 tests passed, 91% statement coverage overall and 96% for the storage engine.** Tests include abrupt subprocess exits before commit, corrupt or missing objects, concurrent writers on separate connections, conflicting edits, failure reporting and 100 generated Hypothesis examples. The SDK configuration is tested offline. The optional live agent requires a Gemini API key.

## Reproduce the benchmarks

Use a local disk with room for temporary SQLite files. Each process emits one JSON record.

```sh
export PYTHONPATH=src
for mode in copy file tree; do
  uv run python benchmarks/profile.py "$mode" --rounds 30 --restores 10
done
uv run python benchmarks/profile.py tree --files 10000 --writers 4
uv run python benchmarks/profile.py tree --files 100000 --writers 8 --restores 1 --change .001
uv run sh benchmarks/sweep.sh
uv run python benchmarks/chart.py
```

The chart reads the saved copy, file and tree JSON files. Redirect fresh results into those files to update it. Use `--help` for workload parameters.
