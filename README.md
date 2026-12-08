# vuln-finder

Automated, Claude-powered security auditing of open-source projects.

Each project runs in its own rootless Podman container. Inside, a loop
(`instance.py`) drives Claude Code agents: `mapper` maps the attack surface,
`fuzz-worker`s audit and fuzz it (AFL++/libFuzzer, ASAN/UBSan), `repro-worker`
writes a clean reproducer, `skeptic` verifies each candidate. A host
`orchestrator.py` manages containers, syncs findings to `research.db`, and
regenerates `report.html`. Full design: see `CLAUDE.md`.

## Requirements

No pip packages — pure stdlib. You need:

- Python ≥ 3.11
- Podman (rootless, v5+)
- Git
- Claude Code CLI, authenticated (`claude login`)
- systemd linger (`loginctl enable-linger`) to outlive the session

The container image (built on first start from `Dockerfile`) adds clang, afl++,
node/npm, the claude-code CLI, and per-project packages from `deps/<project>`.

## Run

```bash
loginctl enable-linger
claude login

echo 'active:openssl:3  hours=8' > list   # what to audit
printf 'perl-base\nzlib-devel\n' > deps/openssl   # extra build deps

./start.sh            # background; -f for foreground
```

First cycle builds the image (minutes), then one container per active project.

```bash
podman ps
tail -f log/orchestrator.log
python3 generate_report.py   # -> report.html
./stop.sh
```

## Config

**`list`** (gitignored) — one project per line, `status:name[:workers]` plus
optional fields; only `active` runs:

```
active:qemu:4                                 # 4 parallel workers
active:openssl:3  hours=8                      # 8h campaign budget
active:myproj    url=https://github.com/org/p.git  commit=0b5c330d
active:local     url=/path/to/repo             # bind-mounted read-only
paused:samba                                   # skipped
```

Re-read every cycle, so edits apply without a restart.

**`deps/<project>`** — ALT Linux (Sisyphus) package names, one per line.

**`config.env`** — tunables (`MEMORY_GB`, `CPUS`, `SYNC_INTERVAL`,
`CLAUDE_MODEL`, …). Override at launch: `MEMORY_GB=16 ./start.sh`.

## Tests

```bash
python3 -m pytest tests/ -v
```

## License

[AGPL-3.0-or-later](LICENSE).
