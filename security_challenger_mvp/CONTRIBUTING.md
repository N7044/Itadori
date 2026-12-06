# Contributing & Quality Gates

## Standing Phase-Completion Regression Gate

> **[STANDING INSTRUCTION BLOCK — RE-READ AND FOLLOW BEFORE DECLARING ANY FUTURE PHASE DONE]**
>
> Before reporting **any** phase in **any** sprint as `"done"` or `"complete"`, you **MUST** execute and pass **BOTH** checks below (never a targeted test subset or mocked-only run alone):
>
> 1. **Full Backend Test Suite (No Subsets)**
>    Run the entire backend test suite cleanly:
>    ```powershell
>    .\.venv\Scripts\python.exe -m pytest -q
>    ```
>    Zero failures and zero broken fixtures are permitted.
>
> 2. **Live Benchmark Against All Current Docker Benchmark Targets**
>    Run live scans against **every** current Docker target listed in [bench/benchmark_baseline.json](bench/benchmark_baseline.json) (`crapi`, `dvwa`, `juiceshop`, `vampi`), using the enforcing gate script:
>    ```powershell
>    .\.venv\Scripts\python.exe scripts/phase_gate.py --out-dir data/benchmarks/latest_gate
>    ```
>    Report **discovered-URL counts**, **confirmed-finding counts**, and **precision** for every target side-by-side against the previous sprint's numbers (`bench/benchmark_baseline.json`).
>
> 3. **Zero Unstated Drops Rule**
>    If **any** target's discovered-URL count, confirmed-finding count, or precision drops below the previous sprint's baseline **without an explicit, stated reason**, that is a **regression** and **must be fixed before the phase is considered complete**. Only documented waivers passed with `--allow-drop-reason "<target>:<metric>=<explicit reason>"` are accepted, and the reason must be stated verbatim in the phase summary.
>
> **[END STANDING INSTRUCTION BLOCK]**

---

## Previous Sprint Benchmark Baseline (`sprint2_p4`)

Recorded in [bench/benchmark_baseline.json](bench/benchmark_baseline.json):

| Target | Local Port | Baseline Discovered URLs | Baseline Confirmed Findings | Baseline Precision |
|---|---:|---:|---:|---:|
| `crapi` | `8888` | `1` | `7` | `1.00` |
| `dvwa` | `8081` | `2` | `11` | `1.00` |
| `juiceshop` | `3000` | `7` | `8` | `1.00` |
| `vampi` | `5000` | `1` | `9` | `1.00` |

## Starting the Local Docker Benchmark Targets

Before running `scripts/phase_gate.py`, ensure all four Docker targets are running cleanly on their expected localhost ports:

- **OWASP Juice Shop (`:3000`):**
  ```powershell
  docker run -d --rm --name bench-juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest
  ```
- **DVWA (`:8081`):**
  ```powershell
  docker run -d --rm --name bench-dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa:latest
  ```
- **VAmPI (`:5000`):**
  ```powershell
  docker run -d --rm --name bench-vampi -p 127.0.0.1:5000:5000 erev0s/vampi:latest
  ```
- **OWASP crAPI (`:8888`):**
  ```powershell
  docker compose -f bench/targets/crapi/docker-compose.yml up -d
  ```

Each target is scanned over a temporary local TLS tunnel by [scripts/bench_runner.py](scripts/bench_runner.py) using [bench/benchmark_template.yaml](bench/benchmark_template.yaml) so `PinnedTransport` and HTTPS-only scope checks run unmodified.

## Development Ground Rules

1. **Test-first:** Write or update failing regression tests before implementing fixes.
2. **One commit per logical item / phase step.**
3. **Preserve safety invariants:** Never weaken scope guards, authorization checks, Binding Vow rules, or secret redaction.
4. **Backward-compatible reports:** Preserve existing JSON / SARIF / HTML / Markdown / TXT report fields and SQLite schema compatibility.
