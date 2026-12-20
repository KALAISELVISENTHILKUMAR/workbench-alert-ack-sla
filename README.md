# Alert SLA Auditor

**Standalone Windows, macOS, and Linux setup:** Python 3.11+. The server opens the app in your browser and runs on this computer only. Run `py -3 server.py` on Windows or `python3 server.py` on macOS/Linux. If the browser does not open, visit the localhost URL printed in the terminal. This repo includes the shared local UI, API, and opt-in history, so the combined workbench is not required.

Default address: http://127.0.0.1:8785/. Run `python verify.py` for this app and HTTP tests. This is an AI-assisted portfolio project; the linked Devpost award belongs to the original team. [Maintainer portfolio](https://github.com/KALAISELVISENTHILKUMAR).

Paste JSONL (one object per line) or upload an equivalent input file:

```jsonl
{"event":"open","alert_id":"lab-alert-01","timestamp":"2026-01-01T00:01:00Z","severity":"critical"}
{"event":"ack","alert_id":"lab-alert-01","timestamp":"2026-01-01T00:04:00Z"}
```

Options example: `{"as_of":"2026-01-01T00:10:00Z","policy_seconds":{"critical":300}}`. Without options, the existing severity defaults apply and the cutoff is current UTC. Timestamps must have a timezone. The first valid acknowledgement is used. Acknowledgement at the target is on time. An unacknowledged alert is right-censored: its age is known, but its acknowledgement delay is not. Open overdue alerts count as missed deadlines in the decided-rate denominator; still-within-target alerts do not. An output without decided alerts has a null rate. This reports supplied events only; it does not page analysts or signal compromise.

## Test and integrate

From this folder, run `python -m unittest discover -v` (standard-library Python 3.11+). `lab.py` exports `INFO` and `run(payload)`, with payload keys `text`, `files` (single UTF-8 file as validated Base64), and `options`. Maximum uploaded/pasted input is 4 MiB; parsers cap at 10,000 records per array or file. The plug-in does not write files or contact a network.

Inspired by [WatchTower (CSE: Log & Order)](https://devpost.com/software/cadify); no original source code or assets copied.
