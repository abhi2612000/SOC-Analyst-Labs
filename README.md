# SOC Analyst Labs

Four offline investigations for an L1 analyst. Each case includes fictional source data, reproducible output and an analyst decision. All timestamps are UTC on one simulated day. No external calls or installations are required beyond Python 3.10+.

| Case | Review the evidence | Decision |
| --- | --- | --- |
| [Windows auditing](01-Windows/) | [Seven records](01-Windows/results.md) | Separate concurrent logons before attributing activity |
| [Authentication monitoring](02-SIEM/) | [Two matches](02-SIEM/results.md) | Escalate one case and close a verified benign match |
| [Payroll phishing](03-Phishing/) | [Header and link checks](03-Phishing/results.md) | Hold the payment change pending verification |
| [Endpoint correlation](04-Endpoint/) | [One matched connection](04-Endpoint/results.md) | Investigate the process tree and destination |

## Reproduce

Extract the archive. Open PowerShell in the folder containing this README.

~~~powershell
python analyze.py
python -m unittest -v
~~~

The first command rewrites the four results pages and the normalized CSV. Run it before the tests. Try changing the final Linux success to a different source and rerun. Only the Windows match should remain. Restore the original log and regenerate the CSV by extracting a fresh copy before retesting.

## Scope

Python processes curated CSV, a narrow SSH log format and a single plain-text email. The fixtures are simplified. They contain no live company data. These exercises do not establish live ingestion, real threat reputation, successful compromise or deployment of any security product. PowerShell and SPL are optional examples pending validation in their respective environments. Keep private evidence outside the public repository.
