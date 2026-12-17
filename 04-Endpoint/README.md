# Office child process and outbound traffic

[Telemetry](telemetry.csv) · [Matched event](results.md)

A simulated Word process launches PowerShell at 09:07:05. One second later the child connects to 203.0.113.55 on port 443. An IDS watchlist event follows at 09:07:07.

Match process and connection by host, process GUID and image within 60 seconds. Require a matching IDS host, destination and port within ten seconds of the connection. WS02 is a negative control. Its reused identifier cannot associate it with WS01. The rule correlates activity regardless of the parent image.

**Disposition** Escalate WS01 for review. Possible PowerShell execution (T1059.001). Port 443 alone cannot confirm encryption or data theft. Check approved Office automation, command line, file signature, hash, DNS and proxy records. Preserve evidence and request isolation under the incident policy if unauthorized execution is confirmed.

For independent validation compare authorized Sysmon process and connection events with a lab capture in Wireshark. Record packet time and destination alongside endpoint time. Document clock drift and missing data. This example includes no packet capture or live agent output.
