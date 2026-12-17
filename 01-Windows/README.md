# Who signed in to DC01?

[Timeline](results.md) · [Source](events.csv) · [Local review script](review.ps1)

At 09:00:30 alex signs in from .9. The three failed logons came from .4. A separate success from .4 follows at 09:01. Investigate that second session first. Request the source workstation, logon type, failure status and session identifiers. Verify the activity with alex through a known channel.

The later account creation (4720) and process creation (4688) name admin. Timing alone cannot tie either to alex. Check the change record for temp01 and compare actor logon IDs with the corresponding successful logon (4624). A failed logon (4625) alone cannot establish access.

## Extend on a private Windows lab

1. On DC01 inspect the effective audit settings with `auditpol /get /category:*`. Record Logon, User Account Management and Process Creation settings.
2. In Event Viewer open Windows Logs → Security. Filter for 4624, 4625, 4720 and 4688. Check the computer field because client events may reside on the client.
3. Run `.\review.ps1` from this folder in an authorized PowerShell session. Compare one record with its XML fields. Missing fields can be normal for different event types.
4. Record the actual IDs found and any gaps. Redact identities, hostnames and addresses before sharing. Keep raw logs local.
