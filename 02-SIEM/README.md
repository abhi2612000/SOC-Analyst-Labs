# Repeated failures followed by success

[Normalized events](soc_auth.csv) · [Alerts](results.md) · [SPL draft](search.spl)

Group by host, account and source. At each success count failures in the preceding 300 seconds inclusive. Three is a teaching threshold. Repeated successes may alert again. A distributed attempt can evade this grouping. Sam's single typo is below threshold.

## Mock incident tickets

| Field | LAB-01 | LAB-02 |
| --- | --- | --- |
| Signal | alex on DC01 at 09:01 | lea on ubuntu at 09:05:30 |
| Context supplied for exercise | Owner denies the session | Owner confirms retries from assigned device and support verifies a password change |
| Disposition | High priority, suspected unauthorized access | Benign positive, close with verification notes |
| Action | Escalate to L2, preserve logs, request session review and authorized containment | Attach support reference and monitor recurrence |

Both match the detection logic. Only the first merits further incident response given the fictional context. Possible ATT&CK hypothesis is T1110 (Brute Force). Password retries alone provide weak evidence of intent.

## Validate in Splunk

Import soc_auth.csv as a lookup named soc_auth.csv in a private lab. Run search.spl and compare both rows with results.md. The query assigns an arbitrary date for ordering. Check time parsing and lookup permissions if empty. Save a table of matches and a second panel using the query through the where clause followed by `| stats count by host`. Record actual results before claiming dashboard deployment.
