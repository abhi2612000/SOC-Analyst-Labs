# Urgent payroll request

[Sample email](message.eml) · [Extracted evidence](results.md)

The sender claims to be payroll, but replies and the link point outside the claimed domain. The message requests an urgent bank change. The simulated receiving server reports SPF and DMARC failure and no DKIM signature. The parser reads header text only. In a real investigation establish the trusted receiving boundary before relying on that field.

**Assessment** High-priority suspected payment diversion. Possible phishing link (T1566.002). No evidence of a click, account takeover or transfer. A legitimate outsourced payroll provider could also use another domain.

**Handoff** Ask payroll to hold the change and verify by an existing contact method. Preserve the original message, search for other recipients and check click logs. Escalate confirmed interaction to incident response. The SHA-256 identifies the exact message bytes, including line endings. No attachment or live reputation lookup is involved. The example domains and documentation IP are fictional.
