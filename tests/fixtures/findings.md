# Lab findings

| ID | Title | Severity | Asset | Evidence |
| --- | --- | --- | --- | --- |
| M-01 | Group Policy modification in SYSVOL | high | DC-01 | GPO scripts folder changed outside a change window |
| M-02 | Event log cleared after logon | high | WS-050 | wevtutil cl ran minutes after a remote logon |
| M-03 | New Windows service created | medium | SRV-21 | sc.exe create installed a service from a Temp path |
| M-04 | Cloud instance metadata credentials reached through the app | critical | APP-03 | The app fetched 169.254.169.254 metadata during SSRF probes |
