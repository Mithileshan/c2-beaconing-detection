# Offline verification

Executed in the Windows workspace on November 28, 2026 with Python 3.10.11. The shipped CSV contains 24 synthetic rows with documentation-only addresses. No network traffic was generated.

| Check | Observed result |
|---|---|
| Records and flows | 24 records in two groups |
| Scheduled health-check flow | 12 records at 60-second intervals, coefficient of variation 0.0 |
| Timing alerts | One alert, for the scheduled health-check flow |
| Irregular application flow | No timing alert |
| Other session-heuristic candidates | Zero |

The command exited successfully. Assertions checked the row and flow counts, the alert counts, and the period and coefficient of variation for the identified flow. The detector labeled the regular pattern `CRITICAL`; because the fixture represents an expected health check, this is a benign periodicity alert. No malicious activity, live service, or Splunk validation was part of the check.
