# Periodic Network Flow Detection

An offline Python detector that helps analysts spot recurring connection patterns in recorded traffic. It groups records by source, destination, and destination port, then compares the variation in arrival intervals across each flow. The report includes candidate flows and the timing evidence behind each alert.

## Reproduce the offline check

From the repository root using Python 3.10 or later:

```bash
python src/detect_beaconing.py --csv samples/offline_connection_records.csv --pretty
```

The fixture contains 24 synthetic records using documentation-only IP addresses. It represents one scheduled application health check and one irregular application flow. The detector flagged the regularly scheduled health check and left the irregular flow unflagged. This is a deliberate example of why a strong timing signal still needs service context. [Verification evidence](results/offline-verification.md)

## Analyze previously collected records

1. Use sanitized connection records with timestamps in epoch seconds, a source address, a destination address, and the destination port. Include packet length when available. The [synthetic CSV](samples/offline_connection_records.csv) shows the supported plain column names.
2. Run the [detector](src/detect_beaconing.py) with the CSV. Optionally use `--output` to save JSON for review.
3. Compare reported timing with service inventories, monitoring schedules, and adjacent evidence. Health checks, synchronization jobs, and scheduled application requests can be highly regular.
4. Review the [Splunk rule templates](configs/splunk_detection_rules.spl) against your organization's field mappings before applying them to historical data.

## What the timing score measures

The detector calculates the coefficient of variation as the standard deviation of arrival intervals divided by their mean. A lower score indicates more regular spacing. Individual records supply the timestamps, so the quality and consistency of upstream aggregation affect the result.

The [historical sample report](samples/sample_detection_report.json) is retained as reference. The offline fixture verifies one known periodic pattern and one irregular control. It provides no production accuracy or coverage estimate.
