# PEAK hunt H2 - Live tag values versus the offline known-good baseline (TURNTAG / STRUVITE)

> Limits: TURNTAG changed values, not programs (Dragos, 2026-12-09). A program compare will not show it. This hunt needs a trusted export of tag values; where none exists, the first run creates the baseline and the hunt becomes a review with process engineers. Scripts below only read; they were written for this case and not run against production controllers.

## Prepare

**Hypothesis.** If a controller was reached by TURNTAG-style tooling, some of its safety-relevant tags (alarm delays, fault timers, bypass and shutdown bits, high and low limits, notification flags) hold values that differ from the last known-good backup and from engineering intent.

**ATT&CK.** ICS T0836 (Modify Parameter), ICS T0838 (Modify Alarm Settings), ICS T0878 (Alarm Suppression), ICS T0831 (Manipulation of Control).

**Data sources.** Studio 5000 tag export (`.L5X` or CSV) from the last approved backup, a fresh read-only export, change tickets, the controller change log.

**Baseline.** Engineering design values for each safety-relevant tag; acceptable ranges agreed with process engineers.

## Execute

1. Export current tag values from the engineering workstation (read only). With Studio 5000, export tags to CSV. With pylogix on an approved engineering host:

```python
# Author: Jarmi -- read-only export of selected controller tags; run only from an approved engineering host
from pylogix import PLC
import csv, sys
tags = [l.strip() for l in open("safety_tags.txt") if l.strip()]
with PLC() as comm, open("live_values.csv", "w", newline="") as out:
    comm.IPAddress = sys.argv[1]
    w = csv.writer(out); w.writerow(["tag", "value", "status"])
    for r in comm.Read(tags):
        w.writerow([r.TagName, r.Value, r.Status])
```

2. Diff against the baseline:

```bash
# Author: Jarmi
join -t, <(sort baseline_values.csv) <(sort live_values.csv) | awk -F, '$2 != $3 {print "DIFF", $1, "baseline=" $2, "live=" $3}'
```

3. Prioritise tags whose names contain alarm, alm, delay, tmr, timer, bypass, byp, inhibit, shutdown, sd, hi, lo, limit, sp, notify.
4. For every difference, look for a change ticket and the controller change log entry; differences with neither are findings.

## Act with Knowledge

**Expected benign results.** Operator-adjusted setpoints within approved ranges, seasonal values, values tuned after the baseline was taken.

**Escalation criteria.** Any extended alarm or fault timer, forced bypass or shutdown bit, limit outside the design range, or disabled notification without a ticket. Treat as an incident: restore the value from the baseline after agreement with operations, then run H1 for the source.

**Output.** A signed-off tag-value baseline per controller, a schedule for exporting it, and incident tickets for unexplained differences.
