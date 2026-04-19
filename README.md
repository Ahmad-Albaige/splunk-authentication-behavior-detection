# Authentication Behavior Detection (Splunk)

## Objective

Detect changes in user authentication behavior by identifying accounts using multiple logon types within a short time frame.

---

## Scenario

Instead of focusing only on failed logins, this analysis targets behavioral anomalies where a user account logs in using different authentication methods (e.g. local and network logons).

---

## Environment

- Windows 10 (log source)
- Splunk Universal Forwarder
- Splunk Enterprise (Ubuntu VM)

---

## Detection Logic (SPL)

source="WinEventLog:Security" EventCode=4624
| rex field=_raw "Logon\sType:\s*(?<LogonType>\d+)"
| eval LogonType=tonumber(LogonType)
| where LogonType IN (2,3,10)
| stats dc(LogonType) as distinct_logon_types values(LogonType) as logon_types by Account_Name
| where distinct_logon_types > 1

---

## What I Did

- Queried Windows Security logs (Event ID 4624) in Splunk
- Extracted and analyzed logon types
- Built detection logic to identify accounts using multiple logon methods
- Tested detection by generating different logon scenarios

---

## Example Result

A user account triggered the detection by using:
- Local interactive logon (Type 2)
- Network logon (Type 3)

---

## Analyst Perspective

This type of behavior may indicate:
- Lateral movement
- Use of multiple access methods
- Deviation from normal user activity

---

## Triage Considerations

- Is this behavior expected for the user’s role?
- Did this occur within normal working hours?
- Has this pattern been observed before?

---

## Skills Demonstrated

- Splunk query development (SPL)
- Authentication behavior analysis
- Detection logic design
- SOC triage thinking
