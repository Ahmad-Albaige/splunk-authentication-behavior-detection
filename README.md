## Objective



###### This is a self-directed, entry-level SOC analysis exercise designed to practice authentication log review and analyst triage thinking using Splunk.

###### Instead of triggering alerts based upon volume or failure, the attention turns to detecting instances in which a user logs in via a different means of authentication than the norm,

###### though this may or may not actually be indicative of a problem.



## Environment



* ###### Ubuntu Linux (VM) with Splunk Enterprise as the SIEM Solution

* ###### Windows 10 (VM) with Splunk Universal Forwarder

* ###### Windows Security Event Logs indexed by Splunk



## AlertLogic



###### Trigger an alert if the user logs in successfully by using more than one type of logon (for example, local login and network login) within a certain period of time.

###### This does not necessarily indicate malicious activity, but it does point towards a change in behaviour that should then be reviewed by an analyst.



## Detection Logic (SPL)


###### *source="WinEventLog:Security" EventCode=4624*

###### *| rex field=\_raw "Logon\\sType:\\s\*(?<LogonType>\\d+)"*

###### *| eval LogonType=tonumber(LogonType)*

###### *| where LogonType IN (2,3,10)*

###### *| stats dc(LogonType) as distinct\_logon\_types values(LogonType) as logon\_types by Account\_Name*

###### *| where distinct\_logon\_types > 1*





###### Example Detection



###### When testing, a User Account produced:



###### Local Interactive Logon Events ,Network logon events



###### The alert triggered where both logon types have been detected for the same account, thereby confirming the effectiveness of the detection logic.



## SOC Triage Questions



Whenever this alert is triggered, a analyst should ask:



* ###### **What user account are we dealing with?**
* ###### **What logon methods were used?**
* ###### **Is it typical for the role or action that the user has engaged in?**
* ###### **Was this within working hours?**
* ###### **Should this be written down, tracked, and reported?**
* ###### **Has this user shown similar logon behaviour in the past, or is this a deviation from their usual pattern?**



Limitations

###### This project reflects junior SOC-level analysis and focuses on investigation logic rather than production alert deployment.

###### This warning does not set up the long-term behavioral baseline It may also trigger based on legitimate activity (for instance, IT or teleworking).

###### More information is needed before taking steps

