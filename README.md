# SOC Analyst Portfolio
**Abu Bakkar** · Windows security monitoring and alert investigation

I use a VirtualBox home lab to investigate Windows events in Wazuh. Each case records the evidence, my assessment, and what I still need to check.

## Investigations

| Case | Question | Assessment | Evidence |
| --- | --- | --- | --- |
| 01 | [Why did svchost.exe start RuntimeBroker.exe?](cases/01-runtimebroker/) | Likely benign · correlation pending | [Event fields](cases/01-runtimebroker/event.json) |

## Lab setup

A Windows 10 VM sends Security events through the Wazuh agent to a Wazuh 4.14.11 server. I use Threat Hunting to review alerts and PowerShell to check the files on disk.

## What I learned

A process creation alert records what started. To decide whether it needs escalation, I check who created the process, which account it ran under, its privileges, and the surrounding activity.

Only selected evidence from my own lab is included. I omitted IP addresses, local account names, machine identifiers and raw logs.
