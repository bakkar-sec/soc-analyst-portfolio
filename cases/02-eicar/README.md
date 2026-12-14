# SOC 02 · From an EICAR test file to two quarantine records

**14 December 2026 | Windows 10 lab | Microsoft Defender Antivirus | Wazuh SIEM**

**Closed · Authorized test.** I found two detections at the same Downloads path and matched each one to a successful quarantine. The key was to include low-level alerts in the search.

## How the events reached Wazuh

```mermaid
flowchart TD
 F["Downloads / eicar.com.txt"] --> D["Defender real-time protection"]
 D --> A["A · 1116 · Explorer · 338"]
 D --> B["B · 1116 · Notepad · 341"]
 A --> C["1117 · Quarantine · 339"]
 B --> E["1117 · Quarantine · 342"]
 A -.-> L["Defender Operational log"]
 B -.-> L
 C -.-> L
 E -.-> L
 L --> W["Wazuh agent and manager"]
 W --> H["Threat Hunting · Match by endpoint and detection ID"]
```

Solid branches pair detections with actions. Dotted arrows show which records entered the log. The branches represent separate observations at different times.

1. **Test file.** The lab used `Downloads\eicar.com.txt`. Defender identified `Virus:DOS/EICAR_Test_File` (threat ID 2147519003) through Real-Time Protection. The Severe label describes the signature in this test.
2. **Explorer.** Defender wrote event 1116 with `C:\Windows\explorer.exe` as the process. Record 339 confirms quarantine for the detection in record 338.
3. **Notepad.** A file access such as opening or saving text can prompt a real-time check. Defender wrote a second 1116 naming `C:\Windows\System32\notepad.exe`. The provider was Defender. Record 341 does not identify the exact user action, prove file execution or establish that Notepad was infected.
4. **Collection.** The Windows agent collected `Microsoft-Windows-Windows Defender/Operational` through EventChannel. Wazuh mapped detections to rule 62123 and actions to 62124.
5. **Verification.** I paired records by endpoint and `data.win.eventdata.detectionID`. The common threat ID alone would have mixed the two pairs. Both 1117 records show Quarantine (2), SYSTEM, `0x00000000`, successful completion and no additional actions required.

## Windows timeline

| Pair | Record | Event | Process | Time PKT | Rule | Level |
|---|---|---|---|---|---|---|
| A | 338 | 1116 | explorer.exe | 04:23:36.972 | 62123 | 12 |
| A | 339 | 1117 | explorer.exe | 04:23:41.768 | 62124 | 3 |
| B | 341 | 1116 | notepad.exe | 04:23:49.346 | 62123 | 12 |
| B | 342 | 1117 | notepad.exe | 04:33:30.639 | 62124 | 3 |

The table uses Windows `systemTime` in UTC+5. Measuring from Defender `detectionTime` (04:23:36.656 and 04:23:49.326) to each 1117 systemTime gives **5.112 seconds** and **9 minutes 41.313 seconds**. The logs do not explain the longer gap or establish when isolation began.

## Reproduce the search

In Threat Hunting → Events select the lab endpoint and 04:20–04:40 PKT on 14 December. Clear authentication and severity filters. A level 12 minimum hides both level 3 actions.

```text
data.win.system.providerName: "Microsoft-Windows-Windows Defender" AND (data.win.system.eventID: "1116" OR data.win.system.eventID: "1117")
```

Expand each result. Compare detectionID, path and processName, then verify actionName, errorCode and additionalActionsString on 1117. A detection with actionName set to Not Applicable cannot establish the outcome alone.

**Scope.** A and B replace the original IDs. Usernames, network addresses and test file contents are omitted. The four records support closure of this lab test only.
