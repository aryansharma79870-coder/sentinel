/*
  Sentinel YARA rules.

  Design rule: a rule must need CONTEXT, not a single common string. A lone
  "cmd.exe" or "powershell" appears in thousands of legitimate programs, so rules
  here require combinations (download + execute, macro auto-run + shell, ...).
  meta.severity is 1 (weak) to 5 (near-certain) and feeds the risk score.

  API-name and packer checks for Windows executables (injection, keylogging, UPX)
  live in file_deep.analyze_pe_deep, where they are weighed together with other
  evidence. Alone, those names also appear in debuggers, antivirus and Windows itself.
*/

rule EICAR_Test_File
{
    meta:
        description = "EICAR standard antivirus test file"
        severity = 5
        category = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell downloads content and executes it"
        severity = 4
        category = "downloader"
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "Net.WebClient" ascii wide nocase
        $dl4 = "Invoke-WebRequest" ascii wide nocase
        $dl5 = "Start-BitsTransfer" ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = /\biex\b\s*[\(\$"']/ ascii wide nocase
        $ex3 = "Start-Process" ascii wide nocase
        $ex4 = "FromBase64String" ascii wide nocase
    condition:
        any of ($dl*) and any of ($ex*)
}

rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell launched with an encoded payload"
        severity = 4
        category = "obfuscation"
    strings:
        $ps = "powershell" ascii wide nocase
        $flag = /\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{30,}/ ascii wide nocase
    condition:
        $ps and $flag
}

rule Office_Macro_AutoExec_Shell
{
    meta:
        description = "Office macro that runs automatically and launches processes"
        severity = 4
        category = "macro"
    strings:
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "Auto_Open" ascii nocase
        $auto3 = "Document_Open" ascii nocase
        $auto4 = "Workbook_Open" ascii nocase
        $run1 = "CreateObject" ascii nocase
        $run2 = "WScript.Shell" ascii nocase
        $run3 = "Shell(" ascii nocase
        $run4 = "URLDownloadToFile" ascii nocase
    condition:
        any of ($auto*) and any of ($run*)
}

rule Mimikatz_Credential_Theft
{
    meta:
        description = "Mimikatz or LSASS credential dumping strings"
        severity = 5
        category = "credential_theft"
    strings:
        $m1 = "mimikatz" ascii wide nocase
        $m2 = "sekurlsa::logonpasswords" ascii wide nocase
        $m3 = "gentilkiwi" ascii wide nocase
        $m4 = "lsadump::sam" ascii wide nocase
        $m5 = "privilege::debug" ascii wide nocase
    condition:
        2 of them
}

rule Ransomware_Note_Wording
{
    meta:
        description = "Ransom-note style wording with payment instructions"
        severity = 4
        category = "ransomware"
    strings:
        $a = "your files have been encrypted" ascii wide nocase
        $b = "decrypt your files" ascii wide nocase
        $c = "bitcoin" ascii wide nocase
        $d = "private key" ascii wide nocase
        $e = "tor browser" ascii wide nocase
        $f = "all your files" ascii wide nocase
    condition:
        ($a or $b or $f) and ($c or $d or $e)
}

rule Ransomware_Backup_Destruction
{
    meta:
        description = "Deletes shadow copies / disables recovery"
        severity = 5
        category = "ransomware"
    strings:
        $v = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $w = /wmic\s+shadowcopy\s+delete/ ascii wide nocase
        $b = /bcdedit[^\n]{0,60}recoveryenabled[^\n]{0,10}no/ ascii wide nocase
        $wb = /wbadmin\s+delete\s+(catalog|backup)/ ascii wide nocase
    condition:
        any of them
}

rule Webshell_PHP_Eval
{
    meta:
        description = "PHP web shell executing request data"
        severity = 5
        category = "webshell"
    strings:
        $php = "<?php" ascii nocase
        $e1 = /eval\s*\(\s*(base64_decode\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)/ ascii nocase
        $e2 = /assert\s*\(\s*\$_(POST|GET|REQUEST)/ ascii nocase
        $e3 = /(system|passthru|shell_exec|exec)\s*\(\s*\$_(POST|GET|REQUEST)/ ascii nocase
    condition:
        $php and any of ($e*)
}

rule LOLBin_Abuse_Command_Lines
{
    meta:
        description = "Command lines that abuse trusted Windows tools to fetch or run code"
        severity = 4
        category = "lolbin"
    strings:
        $c1 = /certutil(\.exe)?[^\n]{0,40}-urlcache/ ascii wide nocase
        $c2 = /bitsadmin(\.exe)?[^\n]{0,40}\/transfer/ ascii wide nocase
        $c3 = /regsvr32(\.exe)?[^\n]{0,40}(\/i:https?|scrobj\.dll)/ ascii wide nocase
        $c4 = /mshta(\.exe)?\s+(https?:|vbscript:|javascript:)/ ascii wide nocase
        $c5 = /rundll32(\.exe)?[^\n]{0,40}javascript:/ ascii wide nocase
        $c6 = /wmic[^\n]{0,30}process\s+call\s+create/ ascii wide nocase
    condition:
        any of them
}

rule Script_Dropper_Startup_Persistence
{
    meta:
        description = "Script drops an executable and adds autorun persistence"
        severity = 3
        category = "persistence"
    strings:
        $run = /currentversion\\run/ ascii wide nocase
        $st = /\\start menu\\programs\\startup/ ascii wide nocase
        $drop1 = /\\appdata\\(roaming|local)\\[^\r\n"']{0,60}\.(exe|dll|vbs|bat|ps1)/ ascii wide nocase
        $drop2 = /%(appdata|temp|public)%\\[^\r\n"']{0,60}\.(exe|dll|vbs|bat|ps1)/ ascii wide nocase
    condition:
        ($run or $st) and any of ($drop*)
}
