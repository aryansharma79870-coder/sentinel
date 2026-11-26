"""Process behaviour analysis: parent/child chains, command lines, paths, masquerading.

Pure module (imports only the scoring ledger) so the endpoint agent can run the
very same logic locally as a pre-filter before reporting to the backend.

The old rule was "any powershell.exe is high risk", which flags every admin and
developer. Context decides here: *who started it*, *with what arguments*,
*from where*, and *under what name*.
"""

from __future__ import annotations

import base64
import re

from app.services.scoring import Ledger

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe",
          "visio.exe", "eqnedt32.exe", "wordpad.exe"}
PDF_READERS = {"acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitphantompdf.exe", "sumatrapdf.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"}
# Only programs that exist to serve web requests. node.exe / java.exe are
# deliberately excluded: they run developer tools and spawn shells constantly.
WEB_SERVERS = {"w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat.exe", "tomcat9.exe", "sqlservr.exe"}

# If a shell sits anywhere under one of these, odd-looking command lines are
# usually tooling (IDEs, terminals, automation), so command-line weight is reduced.
DEV_TOOLS = {"code.exe", "cursor.exe", "node.exe", "claude.exe", "devenv.exe", "idea64.exe", "pycharm64.exe",
             "webstorm64.exe", "rider64.exe", "windowsterminal.exe", "wt.exe", "git-bash.exe", "python.exe",
             "pythonw.exe", "electron.exe", "docker.exe", "dockerd.exe", "powershell_ise.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash.exe", "wsl.exe"}
LOLBINS = SHELLS | {"rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "installutil.exe",
                    "regasm.exe", "regsvcs.exe", "msbuild.exe", "wmic.exe", "schtasks.exe", "cmstp.exe", "forfiles.exe",
                    "odbcconf.exe", "mavinject.exe", "pcalua.exe", "ieexec.exe", "msdt.exe", "control.exe"}

# system binary -> (the only legitimate parents, legitimate folder)
SYSTEM_RULES = {
    "svchost.exe": ({"services.exe", "mmc.exe", "msmpeng.exe"}, r"\windows\system32"),
    "lsass.exe": ({"wininit.exe"}, r"\windows\system32"),
    "services.exe": ({"wininit.exe"}, r"\windows\system32"),
    "csrss.exe": (set(), r"\windows\system32"),
    "winlogon.exe": (set(), r"\windows\system32"),
    "smss.exe": (set(), r"\windows\system32"),
    "wininit.exe": (set(), r"\windows\system32"),
    "taskhostw.exe": (set(), r"\windows\system32"),
    "dllhost.exe": (set(), r"\windows\system32"),
    "spoolsv.exe": ({"services.exe"}, r"\windows\system32"),
    "explorer.exe": (set(), r"\windows"),
    "conhost.exe": (set(), r"\windows\system32"),
    "sihost.exe": (set(), r"\windows\system32"),
}

SUSPICIOUS_DIRS = (r"\appdata\local\temp\\", r"\windows\temp\\", r"\users\public\\", r"\$recycle.bin\\",
                   r"\programdata\\", r"\downloads\\", r"\appdata\roaming\\", r"\perflogs\\", r"\intel\logs\\")

# (regex, label, points, group)
CMD_RULES: list[tuple[re.Pattern, str, int, str]] = [(re.compile(p, re.I), l, pts, g) for p, l, pts, g in [
    (r"\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", "runs an encoded (hidden) PowerShell command", 35, "obfuscation"),
    (r"(invoke-expression|\biex\b\s*[\(\$\"']|\|\s*iex\b)", "executes text as code (Invoke-Expression)", 25, "execution"),
    (r"(downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|start-bitstransfer)", "downloads content from the internet", 22, "download"),
    (r"certutil(\.exe)?[^\n]{0,60}-(urlcache|decode|encode)", "abuses certutil to download or decode files", 40, "lolbin"),
    (r"bitsadmin(\.exe)?[^\n]{0,60}/(transfer|addfile)", "abuses bitsadmin to download files", 38, "lolbin"),
    (r"regsvr32(\.exe)?[^\n]{0,60}(/i:https?|scrobj\.dll)", "abuses regsvr32 to run remote code", 45, "lolbin"),
    (r"mshta(\.exe)?\s+(https?:|vbscript:|javascript:)", "abuses mshta to run remote script", 45, "lolbin"),
    (r"rundll32(\.exe)?[^\n]{0,80}(javascript:|vbscript:|,\s*#\d+)", "abuses rundll32 to run script or hidden exports", 38, "lolbin"),
    (r"wmic(\.exe)?[^\n]{0,60}process\s+call\s+create", "creates processes through WMI", 30, "lolbin"),
    (r"msiexec(\.exe)?[^\n]{0,40}/(q|quiet)[^\n]{0,60}https?://", "silently installs a package from the internet", 35, "lolbin"),
    (r"-(executionpolicy|ep)\s+bypass", "bypasses PowerShell execution policy", 15, "evasion"),
    (r"-w(indowstyle)?\s+hidden|-windowstyle\s+h\b", "runs with a hidden window", 12, "evasion"),
    (r"\s-nop(rofile)?\b[^\n]{0,40}\s-(nonI|noni|w\b)", "runs PowerShell in stealth mode (no profile, non-interactive)", 8, "evasion"),
    (r"set-mppreference[^\n]{0,60}disable|add-mppreference[^\n]{0,40}exclusion|netsh\s+advfirewall[^\n]{0,40}(off|disable)", "disables antivirus or firewall", 40, "evasion"),
    (r"schtasks(\.exe)?[^\n]{0,20}/create", "creates a scheduled task (persistence)", 18, "persistence"),
    (r"reg(\.exe)?\s+add[^\n]{0,80}\\run(once)?\b", "adds an autorun registry entry (persistence)", 22, "persistence"),
    (r"vssadmin(\.exe)?[^\n]{0,30}delete\s+shadows|wmic[^\n]{0,30}shadowcopy\s+delete|bcdedit[^\n]{0,60}recoveryenabled[^\n]{0,10}no|wbadmin\s+delete", "deletes backups (ransomware behaviour)", 60, "ransomware"),
    (r"mimikatz|sekurlsa::|lsadump::|privilege::debug", "uses Mimikatz credential theft", 70, "credential_theft"),
    (r"procdump[^\n]{0,40}lsass|comsvcs\.dll[^\n]{0,30}minidump|rundll32[^\n]{0,60}comsvcs", "dumps LSASS memory to steal passwords", 65, "credential_theft"),
    (r"net(1)?\s+user\s+\S+\s+\S+\s+/add|net(1)?\s+localgroup\s+administrators\s+\S+\s+/add", "creates a new administrator account", 45, "persistence"),
    (r"attrib(\.exe)?\s+\+[hs]\s+\+[hs]", "hides files with system+hidden attributes", 12, "evasion"),
    (r"cmd(\.exe)?\s+/c\s+(echo|type)[^\n]{0,120}>\s*[^\s]+\.(bat|vbs|ps1|js)", "writes a script file then runs it", 20, "execution"),
    (r"frombase64string", "decodes base64 at runtime", 14, "obfuscation"),
    (r"(whoami\s+/(priv|all)|net\s+group\s+\"?domain admins|nltest\s+/dclist|arp\s+-a|ipconfig\s+/all)[^\n]{0,40}(&&|\|\||;|&)\s*(whoami|net\s|nltest|arp|ipconfig)", "chains reconnaissance commands", 15, "discovery"),
]]

# Legitimate parents for each shell (so "explorer -> powershell" is not an alert).
NORMAL_SHELL_PARENTS = {"explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe", "wt.exe",
                        "conhost.exe", "code.exe", "devenv.exe", "idea64.exe", "pycharm64.exe", "claude.exe", "node.exe",
                        "python.exe", "pythonw.exe", "git-bash.exe", "bash.exe", "sshd.exe", "openconsole.exe",
                        "svchost.exe", "services.exe", "taskeng.exe", "taskhostw.exe", "msiexec.exe"}


def _lev1(a: str, b: str) -> bool:
    """True when strings differ by exactly one edit (substitution / insert / delete / swap)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


def _norm(path: str) -> str:
    return (path or "").lower().replace("/", "\\")


def _decode_ps_encoded(cmdline: str) -> str | None:
    m = re.search(r"\s-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{20,})", cmdline, re.I)
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
        text = raw.decode("utf-16-le", errors="ignore")
        return text if sum(c.isprintable() for c in text) > len(text) * 0.8 else None
    except Exception:
        return None


def analyze_process(name: str, parent: str | None = None, cmdline: str | None = None,
                    exe_path: str | None = None, *, ancestors: list[str] | None = None) -> dict:
    """Score one process from its context. Returns the ledger result plus facts.

    ``ancestors`` is the chain of parent process names above ``parent`` (nearest
    first). It lets a shell started under an IDE or terminal be judged as tooling.
    """
    led = Ledger(caps={"chain": 70, "cmdline": 80, "path": 30, "identity": 60})
    n = (name or "").lower().strip()
    par = (parent or "").lower().strip()
    cmd = cmdline or ""
    path = _norm(exe_path)
    facts: dict = {"name": n, "parent": par}

    # ── parent -> child chains ────────────────────────────────────────
    if n in LOLBINS or n in SHELLS:
        if par in OFFICE:
            led.add("office_child", "chain", 65, f"{par} (an Office program) launched {n}: the classic macro-malware pattern")
        elif par in PDF_READERS:
            led.add("pdf_child", "chain", 55, f"{par} (a PDF reader) launched {n}, which documents should never do")
        elif par in WEB_SERVERS and n in SHELLS:
            led.add("webserver_child", "chain", 60, f"{par} (a web server) launched {n}: a sign of a web shell")
        elif par in BROWSERS and n in SHELLS:
            led.add("browser_child", "chain", 28, f"{par} (a browser) launched {n}")
        elif par == "wmiprvse.exe" and n in SHELLS:
            led.add("wmi_child", "chain", 35, f"launched through WMI ({par} -> {n}), a common lateral-movement technique")
        elif par == "mshta.exe" or par == "wscript.exe" or par == "cscript.exe":
            if n in SHELLS and n != par:
                led.add("scripthost_child", "chain", 30, f"a script host ({par}) launched {n}")
        elif par and par not in NORMAL_SHELL_PARENTS and n in SHELLS:
            led.add("odd_parent", "chain", 10, f"{n} was started by an unusual parent ({par})")

    # system processes with the wrong parent or in the wrong folder
    if n in SYSTEM_RULES:
        parents, folder = SYSTEM_RULES[n]
        if parents and par and par not in parents:
            led.add("sys_parent", "identity", 45, f"{n} was started by {par}, but the real one is only started by {', '.join(sorted(parents))}")
        if path and folder not in path:
            led.add("masquerade", "identity", 50, f"{n} is running from {exe_path}, not from the Windows folder: it is impersonating a system process")
    else:
        for sysname in SYSTEM_RULES:
            if _lev1(n, sysname) or (n.replace("0", "o").replace("1", "l") == sysname and n != sysname):
                led.add("lookalike_name", "identity", 45, f"{n} is a one-letter variation of the Windows process {sysname}")
                break

    # ── location ──────────────────────────────────────────────────────
    if path:
        hit = next((d.rstrip("\\") for d in SUSPICIOUS_DIRS if d.rstrip("\\") in path), None)
        if hit and n not in ("onedrive.exe", "teams.exe", "code.exe", "slack.exe", "discord.exe", "update.exe", "squirrel.exe"):
            pts = 18 if n in LOLBINS else 14
            led.add("odd_path", "path", pts, f"runs from a location programs are not normally installed in ({hit.strip(chr(92))})")
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|com|bat|cmd)$", path):
            led.add("double_ext_proc", "path", 30, "the running file has a disguised double extension")

    # ── command line ──────────────────────────────────────────────────
    decoded = _decode_ps_encoded(cmd) if cmd else None
    scan_text = cmd + ("\n" + decoded if decoded else "")
    seen_groups: dict[str, int] = {}
    for pattern, label, pts, group in CMD_RULES:
        if pattern.search(scan_text):
            # Several hits in one group are one behaviour, not several.
            if seen_groups.get(group, 0) >= 2:
                continue
            seen_groups[group] = seen_groups.get(group, 0) + 1
            suffix = " (inside the decoded command)" if decoded and pattern.search(decoded) and not pattern.search(cmd) else ""
            led.add(f"cmd_{len(led.signals)}", "cmdline", pts, f"{label}{suffix}")
    if decoded:
        facts["decoded_command"] = decoded[:200]

    # Tooling context: generic suspicious-looking arguments under a developer
    # tool are far more often automation than attack. Strong, unambiguous
    # behaviours (ransomware, credential theft) are kept at full weight.
    chain = [par] + [a.lower() for a in (ancestors or [])]
    if any(c in DEV_TOOLS for c in chain) and n in SHELLS:
        kept = [s for s in led.signals if s.category == "cmdline"
                and any(k in s.text for k in ("ransomware", "backups", "Mimikatz", "LSASS", "administrator account"))]
        if not kept:
            led.scale(("cmdline",), 0.4)
            led.info("dev_context", "cmdline", "started under developer tooling (an editor, terminal or script runner), which lowers suspicion")
    if len(cmd) > 2000:
        led.add("very_long_cmd", "cmdline", 8, "command line is extremely long (typical of embedded payloads)")

    # ── plain shell / script host: context only ───────────────────────
    if not led.signals and n in SHELLS:
        led.info("plain_shell", "chain", f"{n} is a normal administration tool; nothing suspicious about how it was started")

    r = led.result(empty="no suspicious behaviour found")
    r["facts"] = facts
    return r
