from typing import Any
def get_nested(d: dict, path: str, default: Any ="") -> Any:
    cur: Any = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur
def rule_suspicious_powershell(event: dict) -> tuple[bool, str]:
    proc_name = str(get_nested(event, "process.name", "")).lower()
    cmdline = str(get_nested(event, "process.commandline", "")).lower()
    if proc_name not in ("powershell.exe", "pwsh.exe"):
        return (False, "Not Powershell")
    suspicious_terms =[
        "-enc", "encodedcommand",
        "iex", "invoke-expression",
        "iwr", "invoke-webrequest",      
        "downloadstring"        
    ]
    hits = [t for t in suspicious_terms if t in cmdline]
    if hits:
        return (True, f"Suspicious Powershell terms found: {hits}")
    return (False, "Powershell but no suspicious terms")

    