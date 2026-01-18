from dictionaryprogram import rule_suspicious_powershell
test_events =[
    {
        "event_type": "process_start",
        "process": {"name": "powershell.exe", "commandline": "powershell -Nop -enc aQB1AHgA"},
        "user": "bob",
        "host": "A1234"
    },
    {
        "event_type": "process_start",
        "process": {"name": "powershell.exe", "commandline": "powershell Get-process"},
        "user": "alice",
        "host": "A2345"
    },
    {
        "event_type": "process_start",
        "process": {"name": "cmd.exe", "commandline": "cmd /c dir"},
        "user": "rames",
        "host": "A3456"
    },
]
for i, ev in enumerate(test_events, start=1):
    matched, reason=rule_suspicious_powershell(ev)
    print(f"Event {i}: matched={matched} | reason={reason}")