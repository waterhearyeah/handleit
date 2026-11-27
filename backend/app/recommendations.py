"""Fixed actions shown under "What you can do". Written here, never by the AI.

Each rule ID the lab produces maps to one group of 1-3 safe actions for a
home user. Any other rule gets GENERIC. The AI explains an alert; it does not
choose what the user should do.
"""

# ---- Windows (Wazuh) ----

_REGISTRY = [
    "If you installed or updated software around this time, this is expected and needs no action.",
    "Let Windows Update finish, then restart the computer.",
    "If you did not change anything, run a full scan with Windows Security.",
]
_VULNERABLE_SOFTWARE = [
    "Update the software named in the alert to its latest version.",
    "If you no longer use it, uninstall it.",
    "Turn on automatic updates so security fixes arrive without you having to remember.",
]
_RECOMMENDED_SETTING = [
    "This is a recommended Windows security setting that is not turned on. It is advice, not an attack.",
    "If you want stronger protection, ask someone technical to apply the setting named in the alert.",
]
_FAILED_SIGN_IN = [
    "If you or someone at home mistyped a password, no action is needed.",
    "If nobody was signing in at that time, change the account's password from another device you trust.",
    "Use a PIN or Windows Hello, so the password is typed less often.",
]
_SIGN_IN = [
    "Check that the time matches when someone at home was using the computer.",
    "If it does not, change the account's password and look for unknown accounts in Settings > Accounts.",
]
_SERVICE_CHANGE = [
    "If you just installed or updated software, this is expected.",
    "If not, look in Settings > Apps for programs you do not recognise and remove them.",
    "Run a full scan with Windows Security.",
]
_SYSTEM_ERROR = [
    "Restart the computer; most of these errors go away on their own.",
    "Install any pending Windows updates.",
    "If the error appears every day, ask someone technical to look at it.",
]
_LICENCE_CHECK = [
    "This is Windows checking its licence. No action is needed.",
    "If Windows says it is not activated, check Settings > System > Activation.",
]
_APP_INSTALLED = [
    "Check that you or someone at home installed this program.",
    "If nobody did, uninstall it in Settings > Apps and run a full scan with Windows Security.",
]
_CLOCK_CHANGED = [
    "Check that the clock shows the right time and that 'Set time automatically' is on.",
]
_FILE_CHANGED = [
    "If you installed updates or changed this file yourself, no action is needed.",
    "If not, run a full scan with Windows Security.",
]
_MONITORING_AGENT = [
    "This is about the monitoring software itself, not an attack.",
    "If it keeps happening, restart the computer so the monitoring agent can catch up.",
]

# ---- Android (Headwind posture rules, see app/posture.py) ----

_PHONE_APP_INSTALLED = [
    "Check that you or someone at home installed this app.",
    "If not, uninstall it and check what permissions it was given in Settings > Apps.",
]
_PHONE_APP_REMOVED = ["If you did not remove this app, check whether someone else used the phone."]
_PHONE_UPDATED = ["Updates are normal and keep the phone safe. No action is needed."]
_PHONE_OFFLINE = [
    "Check that the phone is switched on and connected to Wi-Fi.",
    "If it is lost, use Find My Device to locate or lock it.",
]
_PHONE_ONLINE = ["The phone is reporting again. No action is needed."]

# ---- Network (DNS rules, see app/dns.py) ----

_DNS_THREAT_BLOCKED = [
    "Your DNS filter stopped this device from reaching a site on a malware or phishing list, so the site was "
    "not reached.",
    "If nobody at home tried to open it, run a full virus scan on this device.",
    "Look for apps or browser extensions you do not recognise and remove them.",
]
_DNS_RISKY_BLOCKED = [
    "The site was blocked because sites like it are often misused, not because it is known to be harmful.",
    "If you need it, ask someone technical whether it is safe before allowing it in your DNS filter.",
]
_DNS_BYPASS = [
    "Some browsers and apps try to use their own private DNS; your DNS filter blocked it so monitoring "
    "keeps working.",
    "If it keeps happening, look for VPN or proxy apps you do not recognise on this device.",
]
_DNS_NEW_DEVICE = [
    "Check that you know this device: a new phone, a guest's device or a smart TV.",
    "If you do not, remove it in your Tailscale admin console and change your Wi-Fi password.",
]
_DNS_FAILURES = [
    "Many lookups of names that do not exist can be a sign of malware, or of an app that is set up wrongly.",
    "Run a full virus scan on this device.",
    "If it keeps happening, ask someone technical to look at it.",
]

RECOMMENDATIONS: dict[str, list[str]] = {
    **dict.fromkeys(["550"], _FILE_CHANGED),
    **dict.fromkeys(["594", "597", "598", "750", "751", "752"], _REGISTRY),
    **dict.fromkeys(["23503", "23504", "23505", "23506"], _VULNERABLE_SOFTWARE),
    **dict.fromkeys(["19005", "19009", "19012", "19013", "19014", "19015"], _RECOMMENDED_SETTING),
    **dict.fromkeys(["60104", "60122"], _FAILED_SIGN_IN),
    **dict.fromkeys(["60118", "60137", "67022", "67023", "67024", "67028"], _SIGN_IN),
    **dict.fromkeys(["61104", "61138"], _SERVICE_CHANGE),
    **dict.fromkeys(["60602", "60702", "60775", "60776", "61020", "61060", "61102", "61110"], _SYSTEM_ERROR),
    **dict.fromkeys(["60642", "60644", "60646"], _LICENCE_CHECK),
    **dict.fromkeys(["60610", "60612"], _APP_INSTALLED),
    **dict.fromkeys(["60132"], _CLOCK_CHANGED),
    **dict.fromkeys(["202", "203", "204", "205", "502", "503"], _MONITORING_AGENT),
    "100101": _PHONE_APP_INSTALLED,
    "100102": _PHONE_APP_REMOVED,
    "100103": _PHONE_UPDATED,
    "100110": _PHONE_UPDATED,
    "100130": _PHONE_OFFLINE,
    "100131": _PHONE_ONLINE,
    "100201": _DNS_NEW_DEVICE,
    "100210": _DNS_THREAT_BLOCKED,
    "100211": _DNS_RISKY_BLOCKED,
    "100212": _DNS_BYPASS,
    "100220": _DNS_FAILURES,
}

GENERIC = [
    "If this matches something you did around that time, no action is needed.",
    "Install any pending updates and restart the device.",
    "If it keeps happening or worries you, ask someone technical to look at it.",
]

# Shown when the user chooses "I'm worried", for any alert.
WORRIED_STEPS = [
    "From a different device you trust, change the passwords of the accounts used on this device.",
    "Look for apps or user accounts you do not recognise and remove them.",
    "Run a full virus scan (on Windows: Windows Security > Virus & threat protection > Full scan).",
    "If something still seems wrong, disconnect the device from Wi-Fi until it has been checked.",
]
WORRIED_GET_HELP = (
    "If the scan finds something, or you are still unsure, ask someone technical for help. "
    "Show them this alert and the steps you already took."
)


def actions_for(rule_id: str) -> list[str]:
    """The fixed actions for a rule, or the generic ones for a rule not in the table."""
    return RECOMMENDATIONS.get(rule_id, GENERIC)
