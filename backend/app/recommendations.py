"""Safe actions for "What you can do". Written here; the AI may only choose among them.

ACTIONS holds every action, by id. Each rule ID has a short list of the ids
that suit it (RULE_ACTIONS; rules not in the table use GENERIC):

- Before the user answers Llama's questions, the rule's first three actions
  are shown (default_actions).
- After the answers, Llama picks one to three ids from that rule's list to fit
  the situation. Code keeps only ids on the list (keep_allowed), so the AI can
  choose an action but never write one.
- For a high-severity alert the list starts with containment steps
  (HIGH_FIRST), and actions that say no action is needed are left out
  (REASSURING), whatever the rule or the AI's choice.
"""

ACTIONS: dict[str, str] = {
    # ---- General ----
    "no_action": "This matches something you or someone at home did, so no action is needed.",
    "watch": "Keep an eye on it: if it starts appearing more often, look at it again.",
    "restart": "Restart the device; many one-off errors go away on their own.",
    "install_updates": "Install any pending updates (Windows Update, or the phone's system update), then restart.",
    "auto_updates": "Turn on automatic updates so security fixes arrive without you having to remember.",
    "full_scan": "Run a full virus scan (on Windows: Windows Security > Virus & threat protection > Full scan).",
    "check_apps": "Look in Settings > Apps for programs you do not recognise and remove them.",
    "check_accounts": "Look for user accounts you do not recognise in Settings > Accounts.",
    "change_password": "Change the account's password from another device you trust.",
    "ask_technical": "If it keeps happening or worries you, ask someone technical to look at it.",
    "change_passwords_elsewhere": "From a different device you trust, change the passwords of the accounts "
                                  "used on this device.",
    "disconnect_device": "If anything about this device seems wrong, disconnect it from Wi-Fi until it has "
                         "been checked.",
    # ---- Software ----
    "update_software": "Update the software named in the alert to its latest version.",
    "already_updated": "If you have already updated it, the alert should stop after the next scan; if it does "
                       "not, check the version again.",
    "reinstall_software": "Uninstall the program named in the alert, restart, then install the latest version "
                          "from its official website.",
    "uninstall_unused": "If you no longer use the program named in the alert, uninstall it.",
    "confirm_install": "Check that you or someone at home installed this program.",
    "remove_unknown_program": "If nobody installed it, uninstall it in Settings > Apps and run a full virus scan.",
    # ---- Windows ----
    "registry_expected": "If you installed or updated software around this time, these changes are expected.",
    "setting_is_advice": "This is a recommended Windows security setting that is not turned on. It is advice, "
                         "not an attack.",
    "apply_setting": "If you want stronger protection, ask someone technical to apply the setting named in "
                     "the alert.",
    "mistyped_password": "If you or someone at home mistyped a password, no action is needed.",
    "use_pin": "Use a PIN or Windows Hello, so the password is typed less often.",
    "check_sign_in_time": "Check that the time matches when someone at home was using the computer.",
    "licence_check": "This is Windows checking its licence. No action is needed.",
    "check_activation": "If Windows says it is not activated, check Settings > System > Activation.",
    "check_clock": "Check that the clock shows the right time and that 'Set time automatically' is on.",
    "monitor_not_attack": "This is about the monitoring software itself, not an attack.",
    "restart_for_agent": "If it keeps happening, restart the computer so the monitoring agent can catch up.",
    # ---- Android ----
    "phone_confirm_app": "Check that you or someone at home installed this app.",
    "phone_remove_app": "Uninstall the app and check what permissions it was given in Settings > Apps.",
    "phone_app_removed": "If you did not remove this app, check whether someone else used the phone.",
    "phone_update_normal": "Updates are normal and keep the phone safe. No action is needed.",
    "phone_check_power": "Check that the phone is switched on and connected to Wi-Fi.",
    "phone_find": "If the phone is lost, use Find My Device to locate or lock it.",
    "phone_back_online": "The phone is reporting again. No action is needed.",
    # ---- Network (DNS) ----
    "dns_threat_blocked": "Your DNS filter stopped this device from reaching a site on a malware or phishing "
                          "list, so the site was not reached.",
    "check_extensions": "Look for apps or browser extensions you do not recognise and remove them.",
    "dns_risky_info": "The site was blocked because sites like it are often misused, not because it is known "
                      "to be harmful.",
    "dns_ask_allow": "If you need it, ask someone technical whether it is safe before allowing it in your DNS "
                     "filter.",
    "dns_bypass_info": "Some browsers and apps try to use their own private DNS; your DNS filter blocked it so "
                       "monitoring keeps working.",
    "check_vpn_apps": "Look for VPN or proxy apps you do not recognise on this device.",
    "confirm_device": "Check that you know this device: a new phone, a guest's device or a smart TV.",
    "remove_device": "If you do not know it, remove it in your Tailscale admin console and change your Wi-Fi "
                     "password.",
    "dns_failures_info": "Many lookups of names that do not exist can be a sign of malware, or of an app that "
                         "is set up wrongly.",
}

# Each list: the actions that suit a group of rules. The first three are the defaults.
_REGISTRY = ["registry_expected", "install_updates", "full_scan", "check_apps", "no_action", "ask_technical"]
_VULNERABLE_SOFTWARE = ["update_software", "uninstall_unused", "auto_updates", "already_updated",
                        "reinstall_software", "ask_technical"]
_RECOMMENDED_SETTING = ["setting_is_advice", "apply_setting", "ask_technical"]
_FAILED_SIGN_IN = ["mistyped_password", "change_password", "use_pin", "check_accounts", "full_scan",
                   "ask_technical"]
_SIGN_IN = ["check_sign_in_time", "change_password", "check_accounts", "no_action"]
_SERVICE_CHANGE = ["no_action", "check_apps", "full_scan", "ask_technical"]
_SYSTEM_ERROR = ["restart", "install_updates", "ask_technical", "no_action", "watch", "update_software",
                 "reinstall_software", "full_scan"]
_LICENCE_CHECK = ["licence_check", "check_activation"]
_APP_INSTALLED = ["confirm_install", "remove_unknown_program", "no_action", "full_scan"]
_CLOCK_CHANGED = ["check_clock", "no_action"]
_FILE_CHANGED = ["no_action", "full_scan", "install_updates", "ask_technical"]
_MONITORING_AGENT = ["monitor_not_attack", "restart_for_agent", "no_action"]
_PHONE_APP_INSTALLED = ["phone_confirm_app", "phone_remove_app", "no_action"]
_PHONE_MALICIOUS = ["phone_remove_app", "disconnect_device", "full_scan", "change_passwords_elsewhere",
                    "ask_technical"]
_PHONE_APP_REMOVED = ["phone_app_removed", "no_action"]
_PHONE_UPDATED = ["phone_update_normal"]
_PHONE_OFFLINE = ["phone_check_power", "phone_find", "no_action"]
_PHONE_ONLINE = ["phone_back_online"]
_DNS_THREAT_BLOCKED = ["dns_threat_blocked", "full_scan", "check_extensions", "ask_technical"]
_DNS_RISKY_BLOCKED = ["dns_risky_info", "dns_ask_allow", "no_action"]
_DNS_BYPASS = ["dns_bypass_info", "check_vpn_apps", "no_action"]
_DNS_NEW_DEVICE = ["confirm_device", "remove_device", "no_action"]
_DNS_FAILURES = ["dns_failures_info", "full_scan", "ask_technical", "watch"]

RULE_ACTIONS: dict[str, list[str]] = {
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
    "100150": _PHONE_MALICIOUS,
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

GENERIC = ["no_action", "install_updates", "ask_technical", "restart", "full_scan", "watch"]
DEFAULT_COUNT = 3  # actions shown before the user has answered
MAX_CHOSEN = 3  # actions the AI may pick after the answers

# High-severity alerts: these come first, and the reassuring actions are never offered.
HIGH_FIRST = ["change_passwords_elsewhere", "full_scan", "disconnect_device"]
REASSURING = {"no_action", "mistyped_password", "registry_expected", "licence_check", "setting_is_advice",
              "monitor_not_attack", "phone_update_normal", "phone_back_online", "dns_risky_info",
              "dns_bypass_info", "watch"}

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


def action_ids(rule_id: str, severity: str = "low") -> list[str]:
    """The ids of the actions that suit a rule (the generic ones for a rule not in the table).

    For a high-severity alert, the containment steps come first and the
    reassuring actions are left out.
    """
    ids = RULE_ACTIONS.get(rule_id, GENERIC)
    if severity != "high":
        return ids
    return HIGH_FIRST + [i for i in ids if i not in HIGH_FIRST and i not in REASSURING]


def default_actions(rule_id: str, severity: str = "low") -> list[str]:
    """The actions shown before the user has answered: the first three for this rule and severity."""
    return texts(action_ids(rule_id, severity)[:DEFAULT_COUNT])


def texts(ids: list[str]) -> list[str]:
    """The wording of actions, by id."""
    return [ACTIONS[i] for i in ids]


def keep_allowed(rule_id: str, chosen, severity: str = "low") -> list[str]:
    """Keep the ids the AI chose that are on this rule's list, without repeats, at most three."""
    allowed = action_ids(rule_id, severity)
    kept: list[str] = []
    for action_id in chosen if isinstance(chosen, list) else []:
        if isinstance(action_id, str) and action_id in allowed and action_id not in kept:
            kept.append(action_id)
    return kept[:MAX_CHOSEN]
