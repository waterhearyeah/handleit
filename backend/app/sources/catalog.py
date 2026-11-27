"""Tools that can fill each slot, shown on the Customize page.

Everything here is fixed text written in code, never by the AI: the licence,
a one-line summary, the official documentation link and the install guide.
A tool is "supported" only if it has an adapter in app/sources/registry.py;
the others are listed so the user can see the options and how to install them.

Licences were checked against each project's own site or repository
(November 2026). Steps are kept general and point to the official docs for
exact commands, because commands change between versions.
"""

from dataclasses import dataclass, field

OPEN_SOURCE = "open-source"
FREE_TIER = "free-tier"  # free to use up to a limit, or with a paid tier for more
SUBSCRIPTION = "subscription"

SLOT_INFO = {
    "host": ("Host security", "Watches computers for attacks, risky changes and weak settings."),
    "mobile": ("Mobile management", "Keeps track of phones: apps, system version and whether they check in."),
    "network": ("Network (DNS)", "Sees which websites every device looks up, including devices without an agent."),
}


@dataclass(frozen=True)
class Tool:
    name: str  # the .env value; for supported tools, the registry key
    slot: str
    title: str
    licence: str  # OPEN_SOURCE, FREE_TIER or SUBSCRIPTION
    licence_note: str  # e.g. "GPL-2.0, free"
    summary: str
    docs: str  # official site or documentation
    guide: tuple[str, ...]  # fixed install steps
    env: tuple[str, ...] = field(default=())  # backend/.env variables its adapter needs


CATALOG: tuple[Tool, ...] = (
    # ---- Host security ----
    Tool(
        "wazuh", "host", "Wazuh", OPEN_SOURCE, "GPL-2.0, free",
        "Open-source security monitoring: agents on each computer report to a central manager.",
        "https://documentation.wazuh.com/",
        (
            "Install Docker Desktop on the computer that will run the monitor.",
            "Run the Wazuh manager with the official Docker setup (the wazuh-docker project). "
            "handleit reads only the manager; the indexer and dashboard are optional.",
            "On each Windows computer, install the Wazuh agent from the official download page "
            "and enrol it with the manager's address.",
            "In backend/.env, set the manager's API address, the API user and password, "
            "and the path to the manager's alerts.json file.",
            "In the backend folder, run `python -m app.wazuh_client` to check that your computers are listed.",
        ),
        ("WAZUH_API_URL", "WAZUH_API_USER", "WAZUH_API_PASSWORD", "WAZUH_ALERTS_PATH"),
    ),
    Tool(
        "ossec", "host", "OSSEC", OPEN_SOURCE, "GPL-2.0, free",
        "The open-source intrusion detection system that Wazuh grew out of.",
        "https://www.ossec.net/docs/",
        (
            "Install the OSSEC server on a Linux computer from the official packages.",
            "Install the OSSEC agent on each computer and register it with the server's key tool.",
            "OSSEC writes its alerts to a log file on the server.",
        ),
    ),
    Tool(
        "osquery", "host", "osquery with Fleet", OPEN_SOURCE, "Fleet is mostly MIT, free; premium features paid",
        "osquery answers questions about a computer like a database; Fleet manages osquery on many computers.",
        "https://fleetdm.com/docs/get-started",
        (
            "Run the Fleet server with its official Docker or binary setup (the free edition is enough).",
            "Install osquery on each computer with the installer package Fleet generates (fleetd).",
            "Turn on queries and policies in Fleet; results appear in its web page and API.",
        ),
    ),
    Tool(
        "elastic", "host", "Elastic Security", FREE_TIER,
        "Free Basic licence includes malware prevention; ransomware and behaviour protection are paid",
        "Elastic's security monitoring, using the Elastic Agent on each computer.",
        "https://www.elastic.co/security",
        (
            "Set up Elasticsearch and Kibana, yourself or as an Elastic Cloud trial.",
            "In Kibana, open Fleet and install the Elastic Agent with the Elastic Defend integration on each computer.",
            "Alerts appear in Kibana's Security app and its API.",
        ),
    ),
    Tool(
        "defender", "host", "Microsoft Defender for Endpoint", SUBSCRIPTION,
        "Paid Microsoft 365 or Defender for Business plan",
        "Microsoft's managed protection for Windows and other computers.",
        "https://learn.microsoft.com/defender-endpoint/",
        (
            "Get a plan that includes Defender for Endpoint or Defender for Business.",
            "Onboard each computer from the Microsoft Defender portal (onboarding package or Intune).",
            "Alerts are read through the Microsoft Defender API, using an app registration in Microsoft Entra ID.",
        ),
    ),
    # ---- Mobile management ----
    Tool(
        "headwind", "mobile", "Headwind MDM", OPEN_SOURCE, "Community Edition Apache-2.0, free; enterprise edition paid",
        "Open-source management for Android phones, run on your own server.",
        "https://h-mdm.com/",
        (
            "Install Docker Desktop on the computer that will run the server.",
            "Run the Headwind MDM server with its official Docker setup (the hmdm-docker project), "
            "giving it the address your phones will use to reach it.",
            "Sign in to the Headwind web panel and create a configuration for your phones.",
            "On each Android phone, install the Headwind launcher by scanning the enrolment QR code from the panel.",
            "In backend/.env, set the server address and a web panel user and password.",
            "In the backend folder, run `python -m app.headwind_client` to check that your phones are listed.",
        ),
        ("HEADWIND_URL", "HEADWIND_USER", "HEADWIND_PASSWORD"),
    ),
    Tool(
        "android-management", "mobile", "Android Management API", FREE_TIER,
        "Free to use; needs a Google account and Google Cloud project; not open source",
        "Google's own service for managing Android phones.",
        "https://developers.google.com/android/management",
        (
            "Create a Google Cloud project and turn on the Android Management API.",
            "Create an enterprise (with a Google account) and a policy for your phones.",
            "Enrol each phone with the enrolment QR code or token; device details are read through the API.",
        ),
    ),
    Tool(
        "intune", "mobile", "Microsoft Intune", SUBSCRIPTION, "Paid Intune or Microsoft 365 business plan",
        "Microsoft's device management for phones and computers.",
        "https://learn.microsoft.com/mem/intune/",
        (
            "Get a plan that includes Microsoft Intune.",
            "Set up Android Enterprise in the Intune admin center and enrol phones with the Company Portal app.",
            "Device details are read through the Microsoft Graph API, using an app registration in Microsoft Entra ID.",
        ),
    ),
    Tool(
        "manageengine", "mobile", "ManageEngine MDM Plus", FREE_TIER, "Free edition up to 25 devices; paid above",
        "Commercial device management with a free edition for small homes and offices.",
        "https://www.manageengine.com/mobile-device-management/",
        (
            "Sign up for the cloud version or install the on-premises server; the free edition covers 25 devices.",
            "Enrol each phone with the ManageEngine MDM app.",
            "Device details are available through its REST API.",
        ),
    ),
    # ---- Network (DNS) ----
    Tool(
        "adguard", "network", "AdGuard Home", OPEN_SOURCE, "GPL-3.0, free",
        "A DNS server for your own network that blocks ads, trackers and harmful sites, with a query log.",
        "https://github.com/AdguardTeam/AdGuardHome",
        (
            "Create a Tailscale auth key, then start AdGuard Home with handleit's Docker setup in "
            "deploy/adguard: it runs on its own Tailscale address, so Windows' use of port 53 is not a problem.",
            "Open its setup page, create an admin user, add the Security blocklists and turn on "
            "browsing security.",
            "Add each of your devices as a client, named exactly as handleit shows it.",
            "In Tailscale's DNS settings, add AdGuard's address as a nameserver and turn on Override local DNS.",
            "In backend/.env, set AdGuard's address and the admin user and password.",
        ),
        ("ADGUARD_URL", "ADGUARD_USER", "ADGUARD_PASSWORD"),
    ),
    Tool(
        "pihole", "network", "Pi-hole", OPEN_SOURCE, "EUPL-1.2, free",
        "A popular DNS server for home networks that blocks unwanted sites, with a query log.",
        "https://docs.pi-hole.net/",
        (
            "Create a Tailscale auth key and choose an admin password, then start Pi-hole with handleit's "
            "Docker setup in deploy/pihole: it runs on its own Tailscale address, so Windows' use of port 53 "
            "is not a problem.",
            "Open its admin page, add a malware blocklist (e.g. the URLhaus list in deploy/pihole/README.md) "
            "and update Gravity.",
            "Under Group Management > Clients, add each of your devices by its Tailscale address, with its "
            "name exactly as handleit shows it as the comment.",
            "In Tailscale's DNS settings, add Pi-hole's address as a nameserver and turn on Override local DNS.",
            "In backend/.env, set Pi-hole's address and admin password.",
        ),
        ("PIHOLE_URL", "PIHOLE_PASSWORD"),
    ),
    Tool(
        "technitium", "network", "Technitium DNS Server", OPEN_SOURCE, "GPL-3.0, free",
        "A full DNS server for Windows, Linux or Docker, with blocking and a query log.",
        "https://technitium.com/dns/",
        (
            "Install Technitium DNS Server on Windows, Linux or Docker, where port 53 is free.",
            "Open its web console, set a password and add blocklists.",
            "Point your devices at it: in your router, on each device, or in Tailscale's DNS settings.",
        ),
    ),
    Tool(
        "nextdns", "network", "NextDNS", FREE_TIER, "Free up to 300,000 queries a month; paid plan for more",
        "A DNS filtering service in the cloud: nothing to run at home.",
        "https://nextdns.io/",
        (
            "Create a NextDNS account and a configuration, and turn on its security lists.",
            "Set your router or each device to use the configuration's DNS addresses or the NextDNS app.",
            "Query logs are available in its web page and API.",
        ),
    ),
    Tool(
        "umbrella", "network", "Cisco Umbrella", SUBSCRIPTION, "Paid subscription",
        "Cisco's cloud DNS security service for businesses.",
        "https://umbrella.cisco.com/",
        (
            "Get a Cisco Umbrella subscription.",
            "Point your network's DNS at Umbrella, or install its roaming client on each device.",
            "Activity reports are read through the Umbrella reporting API.",
        ),
    ),
)


def tools_for(slot: str) -> list[Tool]:
    """The catalogue's tools for one slot, in display order."""
    return [t for t in CATALOG if t.slot == slot]


def find(slot: str, name: str) -> Tool | None:
    """One tool by slot and name, or None."""
    return next((t for t in CATALOG if t.slot == slot and t.name == name), None)
