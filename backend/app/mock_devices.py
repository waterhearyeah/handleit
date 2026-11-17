"""Android devices, mock data until Headwind MDM is connected.

Moved here from the frontend's devices.ts so /api/devices is the one source
of devices. Every entry is flagged `"mock": True`.
"""

MOCK_ANDROID_DEVICES = [
    {
        "id": "alex-phone",
        "name": "Alex's phone",
        "kind": "phone",
        "os": "Android 14",
        "ip": "192.168.1.24",
        "mac": "58:CB:52:7D:04:E9",
        "status": "online",
        "source": "Headwind MDM",
        "lastSeen": "1 min ago",
        "position": {"x": 22, "y": 76},
        "alerts": [
            {"id": "c1", "time": "23:55", "level": 8, "ruleId": "100210",
             "description": "Blocked lookup to known phishing domain"},
            {"id": "c2", "time": "18:30", "level": 7, "ruleId": "100120",
             "description": "USB debugging switched on"},
            {"id": "c3", "time": "18:02", "level": 5, "ruleId": "100101",
             "description": "New app installed outside Play Store"},
        ],
        "mock": True,
    },
    {
        "id": "guest-phone",
        "name": "Guest phone",
        "kind": "phone",
        "os": "Android 12",
        "ip": "192.168.1.31",
        "mac": "F0:5C:77:A9:3B:12",
        "status": "offline",
        "source": "DNS filter only",
        "lastSeen": "2 h ago",
        "position": {"x": 78, "y": 76},
        "alerts": [],
        "mock": True,
    },
]
