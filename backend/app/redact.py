"""Redact saved samples of a DNS tool's answers: a query log is browsing history."""


class Redactor:
    """Replaces domains, addresses and names with stable placeholders, keeping the shape.

    The same value always gets the same placeholder, so a sample still shows
    which queries came from the same device.
    """

    DOMAIN_KEYS = {"name", "unicode_name", "host", "text", "value", "cname", "domain", "comment"}
    ADDRESS_KEYS = {"client", "ip", "ids", "ip_addrs", "original_answer", "answer", "upstream",
                    "disallowed_rule"}
    DROP_KEYS = {"whois", "whois_info"}  # can name the internet provider and location

    def __init__(self) -> None:
        self.seen: dict[str, str] = {}

    def _placeholder(self, value: str, kind: str) -> str:
        if value not in self.seen:
            self.seen[value] = f"<{kind}-{sum(1 for v in self.seen.values() if v.startswith('<' + kind)) + 1}>"
        return self.seen[value]

    def redact(self, value, key: str = ""):
        if isinstance(value, dict):
            return {k: self.redact(v, k) for k, v in value.items() if k not in self.DROP_KEYS}
        if isinstance(value, list):
            return [self.redact(v, key) for v in value]
        if isinstance(value, str) and value:
            if key in self.ADDRESS_KEYS:
                return self._placeholder(value, "address")
            if key in self.DOMAIN_KEYS:
                return self._placeholder(value, "domain")
        return value
