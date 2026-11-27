"""Application settings, loaded from backend/.env."""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/.env, resolved from this file so it loads from any working directory
ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


class Settings(BaseSettings):
    """Typed settings. Each field reads the upper-case variable of the same name."""

    # env_ignore_empty: a blank `NAME=` line in .env falls back to the default below
    model_config = SettingsConfigDict(
        env_file=ENV_FILE, env_file_encoding="utf-8", env_ignore_empty=True
    )

    api_host: str = "127.0.0.1"
    api_port: int = 8000
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # Wazuh Server API (manager, port 55000). SecretStr keeps the password out of logs.
    wazuh_api_url: str = ""
    wazuh_api_user: str = ""
    wazuh_api_password: SecretStr = SecretStr("")
    wazuh_verify_ssl: bool = False  # the lab manager uses a self-signed certificate
    wazuh_alerts_path: str = ""

    # Which tool fills each slot (app/sources/registry.py); "none" leaves a slot empty.
    host_source: str = "wazuh"
    mobile_source: str = "headwind"
    network_source: str = "none"

    # Headwind MDM server (read-only). Plain HTTP in the lab.
    headwind_url: str = ""
    headwind_user: str = ""
    headwind_password: SecretStr = SecretStr("")
    headwind_poll_seconds: int = 300
    headwind_offline_minutes: int = 15

    # AdGuard Home DNS server for the network slot (read-only). Plain HTTP over Tailscale in the lab.
    adguard_url: str = ""
    adguard_user: str = ""
    adguard_password: SecretStr = SecretStr("")
    adguard_poll_seconds: int = 60

    # Pi-hole v6, the other network-slot tool (read-only). It has one password and no user name.
    pihole_url: str = ""
    pihole_password: SecretStr = SecretStr("")
    pihole_poll_seconds: int = 60

    # Local Llama through Ollama, used only to explain alerts in plain language.
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2:3b"
    # After this, the standard explanation is shown instead (Llama took ~40 s on the lab laptop).
    ollama_timeout_seconds: int = 60

    # SQLite file holding ingested alerts; defaults to backend/handleit.db
    database_path: str = str(ENV_FILE.parent / "handleit.db")


settings = Settings()
