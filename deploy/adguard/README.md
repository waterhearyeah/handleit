# AdGuard Home for the network slot

Runs AdGuard Home in Docker on its own Tailscale address, so every device on
your tailnet can use it for DNS and handleit can tell the devices apart. No
virtual machine and no ports on the Windows host.

## Set up

1. In the Tailscale admin console, **Settings > Keys > Generate auth key**:
   not reusable, not ephemeral. Copy it.
2. In this folder, copy `.env.example` to `.env` and paste the key after
   `TS_AUTHKEY=`.
3. Start it: `docker compose up -d`
4. In the admin console's **Machines** page, find the new device `adguard`,
   note its `100.x` address, and choose **Disable key expiry** for it, so it
   keeps working after the usual 180 days. You can now delete the key from
   `.env`; the login is kept in `tailscale-state/`.
5. Open `http://<adguard 100.x>:3000` and finish AdGuard's setup page: admin
   web interface on all interfaces, port 80; DNS server on all interfaces,
   port 53; create an admin user.
6. In AdGuard: **Filters > DNS blocklists > Add blocklist > Choose from the
   list**, tick the **Security** lists; **Settings > General settings**, tick
   **Use AdGuard browsing security web service**.
7. **Settings > Client settings > Add client** for each device, named exactly
   as handleit shows it, with the device's Tailscale address as identifier.
8. Tailscale admin console, **DNS > Nameservers > Add nameserver > Custom**:
   the `adguard` device's `100.x` address; turn on **Override local DNS**.
9. In `backend/.env` set `ADGUARD_URL=http://<adguard 100.x>`,
   `ADGUARD_USER` and `ADGUARD_PASSWORD`.

**While "Override local DNS" is on, your devices cannot open websites if these
containers are stopped.** Turn the setting off when the lab is not running.
