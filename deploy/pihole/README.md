# Pi-hole for the network slot

Runs Pi-hole in Docker on its own Tailscale address, the same way as
`deploy/adguard`. It is the second network tool, to show that a slot's tool
can be swapped on handleit's Customize page. No virtual machine and no ports
on the Windows host.

## Set up

1. In the Tailscale admin console, **Settings > Keys > Generate auth key**:
   not reusable, not ephemeral. Copy it.
2. In this folder, copy `.env.example` to `.env`. Paste the key after
   `TS_AUTHKEY=`, choose a password for `PIHOLE_PASSWORD=`, and set `TZ=`.
3. Start it: `docker compose up -d`
4. In the admin console's **Machines** page, find the new device `pihole`,
   note its `100.x` address, and choose **Disable key expiry** for it. You can
   now delete the key from `.env`; the login is kept in `tailscale-state/`.
5. Open `http://<pihole 100.x>/admin` and sign in with `PIHOLE_PASSWORD`.
6. **Group Management > Lists**: add security blocklists next to the default ads list, e.g.
   the URLhaus malware list
   (`https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt`), then
   **Tools > Update Gravity**. (URLhaus's own `downloads/hostfile/` address
   answers *410 Gone* since 21 October 2026: abuse.ch's downloads now need a
   free Auth-Key. The address above is a public mirror built from the same data.)
7. **Group Management > Clients**: add each device by its Tailscale address,
   with the comment set to its name exactly as handleit shows it.
8. In `backend/.env` set `PIHOLE_URL=http://<pihole 100.x>` and
   `PIHOLE_PASSWORD` (the same password as step 2).

To send your devices' DNS to Pi-hole instead of AdGuard, change the Tailscale
nameserver (**DNS > Nameservers**) to the `pihole` device's address. **While
"Override local DNS" is on, your devices cannot open websites if the chosen
DNS server's containers are stopped.**
