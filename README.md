# ElNino

A PS5 WebKit jailbreak chain for firmware **14.42**, **14.40**, **14.23**, **14.22**, **14.20**, **14.10** and **14.00**, by **BreadJS**, **Ascend** & **GK1899**.

Open the page in the PS5 browser and the chain runs automatically — all output
shows live in the on-screen **Logs** panel. Everything is served from this
directory over the LAN by `tools/host.js`: HTTPS for the page, UDP DNS spoofing,
and optional payload delivery. Make sure `elfldr.elf` is served at the site root.

## How to use (local hosting)

1. Find this computer's LAN IP (for example `ipconfig getifaddr en0` on macOS)
   and make sure the PS5 is on the same network.
2. Start the combined DNS + HTTPS host from this directory:
   ```bash
   sudo ./start.sh --ip <host LAN IP>
   ```
   Useful optional flags:
   - `--upstream <addr>` — resolver for non-blocked queries (default `8.8.8.8`)
   - `--dns-port <n>` — DNS UDP port (default `53`)
   - `--no-block-psn` — answer PlayStation/Sony domains with this machine's IP
     instead of NXDOMAIN
   - `--payloads <files>` — comma-separated ELF files to send to the console on
     TCP `9021` after the User's Guide opens
   - `--payload-delay <seconds>` — wait before each payload, including the first
     (default `2`)
   ```bash
   sudo ./start.sh --ip <host LAN IP> \
     --payloads payloads/pldmgr_v0.6.6.elf \
     --payload-delay 2
   ```
3. On your PS5, go to **Settings → Network → Set Up Internet Connection**, edit
   your connection, and set **DNS Settings** to **Manual** with the **Primary
   DNS** set to your computer's LAN IP. Leave **Secondary DNS** empty.
4. Open the **User's Guide** from Settings — with the DNS set, it resolves to
   this computer and loads the ElNino page. The chain runs `elfldr.elf` and
   shows progress in the Logs panel.
   - Without `--payloads`, only `elfldr.elf` is run; send ELFs manually to the
     console's loader on TCP `9021` (for example
     `nc <ps5 IP> 9021 < payload.elf`).
   - With `--payloads`, `host.js` sends the listed ELFs in order after the guide
     document is requested, waiting `--payload-delay` seconds before each one.
5. When finished, restore the PS5's DNS settings to automatic.

## Supported firmware

| Firmware | Status |
| :------: | :----- |
| 14.42    | 🟢 Supported |
| 14.40    | 🟢 Supported |
| 14.23    | 🟢 Supported |
| 14.22    | 🟢 Supported |
| 14.20    | 🟢 Supported |
| 14.10    | 🟢 Supported |
| 14.00    | 🟢 Supported |

## Credits

- **BreadJS**, **Ascend** & **GK1899** — authors
- **SSN (Jaden Miller)** — gave us userland R/W
- **TFujiwara** — gave NaN subscription for GLM 5.3
- **discodrew** — for using Claude subscription
- **UnknownLabs community** — thanks for the ride and the fun calls

## PR Credits

- **n13ldo** — small fixes for 14.00 support
- **siddhi ^^** — 14.40 and 14.42 support
