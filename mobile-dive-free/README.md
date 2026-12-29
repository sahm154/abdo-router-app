# Mobile Dive Free (experimental overlay)

Unsigned IPA built from PallavAg/mobile-dive at a pinned commit, with three overlay files:

- No internal packet-tunnel VPN extension and no Controls extension, so a free Apple ID can sign it.
- External loopback VPN required: sing-box MT / Clash Mi / WireGuard Loopback must return `10.7.0.1` to the iPhone.
- Local model only path is free; no ChatGPT subscription is needed for Local. It needs an 8 GB RAM iPhone, a 2.6 GB model download, and 10–40 minutes first setup.
- Developer Mode and AltStore/SideStore signing are required. Free signing expires in 7 days; max 3 sideloaded apps.

Install: download the IPA from Releases, sign/install with AltStore or SideStore, enable Developer Mode, start the loopback VPN, open the app, pair, then choose More options → Local.

This is experimental and untested on Abdo's iPhone until he installs it. Upstream is Apache-2.0; see upstream LICENSE/NOTICE.
