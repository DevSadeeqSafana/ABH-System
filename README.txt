# ABH WORLDWIDE MULTIPURPOSE COMPANY
## Inventory & Sales Management System

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  FIRST-TIME SETUP (do this once)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. Install Python from: https://www.python.org/downloads/
   ⚠️  IMPORTANT: During install, TICK "Add Python to PATH"

2. Double-click START.bat (Windows) or run: bash START.sh (Mac/Linux)

3. Your browser opens automatically. Log in with:
      Username : admin
      Password : admin1234

4. Go to My Profile → change your name, username and password.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  USING ON ONE COMPUTER ONLY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Just double-click START.bat every time you want to use the system.
Your browser will open automatically at: http://localhost:5000

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  USING ON MULTIPLE DEVICES (WiFi / LAN)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

This system can run on ONE main computer and be used from ANY
other device (phone, tablet, laptop) on the same WiFi — with
no extra software needed on those devices.

HOW IT WORKS:
  - Your main computer is the "server"
  - All other devices connect to it through your WiFi router
  - Other devices just open a browser — nothing to install

STEP 1: Set up the main (server) computer
  - Connect it to your WiFi router
  - Double-click START.bat
  - The black window will show two addresses like this:

        THIS COMPUTER  →  http://localhost:5000
        OTHER DEVICES  →  http://192.168.1.5:5000
                                   ↑
                          This is your LAN IP address.
                          It may be different on your network.

  - Keep this window open the whole time. Closing it stops the server.

STEP 2: Connect other devices
  Option A — Type the address manually (easiest):
    On any phone, tablet or laptop connected to the SAME WiFi,
    open any browser (Chrome, Safari, Firefox) and type:
        http://192.168.1.5:5000
    (use the exact address shown on your server screen)

  Option B — Use the shortcut file (most convenient):
    When the server starts, it creates a file called:
        CONNECT_FROM_OTHER_DEVICE.html
    Copy that file to a USB stick or send it via WhatsApp/email
    to the other device. Double-clicking it opens the app
    automatically — no typing needed.

  Option C — Save it as a bookmark:
    On the other device, open the address in the browser,
    then bookmark it / add to home screen. One tap from then on.

TIPS:
  ✔  The server computer does NOT need internet — just WiFi
  ✔  All devices see the same live data instantly
  ✔  Works on Windows, Mac, Android, iPhone, any tablet
  ✔  Up to 20+ devices can connect at the same time
  ✔  If the IP address changes (uncommon), just check the
     server window again and update the bookmark

TROUBLESHOOTING:
  "Cannot connect" on other device?
    → Make sure all devices are on the SAME WiFi network
    → Make sure the server (START.bat) is still running
    → Try turning off Windows Firewall temporarily, or add
      Python as an exception in firewall settings
    → Check the IP shown on the server screen matches what
      you typed in the browser

  Windows Firewall prompt:
    When you first run START.bat, Windows may ask
    "Allow Python to communicate on this network?"
    → Click "Allow Access" — this is required for other
      devices to connect.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  FILES IN THIS FOLDER
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  START.bat                    → Double-click to launch (Windows)
  START.sh                     → Launch on Mac/Linux
  app.py                       → Main application
  requirements.txt             → Python packages needed
  templates/index.html         → The interface
  abh_worldwide.db             → Your database (auto-created)
  CONNECT_FROM_OTHER_DEVICE    → Auto-created shortcut for
  .html                          other devices (after first run)

  ⚠️  BACKUP: Copy abh_worldwide.db regularly to keep your data safe.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  DATA & BACKUP
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  All data is stored in:  abh_worldwide.db
  To back up:  Copy that one file to a USB drive or cloud storage.
  To restore:  Replace the file with your backed-up copy.
  SQLite handles millions of records — suitable for 10+ years of use.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  EMAIL SETUP (for "Forgot Password")
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  The admin "Forgot Password" email is OFF by default — no email
  credentials are stored in this codebase (that is intentional: this
  code may be shared/hosted publicly, and secrets must never be
  committed to it).

  To enable it, create instance/config.json (this file is git-ignored
  and stays only on your machine) with:

      {
        "admin_email": "your-admin-inbox@example.com",
        "smtp_sender": "the-gmail-account-that-sends@example.com",
        "smtp_app_pass": "your gmail app password"
      }

  Use a Gmail "App Password" (Google Account → Security → App
  Passwords), never your real Gmail login password. You can also set
  these as environment variables instead (ABH_ADMIN_EMAIL,
  ABH_SMTP_SENDER, ABH_SMTP_APP_PASS) if you prefer.

  ⚠️  If this system was ever set up with email credentials written
  directly into app.py, treat that Gmail app password as compromised
  and regenerate it in your Google Account immediately.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  OFFLINE/ONLINE SYNC
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  You can link a LOCAL (offline-capable, e.g. a shop PC) install and an
  ONLINE (hosted) install of this same system so they share data:

    - Edits made online flow down to the local copy.
    - Edits made offline flow up once the local PC is back online.
    - If the same record was changed on both sides, ONLINE always wins.

  SETUP (do this once, on BOTH machines):

  1. Generate one shared secret (any long random string works) — this
     is what lets the two systems trust each other. Example, from a
     terminal: python -c "import secrets;print(secrets.token_hex(24))"

  2. On the LOCAL (offline) machine, edit/create instance/config.json:
        {
          "sync_role": "local",
          "sync_peer_url": "https://your-online-system-url",
          "sync_shared_key": "<the shared secret from step 1>"
        }

  3. On the ONLINE (hosted) machine, edit/create instance/config.json:
        {
          "sync_role": "online",
          "sync_peer_url": "http://<local machine's address>:5000",
          "sync_shared_key": "<the SAME shared secret from step 1>"
        }
     (If the online side is deployed on Vercel, it has no writable disk —
     set these as Environment Variables instead: ABH_SYNC_ROLE=online,
     ABH_SYNC_PEER_URL, ABH_SYNC_SHARED_KEY. See "DEPLOYING ONLINE TO
     VERCEL" below.)

  4. Restart both. Go to Staff (admin) → Sync to see status and to
     trigger a sync manually with "Sync Now". The local system also
     syncs automatically in the background every 5 minutes whenever it
     has internet access.

  GO-LIVE ORDER MATTERS:
  If the local system already has your real business data and the
  online system is brand new, log in and use the LOCAL system first,
  then click "Sync Now" there. The online system deliberately does NOT
  create its own admin account when paired with a peer — it waits to
  receive the real one from local, so the two systems don't end up
  with two different "admin" accounts. Until that first sync completes,
  the online login page won't have a working account yet.

  Staff logins sync too. If a record is edited on both systems before
  they can sync, the online system's version is always kept.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  DEPLOYING ONLINE TO VERCEL
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  The LOCAL (offline/shop-PC) install always uses SQLite + a local
  instance/config.json file exactly as described above — nothing in
  this section changes that.

  Vercel's servers don't have a writable disk, so the ONLINE deployment
  needs two things SQLite-on-a-shop-PC doesn't: a real database, and its
  settings supplied as Environment Variables instead of config.json.

  1. DATABASE — add Vercel's own Postgres storage to the project
     (Vercel dashboard → your project → Storage → Create Database →
     Postgres). It automatically sets a POSTGRES_URL (or similar)
     environment variable for you — the app already knows to look for
     it, nothing else to configure. (Any other Postgres works too, e.g.
     Neon directly — just set DATABASE_URL to its connection string.)

  2. ENVIRONMENT VARIABLES — in the Vercel project → Settings →
     Environment Variables, add:
        ABH_SECRET_KEY        (required — generate with:
                                python -c "import secrets;print(secrets.token_hex(32))")
        ABH_SYNC_ROLE          = online          (once ready to link to local)
        ABH_SYNC_PEER_URL      = http://<local machine's address>:5000
        ABH_SYNC_SHARED_KEY    = <same value as local's sync_shared_key>
        ABH_ADMIN_EMAIL, ABH_SMTP_SENDER, ABH_SMTP_APP_PASS
                               (optional — only if you want the "Forgot
                                Password" email on the online side too)

  3. Redeploy. The database tables are created automatically on first
     request — no separate setup command needed. If it's paired with a
     sync peer (ABH_SYNC_ROLE=online set), it will NOT create its own
     admin account — it waits to receive the real one from local's first
     sync (see GO-LIVE ORDER above). If you're not using sync yet, it
     seeds the default admin (admin / admin1234) like any fresh install.

  KNOWN LIMITATION: login rate-limiting and the forgot-password cooldown
  are kept in memory, which resets whenever Vercel spins up a fresh
  instance of the function (this can happen between requests on
  serverless). This doesn't affect the local install. Not a security
  hole — just means those specific limits are less strict online than
  the description elsewhere in this file implies.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ABH Worldwide Multipurpose Company
  Built with Python Flask + SQLite
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
