# ─── Email Configuration ──────────────────────────────────────────────────────
# Configure your SMTP settings here to enable real email OTP delivery.
#
# For Gmail:
#   1. Enable 2-Step Verification on your Google account.
#   2. Go to: Google Account → Security → App Passwords
#   3. Generate a new App Password for "Mail".
#   4. Paste it below as SMTP_PASSWORD.
#
# For Outlook / Office 365:
#   SMTP_HOST = "smtp.office365.com"
#   SMTP_PORT = 587
#   SMTP_USE_TLS = True
# ──────────────────────────────────────────────────────────────────────────────

SMTP_HOST     = "smtp.gmail.com"
SMTP_PORT     = 587
SMTP_USE_TLS  = True          # Use STARTTLS (recommended)

# ── Sender credentials ────────────────────────────────────────────────────────
SMTP_USER     = "vaidehiahir22@gnu.ac.in"       # The Gmail address you send FROM
SMTP_PASSWORD = "mnhn wxjd epjp rhmw"        # Your 16-char Gmail App Password

# ── Sender display name ───────────────────────────────────────────────────────
FROM_NAME     = "Sentinel Monex SOC"
FROM_EMAIL    = SMTP_USER
