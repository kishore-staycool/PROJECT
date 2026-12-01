# Starting CHIPI-IDPS for the first time

## "Windows protected your PC"

The first time you open **CHIPI-IDPS.exe**, Windows may show a blue box that says
**"Windows protected your PC"** (this is Microsoft Defender SmartScreen).

This does **not** mean a virus was found. Windows shows this message for programs
that are new and do not yet carry a paid digital signature (a "code-signing
certificate"). CHIPI-IDPS is not signed yet, so Windows does not recognise it.

### How to start CHIPI anyway

1. In the blue box, click the small **More info** link (under the message text).
2. A **Run anyway** button appears at the bottom. Click **Run anyway**.
3. Windows then asks whether to allow the app to make changes to your device.
   Click **Yes**. CHIPI needs administrator rights so it can block attackers
   in Windows Firewall.

You only need to do this once for each new version of CHIPI-IDPS.

> This is normal for a new, unsigned app. The warning becomes less frequent as
> more people run this version, and it will go away entirely once a code-signing
> certificate is added to CHIPI-IDPS.

### If your antivirus stops CHIPI

Some antivirus programs are cautious about new programs that watch network
traffic. If yours blocks or quarantines CHIPI-IDPS:

- Only continue if you downloaded CHIPI-IDPS from the person or website you
  normally get it from.
- Restore the file from your antivirus quarantine and add the CHIPI-IDPS folder
  to its list of allowed programs (often called "exclusions" or "exceptions").

## What happens on the first start

- CHIPI creates its own folders next to the program: `data` (your accounts,
  incidents and firewall blocks) and `logs`.
- It creates a file called `chipi_local.env` holding a random security key that
  keeps you signed in between restarts. Keep this file private and do not share
  it. If you delete it, everyone simply has to sign in again.
- Nothing from anyone else's computer is included: you start with no accounts
  and no history.

## Setting up e-mail

CHIPI sends you a verification code when you register, and an e-mail when it
detects or blocks an attack. To make that work:

1. Register and sign in. The **first account** you create is the CHIPI
   administrator.
2. Open **Settings → Mail server (SMTP)**.
3. Enter your mail provider's server name, port (usually 587), the sender address,
   and the password (for Gmail and Outlook this is usually an "app password").
4. Click **Save mail server**, then **Send test e-mail** to check it.

The password is stored encrypted on this computer and is never shown again.

> Registering the first account needs e-mail to send its code. If no mail server
> is set up yet, ask whoever installed CHIPI for the mail settings. They can put
> them in a `.env` file next to the program, using the `IDPS_SMTP_...` lines in
> `.env.example` as a template.

## Sound alerts

Click **🔕 Sound off** at the top of the screen to turn on a short chime for each
new high-severity incident and each new block. Set the volume, and try it with
**Test sound**, under **Settings → Alert sound**.
