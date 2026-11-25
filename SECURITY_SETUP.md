# Security setup (server)

What runs automatically once deployed, what admins can change from the app, and the few
steps you do by hand on the server.

## Admins control it from the app
**Admin › Settings › Attack protection.** Changes apply within a minute, with no restart, and every
change is recorded in the audit log.

| Setting | Default | What it does |
|---|---|---|
| Login lock-out | On | Locks an account after too many wrong passwords (app login and the Django admin website). |
| Wrong passwords before lock | 5 | Counted per account, so switching between email and username doesn't reset it. |
| Lock duration (minutes) | 15 | |
| Flood limits | On | Stops one IP from flooding the server. |
| Requests per minute per IP | 600 | Whole app. Keep it high: many mobile users share one carrier IP. |
| Sign-in requests per minute per IP | 30 | Login, sign-up, OTP, password reset. |
| Block attackers found by CrowdSec | Off | Refuses IPs CrowdSec has banned. Needs step 3 below. |
| Trusted IPs | empty | Never blocked by anything above. Use this to un-block someone. |
| Blocked IPs | empty | IPs or ranges that can't use the app at all. |

The card shows whether CrowdSec is connected.

nginx (`nginx/nginx.conf`) also has **fixed** limits set at the highest values an admin can
choose (6000/min, 300/min sign-in). They are only a safety net for huge floods. nginx can't read
the admin settings.

## 1. After deploying: run migrations
```bash
docker compose exec backend python manage.py migrate
```
(django-axes adds its own tables; failed emails wait for a retry in `app_emailoutbox`.)

## 2. Unlock an account early (if a real user gets locked)
```bash
docker compose exec backend python manage.py axes_reset_username <username>
```
Locked accounts are also listed in the Django admin website under **Axes › Access attempts**.
Lowering the lock time in Admin › Settings also shortens locks that are already running.

## 3. Connect CrowdSec (one-time)
The `crowdsec` container reads nginx's log and decides who is attacking. Django asks it
about each visitor once a minute (cached), and blocks banned IPs when the admin switch is on.

```bash
# 1) Create a key for the app
docker exec addraw-crowdsec cscli bouncers add django-app
#    -> copy the API key it prints

# 2) Put it in .env, then restart the backend
CROWDSEC_BOUNCER_KEY='<the key>'
docker compose up -d backend

# 3) In the app: Admin › Settings › Attack protection should say "CrowdSec is connected".
#    Then switch on "Block attackers found by CrowdSec".

# Useful commands
docker exec addraw-crowdsec cscli decisions list    # IPs currently banned
docker exec addraw-crowdsec cscli metrics           # nginx log lines being read
docker exec addraw-crowdsec cscli decisions delete --ip <ip>   # unban (or add it to Trusted IPs in the app)
```
If CrowdSec stops or can't be reached, nobody is blocked by it; the app keeps working.

**Optional, stronger:** the firewall bouncer also blocks banned IPs at the firewall, before they
reach nginx. This blocking is permanent while the ban lasts, and the admin switch doesn't control it.
```bash
docker exec addraw-crowdsec cscli bouncers add host-firewall
curl -s https://install.crowdsec.net | sudo sh
sudo apt install crowdsec-firewall-bouncer-iptables
# /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml:
#   api_url: http://127.0.0.1:8080/
#   api_key: <key>
#   iptables_chains: [INPUT, DOCKER-USER]   # DOCKER-USER: Docker's ports skip INPUT
sudo systemctl restart crowdsec-firewall-bouncer
```

**If you put Cloudflare in front:** uncomment the `set_real_ip_from` block at the top of
`nginx/nginx.conf`. Otherwise every visitor looks like a Cloudflare server. Use the CrowdSec
*Cloudflare bouncer* instead of the firewall bouncer.

## 4. Only reward ads Google confirms (AdMob server-side verification)
Without this, anyone can call `/api/ads/record-watch/` from a script and collect ad rewards.
With it, a reward is given only after **Google's own servers** confirm that the user watched the ad.
Google signs each confirmation, so it can't be faked.

1. Deploy the backend with HTTPS (Google calls it over the internet).
2. AdMob console › Apps › your app › Ad units › your **rewarded** ad unit › *Server-side verification*.
   Callback URL: `https://<your-domain>/api/ads/ssv/` › **Verify URL** › Save.
   (Do this for every rewarded ad unit you use.)
3. Watch one rewarded ad with a **release build** that uses your real ad unit. Test ads in
   development (`TestIds.REWARDED`) never send confirmations.
   Put each rewarded unit's number (after the `/`) in `.env` as `ADMOB_SSV_AD_UNITS='7999410522'`
   (comma-separated). Confirmations for any other ad unit are ignored.
4. In the app: Admin › Settings › Anti-fraud should show "Google ad confirmations are arriving".
   Then switch on **Only reward ads Google confirms**.

How it behaves:
- The app attaches the user's id to every rewarded ad, and Google echoes it back.
- After the ad, the app asks for the reward. If Google's confirmation hasn't arrived yet, the app
  waits up to 20 seconds. If it arrives later, the reward is added automatically.
- Each confirmation pays once. Confirmations older than 2 hours can't be used.
- Every confirmation is stored in the `ad_reward_verifications` table, and ads that were
  confirmed are marked `ssv_verified` in `ad_watches`.
- If something goes wrong, switch the setting off: rewards work the old way again immediately.

## 5. Admin IP allow-lists (server only, optional)
These stay in `.env` on purpose, so an admin can't lock every admin out from inside the app:
```
ADMIN_SITE_ALLOWED_IPS='203.0.113.7'          # Django admin website
ADMIN_API_ALLOWED_IPS=''                      # in-app admin console; leave empty if admins use mobile data
```
`NUM_PROXIES=1` (set in docker-compose.yml) makes Django use the real visitor IP reported by nginx.
Without it, every visitor looks like nginx's IP: sign-in limits would hit everyone together, and the
flood limits and blocked-IP list would not work. If you add another proxy in front of nginx (such as
Cloudflare), follow the Cloudflare note above so nginx passes on the real address.

## 6. Admin sign-in and password recovery
Admins sign in with username/email + password only. Google sign-in and email reset codes are refused for
admin accounts, so access to a mailbox is not enough to open the console. A forgotten admin password is
changed on the server:
```bash
docker compose exec backend python manage.py changepassword <username>
```
