# Palimpsest Retail -- Build Seven: Identity Overhaul

![banner](banner.jpeg)

**Difficulty: Veteran tier.** The seventh box of **Palimpsest
Retail**, an 8-tier web-vulnerability game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security audit of a fictional
e-commerce platform that's been relaunched eight times in eight years
and never once decommissioned the previous build.

This box: Palimpsest Retail calls Build Seven an "identity overhaul"
-- one unified login layer for shoppers, sellers, and third-party
suppliers. A hand-rolled JWT verifier trusts whatever `alg` a
presented token's own header claims, including `none` (JWT attacks).
A "Login with SupplierID" OAuth-style SSO flow validates its
`redirect_uri` only by checking that its host matches the CURRENT
request's own `Host` header -- a same-origin check that the `Host`
header itself defeats, and a second flaw lets any held authorization
code be redeemed by anyone (OAuth authentication flaws + HTTP Host
header attack, deliberately combined into one bug). An nginx front
end sits in front of a small custom backend "for performance," and a
genuine CL.TE desync between the two -- nginx doesn't recognize a
misspelled `Transfer_Encoding` header as the real thing, the backend
does -- smuggles a hidden request past an nginx-enforced access
control (HTTP request smuggling). A "redeem loyalty coupon" endpoint
checks whether a coupon's been used, does unrelated work, and only
writes "used" back afterwards, with no locking at all (a race
condition). All five new, all documented. Leaking credentials, an SSH
foothold, and a sudo/GTFOBins (`tar`) privilege escalation. 10 real
flags, no decoys.

> "Every relaunch, Marisol gets handed a new word for the same old
> shortcuts. This one's 'overhaul.'" — see [`STORY.md`](STORY.md) for
> the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own `boxes-src/palimpsest-veteran-identityoverhaul/`.

To build and run it standalone for testing (run from this repo's root):
```bash
docker build -t ctf-boxes/palimpsest-veteran-identityoverhaul:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 -p 8080:8080 -p 22:22 \
    ctf-boxes/palimpsest-veteran-identityoverhaul:latest
```

Port 5000 is the main Flask app. Port 8080 is the nginx front end for
the request-smuggling scenario (its own small backend is otherwise
unreachable, loopback-only).

It's also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
