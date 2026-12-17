# Build Seven: Identity Overhaul

Marisol's closing line on Build Six's file -- *the company didn't
rewrite the platform, it rewrote the word for not finishing the
audit* -- turned out to be more prophetic than she meant it as.
Nobody read that line and stopped relaunching. They read it and
scheduled Build Seven.

This time the word is **identity overhaul**, and for about a week
Marisol lets herself believe it might actually mean something,
because the scope really is different from every rewrite before it.
Palimpsest Retail has never had one login. It's had a shopper
session, a seller session, an admin cookie nobody ever rotated, and
a "supplier portal" that three different engineering leads have each
quietly rebuilt once. Build Seven's stated goal is to collapse all of
it into a single identity layer -- one token format, one SSO flow for
the suppliers who'd rather not maintain their own login page, one
password-reset path instead of four half-finished ones. On paper,
that's the most legitimate piece of engineering she's been handed an
engagement letter for since Build One.

The token format is a JSON Web Token, which is itself an entirely
reasonable choice -- until she reads the verifier and finds it
honors whatever `alg` a token's own header *claims*, `none` included.
Nobody signed a spec that said "a token can assert its own trust
level and we'll believe it." Someone just wrote the happy path for
HS256, noticed a token still needed to parse cleanly when a library
example used `alg: none` for testing, and never deleted the branch
that made testing convenient. She forges an admin token in four
lines without ever learning the signing key. The identity layer's
entire reason for existing was to stop juggling bespoke session
logic, and the bespoke logic it replaced itself with just doesn't
check the one thing a session token exists to prove.

The SSO flow is worse in a quieter way, because the mistake *reads*
like a security control instead of the absence of one. "Login with
SupplierID" validates a `redirect_uri` by checking that its host
matches the current request's own `Host` header -- which someone,
somewhere, genuinely believed was a same-origin allowlist. It is not.
The `Host` header is the one thing an attacker gets to write on every
single request, and this check only ever asks it to agree with
itself. Marisol doesn't even need a second bug to walk out with a
live authorization code for the platform's own operator-linked
supplier account -- except there IS a second bug, because the code
she walks out with was never bound to the client or redirect_uri
that supposedly requested it in the first place, so it wouldn't have
mattered if the Host check had been real. Two flaws, same feature,
and she can't find a version of "Login with SupplierID" in the whole
migration history that checked both things at once.

The nginx front end is new, too, bolted on "for performance" -- a
pooled, reused connection to the backend instead of a fresh one per
request, which is a perfectly ordinary thing to want until you
remember that two different programs now have two different opinions
about where one HTTP request ends and the next begins. nginx doesn't
recognize a header spelled with an underscore where a hyphen belongs
as the real `Transfer-Encoding`. The backend does. That's not a typo
anyone shipped on purpose; it's two parsers built by two different
teams on two different weeks, tolerant of two different things, and
nobody ever ran them against each other on a single malformed
request to find out they disagreed. She doesn't even need the
disagreement to leak her anything back through the front end -- nginx
turns out to be stubbornly well-behaved about that part, which almost
impresses her. She just needs it to deliver one hidden request to a
backend that trusts nginx's own access control completely and checks
nothing itself. The access control still works, technically, for
every request nginx can actually see.

The smallest-looking feature is the one that breaks the loudest. A
loyalty program, one welcome coupon, nothing architecturally new at
all -- and its redemption endpoint checks whether the coupon's been
used, does a bit of unrelated bookkeeping, and only writes "used"
back to the database afterward. No lock. No atomic check-and-set.
Fire enough redemptions at it in the same half-second and every one
of them reads "not used yet" before any of them finishes writing.
It's the kind of bug that doesn't require an attacker to be clever at
all, just patient enough to send the same request twenty-five times
instead of once -- and patient is cheap.

None of that is even the part of the file that makes Marisol put her
pen down. The part that makes her put her pen down is everything
underneath it, because she went looking for Build Six's "What's
still here" section out of habit, the same habit that's cost her a
week every audit since Build Three, and it's not thirteen items
anymore. It's sixteen. The archived migration notes are still served
to anyone who asks, still naming account ID 2, still describing a
loopback control-plane's address like a security boundary instead of
a routing detail. The account endpoint it points at still answers
anyone, credentials happily allowed from whatever origin claims to be
asking. The export search still leaks a stored path through the same
injectable string concatenation it's leaked one through for two
rewrites running, still landing on the same download endpoint that's
never once checked a filename for `..`, still pointed at a disguised
file an image-upload feature still accepts because it only ever reads
the Content-Type header an attacker wrote. The bulk catalog importer
Build Five shipped with external entities turned fully on is still
running. The review field still renders back exactly what's typed
into it. The "verify seller" action still changes state on a bare GET
with no token and no frame protection. The credits ledger still
trusts a shopper's own arithmetic. The ping diagnostic still shells
out to a string built from whatever host the caller supplies. The
"restore my saved identity profile" feature -- the one genuinely new
thing Build Six shipped under a different name -- still round-trips
a pickle blob through a function that can't tell "a profile" from "a
program to run." The email-template preview still evaluates Jinja2
expressions with the server's own privileges. The account
preferences endpoint still has an unguarded `__proto__` escape hatch
into a shared object every untouched account silently inherits from.

Sixteen bug classes, zero new ones, every single one of them still
reachable, all of it sitting quietly underneath an identity layer
that was supposed to be the one piece of this platform finally built
with security as a first-class requirement instead of an
afterthought. Marisol doesn't write a tally this time, and she
doesn't write a note to herself either. She writes the engagement
letter's own sentence back to the partners who sent it, verbatim,
with a single line added underneath: *"ground-up" has never once,
across seven of these, meant what you think it means. I would like
that documented before Build Eight.*
