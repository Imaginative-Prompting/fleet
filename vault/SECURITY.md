# Security

Vault holds other people's keys, so reports are very welcome.

## Reporting a problem

Please don't open a public issue. Use GitHub's private reporting instead: this repository's **Security**
tab → **Report a vulnerability**. Say what you did, what you saw and which commit you built. Never include a real
key; a made-up one shows the same thing.

You get an answer in the report. Once a fix is out, the report is published with your name on it, unless you'd rather
it wasn't.

## What counts

Anything that breaks one of the promises under "Enforced" in [docs/DESIGN.md](docs/DESIGN.md), such as:

- a way to make Vault hand a value to a program that asked over its socket;
- a value in a log, an error, an approval text or a command line;
- a build you didn't approve opening the keys;
- an approval that does something other than what its text said, or that can be used twice;
- a session using a key it has no right to, other than by the routes listed under "Trust".

The "Trust" section lists what Vault openly can't stop (a command you let use a key can write it somewhere,
for example). Ideas for narrowing those are good ordinary issues.

## Which versions

Fixes go to the newest release on `main`. There are no long-term branches.
