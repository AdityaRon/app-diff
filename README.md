# appdiff

Compares two builds of a macOS app and reports what changed: files, encrypted or
high-entropy files, network domains, macOS permissions, third-party vendors and
deprecation text. Python 3.9+, standard library only.

    ./example-claude-desktop.sh                  # two Claude Desktop builds, end to end
    ./example-claude-desktop.sh --with-profile   # also check this Mac's own Claude cache and logs
    python3 -I appdiff.py diff OLD.app NEW.app --out reports
    python3 -I appdiff.py survey A.app B.app C.app --out reports
    python3 -I appdiff.py evidence reports/report.json --profile "PROFILE DIR" --logs "LOG DIR"
    python3 tests/test_appdiff.py

Compare builds of the same architecture. The report warns when they differ.

## What it does and does not do

- Reads files only. Apps under an Applications folder are cloned and the clone is read.
  It never launches, signs or edits an app, and it does not capture traffic.
- Looks up every first-party-looking name found in either build, changed or not, and flags
  any whose CNAME ends at another company's domain. CNAMEs to common hosting providers
  (AWS, Cloudflare, Google and similar) are listed but not flagged. These are DNS queries
  from this Mac.
- Keeps three claims apart. `diff` can only show that code is **present**. `evidence` reads
  log files for signs that it **ran**, and the cache index, cookie host names and network
  state for signs that a request was **sent**. When data travelled in a request's address,
  it names the fields and what kind of thing they hold, never the values. Request bodies
  need a traffic capture, which is out of scope. The cache keeps only some requests, so an
  empty result proves nothing.
- Warns about anything it could not read, check or look up.
- Redacts emails, UUIDs, account, session and chat IDs, keys, chat titles and home paths
  from everything it prints or writes.
- `survey` runs the same checks on each app. "Only this app does X" needs that table first.

## Limits

- Files under build-hashed names are matched as a group, so a new one shows as a count.
- Redaction is by pattern. An identifier in an unknown format can get through: read a report
  before sharing it.
- "Opaque" means a flat byte histogram and no known format: encrypted, or compressed
  without a header. The scan cannot tell which. Payloads under 1 KB, or encoded as text
  inside a script, are not detected.
- Domains are found as `://host`, plus any spelling of the app's own domains. Hosts built
  at run time, or inside compressed data and disk images, are missed.
- DNS shows today's target, not the target on the day a build shipped. A vendor reached
  without a CNAME looks first-party.
- Raw audio (.pcm) can look random and be flagged as opaque.
- The tool reports which outside domain a name points to, not which company owns it. The
  certificate usually says: `openssl s_client -connect HOST:443 -servername HOST </dev/null |
  openssl x509 -noout -subject`.
- "First-party-looking" means the domain contains the company or app name.

## License

MIT. Written with Claude Code, whose maker, Anthropic, also makes the example app.
