Check a saved NXT record's next name and type bitmap before using it.

[![Checks](https://github.com/bde-labs/nxt-rr-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/nxt-rr-check/actions/workflows/checks.yml)

Python 3.9+ · zero dependencies · MIT

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/nxt-rr-check nxt-rr-check samples/clean.txt
pipx install git+https://github.com/bde-labs/nxt-rr-check
python3 -B -m nxt_rr_check samples/clean.txt
```

The clean command prints:

```text
nxt next.sample.test. A MX SIG NXT
```

## What it checks

The next domain name and a type map written as mnemonics or an unsigned integer are checked against RFC 2535 sections 5.2 and 7.3. Types are printed in numerical order.

## Scope and non-goals

The tool does not query DNS or walk a zone. It does not accept a TYPE token or a type above 127. It reads one saved RDATA line, not an owner name, TTL, class, or leading type word. It does not validate signatures or NSEC bitmaps.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
