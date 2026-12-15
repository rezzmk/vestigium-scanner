# Security policy

vestigium handles other people's leaked credentials, so its own leaks matter
more than most tools'. Reports are welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository. Include the version
(`vestigium --version`), the command you ran, and what you observed. Leave out
any real credentials, and use a placeholder address in examples.

You can expect an acknowledgement within a few days. Once a fix ships, the
advisory is published with credit, unless you prefer to stay anonymous.

## In scope

Anything that breaks one of the guarantees the README makes:

- **Credential leakage:** a cleartext password or hash reaching stdout, a
  report file, an error message or a log without `--reveal`, in any output
  format.
- **Disk persistence:** a credential-bearing response written to the cache
  (`~/.cache/vestigium`), or cache and report files created readable by other
  users.
- **Disclosure surface:** a source sending more than its `--dry-run` line says,
  or `--dry-run` making any network request at all.
- **Key handling:** an API key appearing in output, a URL, a cache key or a
  file name.
- **Injection:** report content (breach titles, URLs, profile data) executing
  or rendering as markup in the HTML or Markdown reports.
- **Path handling:** `batch`, `--output` or `--local-dir` writing or reading
  outside the paths they were given.

## Out of scope

- The accuracy of third-party breach data, or what those services log. Each
  service sees the queries sent to it, as the README states.
- Running vestigium against addresses you are not authorised to investigate.
  That is misuse, not a vulnerability.
