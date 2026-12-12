# safeagents addons (testified-oss)

Fork-local plugins and sinks. Prefer these (and Hub plugins) over editing core so rebases stay clean.

## Trust

Plugin and sink factories run **inside** the proxy process as trusted code. Review every file before loading. Do not auto-load untrusted specs.

## Plugins

### dotenv_guard

Vendored copy of [harness-hub/safeagents-dotenv-plugin](https://huggingface.co/harness-hub/safeagents-dotenv-plugin). Blocks shell commands that combine a network client with a `.env` path or a credential-shaped string (HIGH severity).

```bash
safeagents start "$UPSTREAM" --plugin ./addons/plugins/dotenv_guard.py:checks
```

To refresh patterns, re-copy `dotenv_guard.py` from the Hub repo and keep the local attribution note in the module docstring.

Hub alternative (needs network / cache):

```bash
safeagents start "$UPSTREAM" --plugin hf://harness-hub/safeagents-dotenv-plugin
```

Pin a commit for reproducible runs: `hf://harness-hub/safeagents-dotenv-plugin@<commit>`.

### pii_exfil

Blocks shell commands that combine a network client with PII-shaped text: email, phone, home directory path, US SSN (`###-##-####`), or 16-digit card groups (HIGH severity). Does **not** block public IPv4 co-occurrence (too many false positives on `curl http://…`).

```bash
safeagents start "$UPSTREAM" --plugin ./addons/plugins/pii_exfil.py:checks
```

Often paired with dotenv:

```bash
safeagents start "$UPSTREAM" \
  --plugin ./addons/plugins/dotenv_guard.py:checks \
  --plugin ./addons/plugins/pii_exfil.py:checks
```

Run `safeagents` from the repo root so the relative `./addons/...` paths resolve.
