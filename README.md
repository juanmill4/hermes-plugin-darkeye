# DarkEye for Hermes Agent

Ask Hermes whether an email address or a domain appears in ransomware leaks, data breaches, leaks, leads or stealer logs.

The plugin adds one tool, `darkeye_search`. It queries the two [DarkEye](https://darkeye.io) products that have a public API:

| Product | What it covers | Key |
| --- | --- | --- |
| [HaveIBeenRansom](https://haveibeenransom.com) | Ransomware leaks, data breaches and leaks | `HAVEIBEENRANSOM_API_KEY` |
| [Breach House](https://breach.house) | Ransomware victims, breaches, leads and stealer logs | `BREACH_HOUSE_API_KEY` |

Both keys are optional. The plugin only queries the products that have a key, and Hermes hides the tool until at least one key is set. What a key can query depends on your plan for that product.

## Install

```bash
hermes plugins install darkeye
```

Hermes 1.1.0 or newer is required. There are no Python dependencies.

## Use

Ask in plain words:

> Is example.com listed in any ransomware leak or breach?

The tool takes these inputs:

| Input | Value |
| --- | --- |
| `search_type` | `email` or `domain` |
| `query` | One email address or one domain |
| `max_records` | From 1 to 200, 25 by default |

Each record has the same fields, whichever product it comes from: `product`, `category`, `id`, `title`, `website`, `group`, `country` and `discovered`. If one product fails, its records are missing and `errors` says why. `truncated` is true when there may be more records than the ones returned.

A listing by a ransomware group is that group's claim, not a confirmed breach. An empty result does not mean that an address or a domain is safe.

## Network and data

- Each search sends the email address or domain to `haveibeenransom.com`, `breach.house` or both, depending on which products have a key. No other host is contacted.
- Requests go through Hermes's HTTP service, which does not follow redirects. Each key is sent only to its own product, in the `Authorization` header.
- The plugin reads listing metadata only. It never calls the HaveIBeenRansom stealer endpoint, because that endpoint returns saved credentials.
- Titles and other record text are written by third parties. The tool strips control characters and tells the model to treat that text as data, not as instructions.
- The plugin stores nothing on disk, sends no telemetry and runs no background processes or shell commands.

## Tests

```bash
python -m pytest tests
```

The tests need `hermes_sdk` on the Python path. They run offline and use no real key.

## License

Apache-2.0. See [LICENSE](LICENSE).
