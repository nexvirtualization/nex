# Contributing

Bug reports, ideas and pull requests are welcome. For a bug,
[open an issue](https://github.com/nexvirtualization/nex/issues) with your Nex version and what you expected to
happen. Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Pull requests

- Branch from `dev` and choose `dev` as the base branch of the pull request. GitHub selects `main` by default, and a
  pull request to `main` from anywhere except our `dev` branch fails its checks.
- For a new feature or a large change, open an issue first so we can agree on the approach.
- Keep each pull request to one change, and say how you tested it. Add a test when you fix a bug.
- You can use AI tools, but you need to understand the change and be able to explain it.
- Leave `CHANGELOG.md` alone. We add the entry when we merge.
- Sign off each commit with `git commit -s`. This adds a `Signed-off-by` line, which certifies the
  [Developer Certificate of Origin](https://developercertificate.org/): you have the right to submit the code
  under the license of the files you change.

## Build

You need Go (the version in `go.mod` or newer) with a C compiler, Node.js 20 or newer, Python 3 and GNU Make.

```sh
make build        # Controller, host agent, web UI and source archive, in dist/
make binaries     # Go programs only
make ui           # web UI only
```

The host image and installer are built in several steps with Docker. See the
[installer README](installer/README.md#build).

## Source layout

| Directory | Contents |
|---|---|
| `cmd/`, `internal/` | Go code for Nex Core and Nex Controller |
| `web/` | Web UI for the Controller and the page each host serves |
| `image/` | Nex Core and Controller system images |
| `installer/` | Installation ISO |
| `appliance/` | Controller VM and install bundle |
| `packaging/` | Host packages and the patched libvirt and guest firmware |
| `docs/api/` | API definitions and reference |

## Test

```sh
go test -timeout 30m ./...
cd web && npm ci && npm run typecheck && npm test
python3 -m unittest discover -s tests -p 'test_*.py'
```

`docs/api/*.json` describes the API. After changing it, run `python3 scripts/generate_api.py`.
