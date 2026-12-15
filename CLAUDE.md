# CLAUDE.md

`PLAN.md` is the source of truth: decisions (D numbers), phases, and where to resume.

## Writing code here

- **Ease of use and understanding come first.** Write code that a reader gets on first pass.
- **Use a library when one does the job well**, instead of reinventing it. Adding a dependency
  is fine. Deployments install plugins with a plain `pip install`, so anything the plugin needs
  goes in the base `dependencies` (an extra crash-looped `deploy-dev`); only Girder itself is in
  the `plugin` extra. Keep base dependencies light and Girder-free, since
  `girder_mcp_auth.resource` installs them too.
- **Less code is better than more code.** Leave out what the spec only suggests unless we need
  it, and remove code that no longer earns its place.
- **Keep it simple.**

## Running

```bash
python -m venv .venv && .venv/bin/pip install -e '.[test]'
(cd girder_mcp_auth/web_client && npm ci && npm run build)   # the plugin will not load without it
.venv/bin/pytest          # needs MongoDB on localhost:27017
.venv/bin/ruff check girder_mcp_auth tests examples && .venv/bin/ruff format girder_mcp_auth tests examples
```

The package root (`girder_mcp_auth/__init__.py`) must not import Girder; a test enforces it.

## Changes

Never commit to `main`. Each change goes on its own branch off an up-to-date `main` and lands
through a pull request; CI (`.github/workflows/build-test.yaml`) must pass on it.
