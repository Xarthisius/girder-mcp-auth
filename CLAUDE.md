# CLAUDE.md

`PLAN.md` is the source of truth: decisions (D numbers), phases, and where to resume.

## Writing code here

- **Ease of use and understanding come first.** Write code that a reader gets on first pass.
- **Use a library when one does the job well**, instead of reinventing it. Adding a dependency
  is fine; put it in the `plugin` extra, so `girder_mcp_auth.resource` stays light.
- **Less code is better than more code.** Leave out what the spec only suggests unless we need
  it, and remove code that no longer earns its place.
- **Keep it simple.**

## Running

```bash
python -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest          # needs MongoDB on localhost:27017
.venv/bin/ruff check girder_mcp_auth tests && .venv/bin/ruff format girder_mcp_auth tests
```

The package root (`girder_mcp_auth/__init__.py`) must not import Girder; a test enforces it.
