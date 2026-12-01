# Hermes integration

`compartment/` is a native Hermes **memory provider plugin** - the same
mechanism Hindsight and Mem0 use. Hermes discovers user-installed providers
in `~/.hermes/plugins/<name>/` and activates the one named by
`memory.provider` in `~/.hermes/config.yaml`.

Install from the Hermes plugin catalog (the entry installs this directory
and the engine into the Hermes environment):

```bash
hermes plugins install compartment
compartment init                     # once; stays unlocked until restart
hermes memory setup                  # select compartment
```

Or by hand (four steps, see the plugin's docstring for detail):

```bash
~/.hermes/hermes-agent/venv/bin/python -m pip install "compartment>=4.17.0,<5"
cp -r compartment ~/.hermes/plugins/compartment
compartment init                     # once; stays unlocked until restart
# config.yaml -> memory.provider: compartment
hermes memory status                 # Provider: compartment, available
```

What Hermes gets: automatic recall injected before each turn, automatic
AEAD-encrypted persistence of each turn, seven agent tools
(`compartment_search`, `compartment_store`, `compartment_forget`,
`compartment_doc_put`, `compartment_doc_get`, `compartment_doc_search`,
`compartment_doc_list`), live `compartment lock` detection within seconds,
additive `/learn` and `skill_manage` guidance, `hermes backup` coverage of
the vault file, and the locked-by-default guarantee (after any restart,
memory is unavailable until `compartment unlock`).

Prefer MCP instead? `compartment serve` works with `hermes mcp add` like any
MCP server - but the provider integration is the recommended path for
Hermes because recall and persistence become automatic rather than
tool-invoked.
