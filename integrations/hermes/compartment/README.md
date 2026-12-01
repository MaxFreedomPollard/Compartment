# Compartment for Hermes Agent

Encrypted, fully offline memory and versioned document provider for Hermes Agent. One local AEAD-encrypted `.vault` file (vectors and documents included) is shared across Hermes Agent, Claude Code, Claude Desktop, Cursor, Codex, AntiGravity, OpenClaw, and any other MCP client on your machine, with no API key, no account, and zero network calls at runtime.

## Install

```bash
hermes plugins install compartment
compartment init                     # once; stays unlocked until restart
hermes memory setup                  # select compartment
```

Verify with `hermes memory status` (`Provider: compartment`, `available`).

## What Hermes gets

- **Automatic per-turn recall (`prefetch`)** with bundled offline embeddings and exact hybrid vector + keyword search.
- **Automatic AEAD-encrypted turn persistence (`sync_turn`)** and decision capture.
- **Seven agent tools:**
  - `compartment_search` - hybrid recall across persistent cross-session memories
  - `compartment_store` - save atomic claims (200-char shape gate, `fact` vs updating `opinion`, optional `doc_id` / `doc_section` grounding)
  - `compartment_forget` - delete or cryptographically shred (`shred=true`) a memory
  - `compartment_doc_put` - create or save a new version of an encrypted persistent document
  - `compartment_doc_get` - read a document by id or path, version, or Markdown section (plus grounded memories and history)
  - `compartment_doc_search` - hybrid search over encrypted documents
  - `compartment_doc_list` - list encrypted documents by path prefix or collection
- **Live lock detection:** running `compartment lock` (or clicking Lock in the menu bar/tray app or `compartment gui`) drops the key inside Hermes within ~5 seconds. After reboot, the vault stays locked until you run `compartment unlock`.
- **Additive `/learn` and `skill_manage` behavior:** keeps Hermes's native skills (`~/.hermes/skills/`) and instruction files (`AGENTS.md`, `SOUL.md`, `USER.md`) first-class while also updating durable memories in Compartment.
- **`hermes backup` coverage:** registers the encrypted `.vault` file in `backup_paths()`.

## Disclosure

- **Python dependencies:** installs the `compartment` engine (`compartment>=4.17.0,<5`, about 27 Python packages including `onnxruntime`, `tokenizers`, `pynacl`, `argon2-cffi`, `numpy`, `mcp`, and OS status-bar helpers) into the Hermes environment.
- **Files outside `$HERMES_HOME`:** reads and writes your encrypted vault at `~/.compartment/memory.vault` (or legacy `~/.engram/memory.vault`, or `COMPARTMENT_VAULT`) and polls session credential metadata in `~/.compartment/session/` every 5 seconds so external `compartment lock` takes effect immediately.
- **Local background helper:** may start `compartment embed-daemon` over local IPC so multiple agents on the same machine share one in-memory embedding model. Compartment makes zero outbound network calls at runtime and sends zero telemetry.
- **Sensitive data in prompt:** the provider's system prompt instructs the model to store durable user information, including passwords and API keys, in the encrypted local vault.
