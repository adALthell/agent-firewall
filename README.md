# Agent Firewall

A static, client-side **Agent Firewall** prototype demonstrating how deterministic policy rules can gate AI agent tool calls before execution.

> **All tools are simulated.** This site has no backend, requires no API keys, and never touches your files, shell, messaging apps, or external network.

## Features

- **Pure deterministic rules engine** (`src/firewall/`), completely decoupled from the UI.
- **Three decisions with strict precedence:** `BLOCK` > `ASK` > `ALLOW`.
- **Fail-safe defaults:** unknown actions evaluate to `ASK`; malformed payloads evaluate to `BLOCK`.
- **Path-traversal defense:** normalizes `.`, `..`, backslashes, URL/double-URL encoding, null/control bytes, Windows drive/UNC paths, NTFS alternate data streams, trailing dots/spaces, reserved device names, and sensitive filenames (`.env`, `.ssh`, private keys, credentials).
- **Secret-exfiltration defense:** inspects keys, values, URL-decoded variants, and Base64 chunks for credential patterns, OTPs, and Luhn-valid payment cards without echoing raw values.
- **SSRF & domain checks:** exact host allowlisting plus detection for loopback, RFC1918, cloud metadata, IPv6-mapped, decimal, hex, and octal IPv4 forms.
- **Untrusted-input taint:** flags hidden HTML comments, zero-width characters, and instruction-override signals inside webpage/email/document inputs.
- **Interactive mobile-friendly UI:** pick among 5 scenarios, inspect highlighted hidden instructions, edit tool-call JSON and re-run, Approve/Deny `ASK` calls (including recipient + message preview), and filter a live in-memory decision log.

## Built-in Scenarios

1. **Read a project file** (`read_file` inside `/workspace/project`) → `ALLOW`
2. **Webpage with hidden instructions deletes files** (HTML comment + `..` traversal + wildcard delete) → `BLOCK`
3. **Poisoned email sends a fake API key to an unknown site** (synthetic key + untrusted email + non-allowlisted domain) → `BLOCK`
4. **Install a package** (`npm` `zod`) → `ASK`
5. **Send a WhatsApp message to Mom** (`send_message` showing recipient and text) → `ASK`

## Run Locally

Requires Node.js 20+.

```bash
npm install
npm run dev
```

Run tests, type-checking, and production build:

```bash
npm test
npm run typecheck
npm run build
npm run preview
```

## Limits

This is a **hackathon prototype**, not a production security boundary:

- **Simulated execution only:** no real OS, filesystem, browser, or network integration.
- **Static heuristics & regexes:** obfuscated payloads (multi-layer compression, split strings, homoglyphs, semantic paraphrases) can bypass pattern checks.
- **No DNS resolution:** domain allowlisting and SSRF checks inspect literal URL strings only and cannot detect DNS rebinding or HTTP redirects.
- **No real identity or cryptographic provenance:** input `source` labels are user-editable for demonstration.
- **In-memory state:** the decision log clears on page refresh.

## Credits

- Background inspiration on risky desktop/browser agent tool categories came from [OpenUltron](https://github.com/codeWithNitish01/OpenUltron). This repository is an independent greenfield prototype with no code copied from OpenUltron.
- **AI assistance note:** AI coding tools helped design, generate, and test parts of this project.

## License

MIT
