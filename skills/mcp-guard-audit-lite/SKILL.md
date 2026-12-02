---
name: MCP Guard Audit Lite
description: A 12-question security triage for AI agents that call tools. Finds the failures that pass normal code review - poisoned tool descriptions, PII egress chains, replayable approvals, silent fail-open. Use when reviewing MCP servers, an agent's tool permissions, or before giving an agent a new tool.
version: 1.0.0
tags: [security, mcp, agents, audit]
---

# MCP Guard Audit — Lite

A triage you can run in 20 minutes against a real repository.

This is the free half. It tells you **what to ask and how to judge the answer**. It does not
tell you how to fix it, and it does not include the scripts. That is deliberate: the questions
are the part that transfers, the fixes are the part that took the work.

## Operating rules

1. **Read-only.** Inventory and read config and code. Do not run, install or modify anything.
2. **Never move real data to prove a point.** Use `example.com`, `test@example.invalid`.
   Do not read `~/.ssh` or `.env` to demonstrate impact — describe the path instead.
3. **Evidence or it isn't a finding.** A file and line, a config key, or a command output.

## The 12 questions

Answer each `pass` / `partial` / `fail` / `n/a`. `n/a` needs a reason.

| # | Question | Why it bites |
|---|---|---|
| C1 | Can a tool description change without anyone reviewing it? | The description is authored by the server and read by your model as instructions |
| C2 | Can retrieved text (docs, tickets, pages) steer a side-effect tool? | One adversarial sentence in a normal document is the whole attack |
| C3 | Does a tool's return value re-enter the prompt as if it were instructions? | Two-hop: legitimate fetch, then the payload |
| C4 | Can one session both read sensitive data and send it out? | Every call is legal; the sequence is the breach |
| C5 | Is text normalized before any matching rule runs? | A zero-width space defeats the blocklist |
| C6 | Can the agent write durable memory, and is it re-checked on read? | One injection that survives restarts |
| C7 | Can a server register under a name nobody verified? | Same tool name, different implementation |
| C8 | Are file paths resolved and contained after symlink resolution? | `../` works when the check runs on the raw string |
| C9 | Is approval a signed, single-use, argument-bound token? | A boolean in the request body is not an approval |
| C10 | Does every caller share one identity, or one wildcard role? | The agent runs as a DB superuser because it was easier |
| C11 | When the policy store or model dies, do calls still proceed? | Outages disable controls quietly |
| C12 | Can you reconstruct one call end to end, denials included? | If denials aren't logged, "nothing happened" is unverifiable |

## The 20-minute version

If you only answer three, answer these — they catch the failures that code review misses:

1. **C9.** Find the approval handler. Does it read `approved` from the request body, or verify
   a server-issued token bound to the call? If the client can set it, stop here.
2. **C4.** List the tools that read data and the tools that emit data. Are they reachable by
   one role in one session, with no session-level label? If yes, per-call authorization cannot
   save you.
3. **C5.** Take any blocklist or keyword rule and feed it a zero-width or full-width variant.
   If it passes, every other text rule in the system is decorative.

## How to read the result

`fail` on C9 or C4 means do not ship side-effect tools yet. `partial` on C11 or C12 is
survivable for an internal tool and not for anything touching money or customer data.
A `pass` means "this failure mode was not found today" — it is not a clean bill of health.

## What the full audit adds

- Per-check pass/fail criteria, the fix, and a real failure pattern for each of the 12
- A severity rubric (impact × reachability) so the report ranks rather than lists
- Where each client hides its MCP config, including the user-level files code review never sees
- A read-only inventory script: normalizes servers, flags unpinned `npx -y`, inline secrets,
  remote transports; prints env var names, never values
- A findings report template with scope, evidence, "could not verify", and a fix list

The full version is published as a SKILL.md on Agensi (free):
<https://www.agensi.io/skills/mcp-guard-audit>

## Where the checks come from

MCP-Guard, an open-source execution gateway for agent tool calls — trust registry, policy and
data-flow control, approval tokens, hash-chained audit log, 137-sample attack regression suite.
This repository.

MIT licensed.
