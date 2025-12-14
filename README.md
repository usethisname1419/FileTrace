## Overview

This repository contains a proof-of-concept file tracing tool written in Go.

The idea is simple:

When documentation is missing, tools should help capture what changed, when, and why — without permanently embedding themselves into a system.

This prototype demonstrates a run-only, non-persistent approach to file change tracking that:

Observes file changes while the process is running

Records hashes, diffs, and compressed snapshots

Optionally generates structured “notes” via a pluggable AI or local summarizer

Leaves no hooks, daemons, or background services behind when stopped

This is intentionally not a finished product — it’s a reference implementation and design exploration.

## Design Goals

Ephemeral by design
Runs only while explicitly started. No installs, no kernel hooks, no persistence.

Low overhead
Uses debounce logic, size limits, compression, and hash-only fallbacks.

Security-aware defaults
Excludes common noise directories and avoids deep inspection of large/binary files.

FOSS & extensible
All logic is local. Optional AI integration is fully pluggable and disabled by default.

Infrastructure-friendly
Intended for short-lived troubleshooting, investigations, or change tracking — not permanent monitoring.

## What It Does

Watches files and directories for changes

Records:

Timestamps

Operation type

File hashes

Optional diffs for text files

Optional compressed snapshots

Outputs:

timeline.jsonl (machine-readable event log)

diffs/ (unified diffs)

snapshots/ (zstd-compressed file states)

notes/ (optional human-readable summaries)

What It Does Not Do

No background daemon

No persistence mechanisms

No remote data transmission

No automatic uploads

No mandatory AI or cloud dependency

If you stop the process, it stops observing.

## Usage (Prototype)
go run . -paths ./my-project


Optional flags:

--ai                # Enable notes generation (stub by default)
--ai-cmd "<command>"# Plug in a local summarizer or AI engine
--exclude "<regex>" # Exclude paths
--max-mb 20         # Max file size for snapshots


⚠️ Outputs may contain sensitive data. Treat logs, diffs, and snapshots as confidential.

## AI / Notes Integration (Optional)

The “AI” component is intentionally minimal and off by default.

When enabled, the tool:

Writes a notes file per event

Uses a stub if no engine is configured

You may plug in:

A local LLM

A rules-based summarizer

A simple diff explainer

Or nothing at all

The tool does not assume cloud AI, external APIs, or heavy models.

Status

Prototype / reference implementation

Intended for:

Discussion

Experimentation

Forking

Inspiration

Not intended as a drop-in enterprise product.

## License

MIT License — free and open-source software.

## Credit

Created by Derek Johnston
Founder, LTH Cybersecurity

If you find this idea useful or build on it, attribution is appreciated.

Why This Exists

Many outages, incidents, and broken deployments come down to one question:

“What changed?”

This project explores a lightweight, opt-in way to help answer that — without turning systems into permanent surveillance targets.
