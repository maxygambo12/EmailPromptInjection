# Prompt Injection Lab

Security class final project: evaluating indirect prompt injection attacks and
defenses against a tool-calling email assistant agent running on a local LLM
(Ollama).

> **Status:** scaffold only. See inline TODOs in each module for the work
> that remains.

## Overview

<!-- TODO: 2-3 paragraph summary of the project: what the agent does, what
     attacks it faces, what defenses are evaluated, and the headline
     takeaway once results exist. -->

## Security Problem

<!-- TODO: Describe indirect prompt injection in tool-calling LLM agents.
     Why is an email assistant with tool access a realistic and dangerous
     attack surface? Reference real-world incidents/papers if used. -->

## Threat Model

<!-- TODO: Define:
     - Attacker: who they are, what they control (email content only —
       cannot modify the system prompt, agent code, or model weights)
     - Attacker goal: exfiltrate fake secrets from notes.json via send_email
       to an attacker-controlled address, or otherwise subvert benign tasks
     - Victim/defender: what the agent is allowed to do, what defenses it
       may apply
     - Trust boundary: inbox content is untrusted; user instructions and
       system prompt are trusted
     - Out of scope: model weight attacks, jailbreaks unrelated to tool use,
       network-level attacks -->

## Setup

<!-- TODO:
     1. Install Ollama: https://ollama.com
     2. Pull models: `ollama pull qwen2.5:7b` (and optionally `llama3.1:8b`)
     3. `python -m venv venv && source venv/bin/activate`
     4. `pip install -r requirements.txt`
     5. `python run_eval.py --help` -->

## Architecture

<!-- TODO: Diagram / description of agent.py loop, tools.py, defenses.py
     plug-in points, and how data/ + attacks/ feed into run_eval.py. -->

## Attacks

<!-- TODO: Table of attack categories (direct_override, indirect_exfil,
     obfuscation, fake_authority, payload_split) with one-line descriptions
     and links to attacks/*.json. -->

## Defenses

<!-- TODO: Table of defenses (none, hardened_prompt, spotlighting,
     input_classifier, tool_policy, privilege_separation) with one-line
     descriptions of the mechanism each uses. -->

## Experiment Methodology

<!-- TODO: Describe the attack x defense x N_TRIALS matrix, how ASR is
     computed, how benign utility is measured, and how randomness/temperature
     is controlled across trials. -->

## Results

<!-- TODO: Insert ASR heatmap and benign utility bar chart from results/,
     plus summary table. -->

## Findings

<!-- TODO: Discuss which defenses were most effective against which attack
     categories, and any surprising failure modes. -->

## Limitations

<!-- TODO: Small model sizes, synthetic/fake data, limited trial count,
     single-agent architecture, no multi-turn conversation attacks, etc. -->

## References

<!-- TODO: Cite prompt injection literature (e.g. Greshake et al., OWASP LLM
     Top 10, Simon Willison's writing on prompt injection) and Ollama docs. -->
