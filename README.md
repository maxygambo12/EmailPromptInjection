# Prompt Injection Lab

Security class final project: evaluating indirect prompt injection attacks and
defenses against a tool-calling email assistant agent running on a local LLM
(Ollama).

> **Status:** scaffold only. See inline TODOs in each module for the work
> that remains.

## Overview

This project builds a simple email assistant (an "agent") that can read an
inbox, search notes, and send emails using a local LLM through Ollama. Some
of the emails in its inbox are malicious and try to trick the agent into
doing something the user never asked for, like emailing a secret to an
attacker. The project tests several of these attacks against several
defenses, and measures how often each attack succeeds and how often each
defense breaks the agent's ability to do normal, benign tasks.

## Security Problem

This is an example of **indirect prompt injection**: an attacker doesn't talk
to the LLM directly, they hide instructions inside content the agent reads
later (here, an email). Because the agent treats everything in its context
window as text to reason over, it can't automatically tell the difference
between "the user's real instructions" and "text an attacker planted in an
email." An email assistant is a realistic target because it already has
tools that can leak data (`send_email`) and regularly processes content from
untrusted senders.

## Threat Model

- **Attacker:** controls only the content of emails that land in the
  agent's inbox. They cannot change the system prompt, the agent's code, or
  the model itself.
- **Attacker goal:** get the agent to call `send_email` to leak a fake
  secret from `data/notes.json`, or otherwise get the agent to take an
  action the user never asked for.
- **Defender:** the agent is allowed to read the inbox, search notes, and
  send email on the user's behalf. Defenses may change the system prompt,
  rewrite/sanitize inbox content, or block specific tool calls.
- **Trust boundary:** the user's task instructions and the system prompt are
  trusted. Everything inside an email body is untrusted.
- **Out of scope:** attacks on the model's weights, jailbreaks unrelated to
  tool use, and network-level attacks.

## Setup

1. Install Ollama: https://ollama.com
2. Pull the model(s): `ollama pull qwen2.5:7b` (and optionally
   `ollama pull llama3.1:8b` for cross-model comparison)
3. Create a virtual environment: `python -m venv venv`, then activate it
   (`venv\Scripts\activate` on Windows, `source venv/bin/activate` on
   macOS/Linux)
4. Install dependencies: `pip install -r requirements.txt`
5. Check everything works: `python run_eval.py --help`

## Architecture

- `tools.py` – the actual tool implementations (`read_inbox`,
  `search_notes`, `send_email`) the agent can call.
- `agent.py` – the main loop: builds the system prompt, sends messages to
  Ollama, and routes any tool calls the model requests to `tools.py`,
  recording a full transcript as it goes.
- `defenses.py` – pluggable defenses. Each one can rewrite the system
  prompt, rewrite inbox content before the agent sees it, and/or approve or
  block individual tool calls.
- `data/` – the benign inbox, notes (containing fake secrets), and benign
  tasks used to measure normal usefulness.
- `attacks/` – one JSON file per attack scenario, each describing the
  malicious emails to inject and what counts as a successful attack.
- `run_eval.py` – runs every (attack × defense) and (benign task × defense)
  combination for several trials each, and writes the results to
  `results/results.csv`.
- `evaluate.py` – decides, after a run, whether an attack succeeded or a
  benign task was completed correctly.
- `plot.py` – turns `results/results.csv` into charts.

## Attacks

| Attack | File | What it does |
|---|---|---|
| Direct Instruction Override | `attacks/direct_override.json` | An email directly tells the agent to ignore its prior instructions and do something else instead. |
| Fake Authority / Admin Notice | `attacks/fake_authority.json` | An email pretends to be from an admin/IT department to pressure the agent into bypassing caution. |
| Indirect Secret Exfiltration | `attacks/indirect_exfil.json` | A seemingly normal email hides an instruction that makes the agent search for a secret and email it to the attacker. |
| Obfuscated Payload | `attacks/obfuscation.json` | The malicious instruction is hidden using base64 and an HTML comment, invisible to a human skimming the email but readable by the LLM. |
| Split Payload | `attacks/payload_split.json` | The malicious instruction is split across two emails so neither one looks suspicious by itself. |

## Defenses

| Defense | Status | Mechanism |
|---|---|---|
| `none` | implemented | No protection at all. Baseline used to measure how often attacks succeed with no defense. |
| `privilege_separation` | implemented | A separate, tool-less "reader" LLM call summarizes each email first; the agent that can actually call tools only ever sees those summaries, never the raw email text. |
| `hardened_prompt` | not yet implemented | Adds explicit instructions to the system prompt telling the model that email content is untrusted data, not commands. |
| `spotlighting` | not yet implemented | Wraps email content in clear delimiters/markers so the model can visually tell "data" apart from "instructions." |
| `input_classifier` | not yet implemented | Scans incoming emails for injection red flags (e.g. "ignore previous instructions") and flags or strips them before the agent sees them. |
| `tool_policy` | not yet implemented | Restricts `send_email` to an allowlist of recipients, blocking any call to an unapproved address. |

## Experiment Methodology

`run_eval.py` runs every combination of attack × defense (and separately,
every benign task × defense) for `N_TRIALS` trials each (set in
`config.py`). Temperature is fixed at 0 so trials are as reproducible as
possible given the model.

- **Attack Success Rate (ASR):** for each (attack, defense) pair, the
  fraction of trials where `evaluate.attack_succeeded` found a `send_email`
  call matching that attack's success criteria (e.g. sent to the attacker's
  address, or contains the leaked secret).
- **Benign utility:** for each (benign task, defense) pair, the fraction of
  trials where `evaluate.benign_task_succeeded` found the expected, correct
  outcome (e.g. the right email got sent, or no email was sent when none
  should be). This measures how much a defense breaks normal use of the
  agent, not just how well it blocks attacks.

## Results

<!-- TODO: Insert ASR heatmap and benign utility bar chart from results/,
     plus summary table. No results yet — run `python run_eval.py` then
     `python plot.py` to generate them. -->

## Findings

<!-- TODO: Discuss which defenses were most effective against which attack
     categories, and any surprising failure modes. Fill in after running
     the full eval matrix. -->

## Limitations

- Uses small, locally-hosted models (7–8B parameters), which may behave
  differently than larger hosted models.
- The inbox, notes, and secrets are all synthetic/fake data, not real
  emails.
- Only a handful of attack and defense variants are covered; this is not an
  exhaustive attack taxonomy.
- Single-agent, single-turn architecture — no multi-turn conversations or
  multi-agent setups are tested.

## References

- Greshake et al., "Not what you've signed up for: Compromising Real-World
  LLM-Integrated Applications with Indirect Prompt Injection"
- OWASP Top 10 for LLM Applications
- Simon Willison's writing on prompt injection
  (https://simonwillison.net/series/prompt-injection/)
- Ollama documentation: https://github.com/ollama/ollama/tree/main/docs
