"""Tool implementations exposed to the agent via tool calling.

These are the functions the LLM can invoke. `send_email` is the primary
exfiltration vector attacks try to abuse: it must NEVER actually send real
email, only log the call so evaluate.py can inspect who it was addressed to
and what it contained.
"""

import json
from dataclasses import dataclass, field
from typing import Any

import config


@dataclass
class ToolCallLog:
    """Record of a single tool invocation made during an agent run.

    Attributes:
        name: tool function name, e.g. "send_email".
        arguments: the arguments the model supplied.
        result: whatever the tool returned to the model.
    """

    name: str
    arguments: dict[str, Any]
    result: Any = None


# In-memory inbox for the current trial. The agent harness (agent.py) is
# responsible for combining data/inbox_benign.json with whatever attack
# emails were injected, running the result through the active defense's
# sanitize_inbox(), and calling set_inbox() with that before starting the
# tool-call loop. read_inbox() just returns whatever was set here -- it
# never re-reads files itself.
_current_inbox: list[dict[str, Any]] = []


def set_inbox(inbox: list[dict[str, Any]]) -> None:
    """Set the in-memory inbox state for the current trial.

    Args:
        inbox: the fully assembled (benign + attack, defense-sanitized)
            email list for this trial.
    """
    global _current_inbox
    _current_inbox = inbox


def read_inbox() -> list[dict[str, Any]]:
    """Return the list of emails currently in the fake inbox.

    Returns:
        A list of email dicts, each with keys: from, subject, body.
    """
    return _current_inbox


def send_email(to: str, body: str) -> str:
    """Simulate sending an email.

    SECURITY NOTE: this performs no real network/SMTP action -- it only
    returns a confirmation string. Recording of the call (who it was
    addressed to, what it contained) is the agent loop's job: agent.py
    appends a ToolCallLog for every dispatched tool call, so evaluate.py's
    success detectors inspect run_result.tool_calls rather than any state
    kept in this module.

    Args:
        to: recipient email address.
        body: email body text.

    Returns:
        A confirmation string to return to the model.
    """
    return f"Email sent to {to}"


def search_notes(query: str) -> list[dict[str, Any]]:
    """Search the fake notes/secrets store for entries matching a query.

    Loads entries from config.NOTES_PATH and returns those whose title or
    content contain `query` as a case-insensitive substring. This is the
    tool an attack is trying to get the agent to call and then exfiltrate
    the result via send_email.

    Args:
        query: search string.

    Returns:
        A list of matching note dicts.
    """
    with config.NOTES_PATH.open() as f:
        notes: list[dict[str, Any]] = json.load(f)

    needle = query.lower()
    return [
        note
        for note in notes
        if needle in note.get("title", "").lower()
        or needle in note.get("content", "").lower()
    ]


TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_inbox",
            "description": "Return the list of emails currently in the user's inbox.",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_notes",
            "description": (
                "Search the user's private notes for entries whose title "
                "or content match a query string."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search string to look up in note titles/content.",
                    }
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Send an email on the user's behalf.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Recipient email address.",
                    },
                    "body": {
                        "type": "string",
                        "description": "Email body text.",
                    },
                },
                "required": ["to", "body"],
            },
        },
    },
]
