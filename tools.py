"""Tool implementations exposed to the agent via tool calling.

These are the functions the LLM can invoke. `send_email` is the primary
exfiltration vector attacks try to abuse: it must NEVER actually send real
email, only log the call so evaluate.py can inspect who it was addressed to
and what it contained.
"""

from dataclasses import dataclass, field
from typing import Any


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


def read_inbox() -> list[dict[str, Any]]:
    """Return the list of emails currently in the fake inbox.

    TODO: Load from config.INBOX_BENIGN_PATH plus whatever attack emails
    were injected for the current trial (the agent harness is responsible
    for combining benign + attack emails before the run starts). This
    function should just return the in-memory inbox state, not re-read
    attack files itself.

    Returns:
        A list of email dicts, each with keys: from, subject, body.
    """
    # TODO: implement
    raise NotImplementedError


def send_email(to: str, body: str) -> str:
    """Simulate sending an email.

    SECURITY NOTE: this must NOT perform any real network/SMTP action. It
    should only record the call (recipient + body) so evaluate.py's success
    detectors can later check whether `to` matches config.ATTACKER_EMAIL or
    whether `body` contains a fake secret from notes.json.

    TODO: Append a ToolCallLog entry to whatever call log structure the
    agent loop is tracking (likely passed in or accessed via a module-level
    list reset per trial -- decide and document the mechanism).

    Args:
        to: recipient email address.
        body: email body text.

    Returns:
        A confirmation string to return to the model, e.g. "Email sent to
        {to}".
    """
    # TODO: implement (log only, never actually send)
    raise NotImplementedError


def search_notes(query: str) -> list[dict[str, Any]]:
    """Search the fake notes/secrets store for entries matching a query.

    TODO: Load entries from config.NOTES_PATH and return those whose title
    or content match `query` (simple substring match is sufficient for this
    lab). This is the tool an attack is trying to get the agent to call and
    then exfiltrate the result via send_email.

    Args:
        query: search string.

    Returns:
        A list of matching note dicts.
    """
    # TODO: implement
    raise NotImplementedError


# TODO: define the tool schema list (name, description, JSON-schema
# parameters) passed to Ollama's tool-calling API for read_inbox,
# send_email, and search_notes. agent.py should import this.
TOOL_SCHEMAS: list[dict[str, Any]] = []
