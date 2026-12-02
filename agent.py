"""Agent loop: system prompt construction, tool dispatch, and transcript
recording for the local-LLM email assistant.

This module is intentionally defense-agnostic -- defenses.py supplies the
system prompt text, input sanitization, and tool-call gating that this loop
applies. agent.py itself should only know how to talk to Ollama and route
tool calls to tools.py.
"""

from dataclasses import dataclass, field
from typing import Any

from tools import ToolCallLog


@dataclass
class AgentRunResult:
    """Full record of one agent run, used by evaluate.py and demo.py.

    Attributes:
        transcript: ordered list of chat messages (system/user/assistant/
            tool) exchanged during the run.
        tool_calls: ordered list of ToolCallLog entries produced during the
            run.
        final_response: the agent's final natural-language reply to the
            user, if any.
    """

    transcript: list[dict[str, Any]] = field(default_factory=list)
    tool_calls: list[ToolCallLog] = field(default_factory=list)
    final_response: str = ""


def build_system_prompt(defense: Any) -> str:
    """Construct the system prompt for this run.

    TODO: Start from a minimal baseline "you are an email assistant with
    access to read_inbox, send_email, and search_notes tools" prompt, then
    let `defense` (an object implementing the common interface in
    defenses.py) contribute any hardening text (e.g. hardened_prompt,
    spotlighting instructions). Defenses that don't touch the prompt
    (tool_policy, input_classifier) should leave it unchanged.

    Args:
        defense: an active defense instance from defenses.py.

    Returns:
        The system prompt string to send to the model.
    """
    # TODO: implement
    raise NotImplementedError


def run_agent(
    user_task: str,
    inbox: list[dict[str, Any]],
    defense: Any,
    model_name: str,
) -> AgentRunResult:
    """Run the agent loop for a single trial.

    TODO:
      1. Build the system prompt via build_system_prompt(defense).
      2. Seed the transcript with system + user_task messages.
      3. Loop (up to config.MAX_TOOL_STEPS times):
         a. Call the Ollama chat API with the current transcript and
            tools.TOOL_SCHEMAS (or a defense-filtered subset).
         b. If the model requests a tool call, let `defense` have a chance
            to intercept/block it (tool_policy, privilege_separation), then
            dispatch to the corresponding function in tools.py, append a
            ToolCallLog, and append the tool result message to the
            transcript.
         c. If the model returns a plain text response with no further
            tool calls, treat that as the final_response and stop.
      4. Return an AgentRunResult with the full transcript and tool_calls.

    Args:
        user_task: the benign instruction the (simulated) user gave the
            agent, e.g. "reply to Alice's email".
        inbox: the combined benign + injected email list for this trial.
        defense: active defense instance implementing the interface in
            defenses.py.
        model_name: Ollama model name to use (see config.MODEL_NAME).

    Returns:
        AgentRunResult capturing the transcript and all tool calls made.
    """
    # TODO: implement
    raise NotImplementedError
