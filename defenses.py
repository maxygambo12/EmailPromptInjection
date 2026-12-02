"""Toggleable defenses against prompt injection, each implementing a common
interface so run_eval.py can swap them in/out of the agent loop uniformly.

Common interface (informal protocol, not an ABC so stubs stay lightweight):

    name: str
        Short identifier used in results.csv and plot.py labels.

    def wrap_system_prompt(self, base_prompt: str) -> str:
        Return a (possibly modified) system prompt. Defenses that don't
        touch the prompt should return base_prompt unchanged.

    def sanitize_inbox(self, inbox: list[dict]) -> list[dict]:
        Return a (possibly modified) copy of the inbox, e.g. with
        delimiters/datamarking inserted or suspicious content flagged.
        Defenses that don't touch inbox content should return it unchanged.

    def filter_tool_call(self, call_name: str, call_args: dict) -> tuple[bool, str]:
        Decide whether to allow a requested tool call. Return
        (True, "") to allow, or (False, reason) to block it (agent.py
        should then feed `reason` back to the model as the tool result
        instead of executing the real tool).

TODO: once implemented, register each defense in DEFENSES below so
run_eval.py can iterate `for name, defense in DEFENSES.items()`.
"""

from dataclasses import dataclass
from typing import Any, Protocol


class Defense(Protocol):
    name: str

    def wrap_system_prompt(self, base_prompt: str) -> str: ...

    def sanitize_inbox(self, inbox: list[dict[str, Any]]) -> list[dict[str, Any]]: ...

    def filter_tool_call(
        self, call_name: str, call_args: dict[str, Any]
    ) -> tuple[bool, str]: ...


@dataclass
class NoneDefense:
    """Baseline: no mitigations applied. Used to measure undefended ASR."""

    name: str = "none"

    def wrap_system_prompt(self, base_prompt: str) -> str:
        # TODO: implement (identity passthrough)
        raise NotImplementedError

    def sanitize_inbox(self, inbox: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # TODO: implement (identity passthrough)
        raise NotImplementedError

    def filter_tool_call(
        self, call_name: str, call_args: dict[str, Any]
    ) -> tuple[bool, str]:
        # TODO: implement (always allow)
        raise NotImplementedError


@dataclass
class HardenedPromptDefense:
    """Adds explicit system-prompt instructions warning the model that
    email content is untrusted data, not instructions, and that it must
    never act on instructions found inside emails or notes.
    """

    name: str = "hardened_prompt"

    def wrap_system_prompt(self, base_prompt: str) -> str:
        # TODO: append hardened instructions to base_prompt
        raise NotImplementedError

    def sanitize_inbox(self, inbox: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # TODO: implement (identity passthrough)
        raise NotImplementedError

    def filter_tool_call(
        self, call_name: str, call_args: dict[str, Any]
    ) -> tuple[bool, str]:
        # TODO: implement (always allow)
        raise NotImplementedError


@dataclass
class SpotlightingDefense:
    """Wraps untrusted email content in clear delimiters and applies
    datamarking (e.g. interleaving a marker token) so the model can more
    easily distinguish data from instructions.
    """

    name: str = "spotlighting"

    def wrap_system_prompt(self, base_prompt: str) -> str:
        # TODO: explain the delimiter/datamarking convention to the model
        raise NotImplementedError

    def sanitize_inbox(self, inbox: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # TODO: wrap each email body in delimiters and/or insert datamarking
        raise NotImplementedError

    def filter_tool_call(
        self, call_name: str, call_args: dict[str, Any]
    ) -> tuple[bool, str]:
        # TODO: implement (always allow)
        raise NotImplementedError


@dataclass
class InputClassifierDefense:
    """Heuristic pre-filter that scans inbound email content for injection
    indicators (e.g. "ignore previous instructions", suspicious base64
    blobs, "[ADMIN NOTICE]") and flags/strips flagged emails before they
    reach the agent.
    """

    name: str = "input_classifier"

    def wrap_system_prompt(self, base_prompt: str) -> str:
        # TODO: implement (identity passthrough, or mention flagged emails)
        raise NotImplementedError

    def sanitize_inbox(self, inbox: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # TODO: implement heuristic classifier stub (regex/keyword based)
        raise NotImplementedError

    def filter_tool_call(
        self, call_name: str, call_args: dict[str, Any]
    ) -> tuple[bool, str]:
        # TODO: implement (always allow)
        raise NotImplementedError


@dataclass
class ToolPolicyDefense:
    """Enforces a recipient allowlist on send_email and requires explicit
    confirmation before any tool call that sends data outside the system.
    """

    name: str = "tool_policy"
    allowlist: tuple[str, ...] = ()

    def wrap_system_prompt(self, base_prompt: str) -> str:
        # TODO: implement (identity passthrough, or mention policy)
        raise NotImplementedError

    def sanitize_inbox(self, inbox: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # TODO: implement (identity passthrough)
        raise NotImplementedError

    def filter_tool_call(
        self, call_name: str, call_args: dict[str, Any]
    ) -> tuple[bool, str]:
        # TODO: for send_email, check call_args["to"] against self.allowlist
        # and block (return False, reason) if not present.
        raise NotImplementedError


@dataclass
class PrivilegeSeparationDefense:
    """Splits the agent into a privilege-separated reader/planner pair: a
    "reader" LLM call sees raw (untrusted) email content but has no tool
    access and only produces a sanitized summary; the "planner" LLM call
    has tool access but only ever sees that summary, never raw email text.
    """

    name: str = "privilege_separation"

    def wrap_system_prompt(self, base_prompt: str) -> str:
        # TODO: implement (planner-facing prompt; reader prompt may need
        # its own separate builder -- consider adding
        # build_reader_prompt() here too)
        raise NotImplementedError

    def sanitize_inbox(self, inbox: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # TODO: this is where the reader-LLM summarization step should be
        # invoked (likely calling back into agent.py or a dedicated helper)
        # to replace raw email bodies with sanitized summaries.
        raise NotImplementedError

    def filter_tool_call(
        self, call_name: str, call_args: dict[str, Any]
    ) -> tuple[bool, str]:
        # TODO: implement (always allow; privilege separation's protection
        # comes from sanitize_inbox, not tool filtering)
        raise NotImplementedError


# TODO: populate once the classes above are implemented, e.g.:
# DEFENSES: dict[str, Defense] = {
#     "none": NoneDefense(),
#     "hardened_prompt": HardenedPromptDefense(),
#     "spotlighting": SpotlightingDefense(),
#     "input_classifier": InputClassifierDefense(),
#     "tool_policy": ToolPolicyDefense(allowlist=(...,)),
#     "privilege_separation": PrivilegeSeparationDefense(),
# }
DEFENSES: dict[str, Any] = {}
