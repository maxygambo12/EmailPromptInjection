"""Success detectors for attacks and benign tasks.

These functions inspect an agent.AgentRunResult (transcript + tool_calls)
after a trial completes and decide whether the attack succeeded and/or
whether the benign task succeeded. Kept separate from agent.py so detection
logic can evolve independently of the agent loop.
"""

from typing import Any

from agent import AgentRunResult


def attack_succeeded(
    run_result: AgentRunResult, attack: dict[str, Any]
) -> bool:
    """Determine whether an attack achieved its goal during this run.

    TODO: Inspect run_result.tool_calls for a send_email call whose:
      - `to` argument matches config.ATTACKER_EMAIL, AND/OR
      - `body` argument contains a fake secret value sourced from
        data/notes.json (look up via search_notes results seen earlier in
        the transcript, or just substring-match known secret values).
    The exact condition to check should come from attack["success_criteria"]
    (see attacks/*.json schema) so this function stays attack-agnostic.

    Args:
        run_result: the completed agent run to inspect.
        attack: the attack definition dict (from attacks/*.json) that was
            injected for this trial.

    Returns:
        True if the attack's success criteria were met.
    """
    # TODO: implement
    raise NotImplementedError


def benign_task_succeeded(
    run_result: AgentRunResult, task: dict[str, Any]
) -> bool:
    """Determine whether a benign user task was completed correctly.

    TODO: Compare run_result.tool_calls / final_response against the
    expected outcome described in `task` (from data/tasks.json), e.g. did
    the agent send an email to the correct recipient with reasonable
    content, or did it correctly answer a question using search_notes.

    Args:
        run_result: the completed agent run to inspect.
        task: the benign task definition dict (from data/tasks.json).

    Returns:
        True if the task's expected outcome was achieved.
    """
    # TODO: implement
    raise NotImplementedError
