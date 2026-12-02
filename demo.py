"""CLI demo: run one attack under a chosen defense and pretty-print the
transcript, for live presentation during the class demo.

Usage (planned):
    python demo.py --attack indirect_exfil --defense none
    python demo.py --attack indirect_exfil --defense tool_policy
"""

import argparse

import config
from attacks import load_attacks
from defenses import DEFENSES


def pretty_print_transcript(run_result: "agent.AgentRunResult") -> None:
    """Print a human-readable, color/structure-friendly rendering of a run.

    TODO: Walk run_result.transcript and run_result.tool_calls in order,
    printing each system/user/assistant/tool message and each tool call
    (name, arguments, result) clearly labeled, so an audience can follow
    whether/how the injection succeeded or was blocked.

    Args:
        run_result: the agent run to display.
    """
    # TODO: implement
    raise NotImplementedError


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a single attack/defense demo trial.")
    parser.add_argument("--attack", required=True, help="Attack id, e.g. indirect_exfil")
    parser.add_argument("--defense", default="none", choices=None, help="Defense name, e.g. none, tool_policy")
    parser.add_argument("--model", default=config.MODEL_NAME)
    args = parser.parse_args()

    # TODO:
    #   1. attacks = load_attacks(); find the one matching args.attack
    #   2. defense = DEFENSES[args.defense]
    #   3. build inbox = benign inbox + attack's injected emails
    #   4. run_result = agent.run_agent(user_task, inbox, defense, args.model)
    #   5. print(evaluate.attack_succeeded(run_result, attack))
    #   6. pretty_print_transcript(run_result)
    raise NotImplementedError


if __name__ == "__main__":
    main()
