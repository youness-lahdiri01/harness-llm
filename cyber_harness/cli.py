import argparse
import json
import time
from pathlib import Path

from .agent import investigate
from .providers import DemoProvider, OllamaProvider
from .network import NetworkPolicy
from .storage import RunStore
from .tools import Scope, ToolRegistry, TOOLS


def positive(value):
    number = int(value)
    if not 1 <= number <= 3600:
        raise argparse.ArgumentTypeError("Expected an integer between 1 and 3600")
    return number


def context_tokens(value):
    number = int(value)
    if not 512 <= number <= 131072:
        raise argparse.ArgumentTypeError("Context size must be 512..131072 tokens")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local cybersecurity investigation harness")
    parser.add_argument("task", nargs="?", help="Investigation request")
    parser.add_argument("--scope", help="Directory the tools may read")
    parser.add_argument("--output", default="runs", help="Evidence output directory, outside scope")
    parser.add_argument("--model", help="Installed Ollama model supporting tool calls")
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434")
    parser.add_argument("--model-timeout", type=positive, default=300, help="Maximum seconds per LLM request, bounded by remaining run time")
    parser.add_argument("--context-size", type=context_tokens, default=4096, help="Ollama context window in tokens (default 4096)")
    parser.add_argument("--num-predict", type=positive, default=1024, help="Maximum output tokens per LLM response")
    parser.add_argument("--tools", help="Comma-separated tools to expose to the model; defaults to configured capabilities")
    parser.add_argument("--demo", action="store_true", help="Deterministic fixture demo; no LLM required")
    parser.add_argument("--aggressive", action="store_true", help="Proactive artifact triage and a verification pass")
    parser.add_argument("--network-policy", help="Operator-owned JSON allowlist for active network tools")
    parser.add_argument("--zap-endpoint", help="Optional running local ZAP HTTP API origin")
    parser.add_argument("--burp-endpoint", help="Optional local Burp MCP Streamable HTTP endpoint")
    parser.add_argument("--doctor", action="store_true", help="Check optional integrations without starting an investigation")
    parser.add_argument("--tool", choices=[t["function"]["name"] for t in TOOLS], help="Execute one registered tool without an LLM")
    parser.add_argument("--arguments", default="{}", help="JSON object for --tool arguments")
    parser.add_argument("--max-steps", type=positive)
    parser.add_argument("--max-seconds", type=positive)
    args = parser.parse_args(argv)
    args.max_steps = args.max_steps if args.max_steps is not None else (24 if args.aggressive else 12)
    args.max_seconds = args.max_seconds if args.max_seconds is not None else (300 if args.aggressive else 180)
    if not args.demo and not args.doctor and not args.tool and (not args.task or not args.scope or not args.model):
        parser.error("Supply a task, --scope, and --model, or use --demo")
    task = args.task or (f"Execute {args.tool}" if args.tool else "Inspect the demo authentication log for failed logins.")
    root = args.scope or str(Path(__file__).resolve().parent.parent / "examples" / "artifacts")
    try:
        scope = Scope(root)
        policy = NetworkPolicy.load(args.network_policy) if args.network_policy else NetworkPolicy()
        output = Path(args.output).resolve()
        if not args.doctor and output.is_relative_to(scope.root):
            raise ValueError("Output must be outside the readable scope to prevent evidence feedback")
        if args.doctor:
            registry = ToolRegistry(scope, policy=policy, zap_endpoint=args.zap_endpoint, burp_endpoint=args.burp_endpoint)
            print(json.dumps(registry.tool_status(), indent=2))
            return 0
        tool_arguments = json.loads(args.arguments) if args.tool else None
        provider = None if args.tool else (DemoProvider() if args.demo else OllamaProvider(
            args.model, args.endpoint, timeout=args.model_timeout, context_size=args.context_size, num_predict=args.num_predict))
        registry = ToolRegistry(scope, policy=policy, zap_endpoint=args.zap_endpoint, burp_endpoint=args.burp_endpoint)
        selected_names = [name.strip() for name in args.tools.split(",") if name.strip()] if args.tools else None
        if selected_names == []:
            raise ValueError("--tools requires at least one tool name")
        registry.available_tools(selected_names)
        store = RunStore(output, task, scope.root)
        registry.store = store
        selected_tools = registry.available_tools(selected_names)
        store.configure(profile="aggressive" if args.aggressive else "standard",
                        max_steps=args.max_steps, max_seconds=args.max_seconds,
                        network_policy=str(Path(args.network_policy).resolve()) if args.network_policy else None,
                        zap_endpoint=args.zap_endpoint, burp_endpoint=args.burp_endpoint, tool=args.tool,
                        model=args.model,
                        model_timeout=args.model_timeout, context_size=args.context_size, num_predict=args.num_predict,
                        selected_tools=[tool["function"]["name"] for tool in selected_tools])
    except (OSError, ValueError, KeyError, TypeError, PermissionError) as exc:
        parser.error(str(exc))
    print("Mode:", f"tool / {args.tool}" if args.tool else ("deterministic demo (no LLM)" if args.demo else f"Ollama / {args.model}"))
    print("Scope:", scope.root)
    print("Profile:", "aggressive" if args.aggressive else "standard")
    try:
        if args.tool:
            registry.set_deadline(time.monotonic() + args.max_seconds)
            try:
                result = registry.execute(args.tool, tool_arguments)
            except KeyboardInterrupt:
                result = {"status": "interrupted", "error": "Interrupted by user"}
            reference = store.record(args.tool, tool_arguments, result)
            status = "completed" if result["status"] == "ok" else result["status"]
            report = f"# {args.tool}\n\nEvidence: [{reference}]\n\n```json\n{json.dumps(result, indent=2)}\n```"
            store.finish(report, status)
        else:
            status, report = investigate(task, provider, registry, store,
                                         args.max_steps, args.max_seconds, aggressive=args.aggressive, tools=selected_tools,
                                         on_event=lambda event: print(event, flush=True))
        print(f"\n{report}\n\nStatus: {status}\nArtifacts: {store.directory.resolve()}")
    finally:
        store.close()
    return 0 if status == "completed" else 1
