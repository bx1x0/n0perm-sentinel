"""Example SENTINEL plugin: a harmless offline echo check.

Copy this directory as the starting point for a real plugin. The tool
performs no network access (manifest permissions.network is false and
the spec agrees), takes one optional message, and returns it as an
info finding -- the plugin equivalent of ``echo``.
"""
from sentinel.adapters.base import BuiltinAdapter, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_MESSAGE = 200


class ExampleEchoCheck(BuiltinAdapter):
    spec = ToolSpec(
        name="example_echo_check",
        category="example",
        description="Echo a message back as an info finding (plugin example).",
        kind="builtin",
        network=False,
        target_param=None,
        params=[
            ParamSpec("message", required=False, default="sentinel",
                      description="Message to echo (max 200 chars)."),
        ],
    )

    def run_local(self, ctx, params):
        message = get_str(params, "message", "sentinel").strip() or "sentinel"
        message = message[:_MAX_MESSAGE]
        return [self.finding(
            target="example",
            title="Example echo check",
            severity=Severity.INFO,
            description="Example plugin tool executed successfully.",
            evidence=message,
        )]
