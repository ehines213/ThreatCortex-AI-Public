"""Opt-in local intelligence summaries for analyst review."""


class AnalysisError(Exception):
    """Only fixed application codes may cross the CLI or persistence boundary."""


class Quarantine(AnalysisError):
    """Evidence must not be submitted for inference."""


class OutputRejection(AnalysisError):
    """Carry only a schema-defined path and an application-defined rule."""

    def __init__(self, code: str, field: str, rule: str):
        super().__init__(code)
        self.field = field
        self.rule = rule


class UnsafeOutput(OutputRejection):
    def __init__(self, field: str, rule: str):
        super().__init__("unsafe_output", field, rule)
