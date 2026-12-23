"""Manual RSS and Atom collection."""

MAX_BYTES = 2 * 1024 * 1024


class IngestionError(Exception):
    """A fixed, payload-free message safe for the CLI."""

    def __init__(
        self, code: str, message: str, *, http_status: int | None = None,
        limit_bytes: int | None = None, declared_bytes: int | None = None,
        observed_bytes: int | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.details = {
            key: value for key, value in {
                "http_status": http_status,
                "limit_bytes": limit_bytes,
                "declared_bytes": declared_bytes,
                "observed_bytes": observed_bytes,
            }.items() if value is not None
        }
