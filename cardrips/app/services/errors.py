class DomainError(Exception):
    """Business-rule refusal. status_code is what the API returns; nothing was written."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
