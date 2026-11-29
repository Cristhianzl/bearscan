class LLMError(Exception):
    pass


class LLMConfigError(LLMError):
    pass


class LLMUnavailableError(LLMError):
    pass


class LLMResponseError(LLMError):
    pass
