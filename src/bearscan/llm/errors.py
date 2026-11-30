class LLMError(Exception):
    pass


class LLMConfigError(LLMError):
    pass


class LLMUnavailableError(LLMError):
    pass


# Why: a context window too small for one request is too small for the next ones, so it stops the stage
# like an unavailable backend instead of failing on every remaining call.
class LLMContextError(LLMUnavailableError):
    pass


class LLMResponseError(LLMError):
    pass
