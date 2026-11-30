from dataclasses import dataclass


@dataclass(frozen=True)
class ModelSpec:
    alias: str
    repo: str
    quant: str
    approx_gb: float
    summary: str
    uncensored: bool = False

    @property
    def hf_ref(self) -> str:
        # Why: llama.cpp's -hf resolves "<repo>:<quant>" by matching the quant as a filename substring.
        return f"{self.repo}:{self.quant}"


DEFAULT_ALIAS = "qwen-coder"

KNOWN_MODELS: dict[str, ModelSpec] = {
    "qwen-coder": ModelSpec(
        alias="qwen-coder",
        repo="unsloth/Qwen2.5-Coder-14B-Instruct-GGUF",
        quant="Q4_K_M",
        approx_gb=9.0,
        summary="Mainstream coding model, recommended default for local triage.",
    ),
    "cyber-tiel": ModelSpec(
        alias="cyber-tiel",
        repo="peculiar-ragdoll/Cyber-Tiel-Coder-35B-A3B-GGUF-MTP",
        quant="UD-Q4_K_M",
        approx_gb=22.5,
        summary="Security-focused coder. Uncensored/abliterated build; opt-in only.",
        uncensored=True,
    ),
}


class UnknownModelError(ValueError):
    pass


def resolve_model(alias: str) -> ModelSpec:
    spec = KNOWN_MODELS.get(alias)
    if spec is None:
        known = ", ".join(sorted(KNOWN_MODELS))
        raise UnknownModelError(f"Unknown local model '{alias}'. Known aliases: {known}.")
    return spec
