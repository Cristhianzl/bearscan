from typing import Annotated

from pydantic import Field

# Why: one closed vocabulary keeps rule catalogs and tool adapters from inventing labels no report can map.
STANDARD_ID_PATTERN = r"^(API(10|[1-9]):2023|LLM(0[1-9]|10):(2025|2026)|ASI(0[1-9]|10):2026)$"

StandardId = Annotated[str, Field(pattern=STANDARD_ID_PATTERN)]
