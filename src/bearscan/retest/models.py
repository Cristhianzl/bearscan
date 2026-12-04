from enum import StrEnum

from bearscan.core.models import FrozenModel


class RetestVerdict(StrEnum):
    FIXED = "fixed"
    REPRODUCED = "reproduced"
    INCONCLUSIVE = "inconclusive"


class RetestRecord(FrozenModel):
    finding_id: str
    rule_id: str
    verdict: RetestVerdict
    detail: str
