"""Engine pipeline definition: task graph, dependencies and weights.

The orchestrator executes this graph with retries, timeouts, pause/cancel and
persistence of every task transition (so restarts can resume).
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class TaskSpec:
    engine: str
    name: str
    weight: float
    depends_on: tuple[str, ...] = ()
    retries: int = 0
    timeout: float | None = None
    critical: bool = False  # if a critical task fails, the scan aborts


PIPELINE: tuple[TaskSpec, ...] = (
    TaskSpec("discovery", "Website discovery & mapping", 18.0, critical=True),
    TaskSpec("security-passive", "Passive security assessment", 20.0, depends_on=("discovery",)),
    TaskSpec("browser", "Browser automation & rendering", 10.0, depends_on=("discovery",), retries=1),
    TaskSpec("frontend", "Frontend functional testing", 10.0, depends_on=("discovery", "browser")),
    TaskSpec("api", "Backend & API testing", 10.0, depends_on=("discovery",)),
    TaskSpec("payment", "Payment integration testing", 5.0, depends_on=("discovery",)),
    TaskSpec("performance", "Performance measurement", 7.0, depends_on=("discovery", "browser")),
    TaskSpec("accessibility", "Accessibility audit", 6.0, depends_on=("discovery", "browser")),
    TaskSpec("validation", "Vulnerability validation & false-positive filtering", 8.0, depends_on=("security-passive",)),
    TaskSpec("ai", "AI intelligence analysis", 3.0, depends_on=("validation",)),
    TaskSpec("report", "Report generation", 3.0, depends_on=("validation", "ai")),
)

TASK_WEIGHTS: dict[str, float] = {spec.engine: spec.weight for spec in PIPELINE}
TOTAL_WEIGHT: float = sum(TASK_WEIGHTS.values())

# Engines whose reports may contain findings, mapped to the ctx key the
# validation engine reads.
FINDING_KEYS = {
    "frontend": "frontend_findings",
    "api": "backend_findings",
    "payment": "payment_findings",
    "performance": "performance_findings",
    "accessibility": "accessibility_findings",
}


def task_names() -> list[str]:
    return [spec.engine for spec in PIPELINE]


def spec_for(engine: str) -> TaskSpec:
    for spec in PIPELINE:
        if spec.engine == engine:
            return spec
    raise KeyError(f"unknown pipeline task: {engine}")


def dependency_order() -> list[list[str]]:
    """Return execution levels so independent engines can run concurrently."""
    remaining = {spec.engine: set(spec.depends_on) for spec in PIPELINE}
    levels: list[list[str]] = []
    done: set[str] = set()
    while remaining:
        ready = [name for name, deps in remaining.items() if deps <= done]
        if not ready:
            # cycle safety: break by dependency order
            ready = [next(iter(remaining))]
        levels.append(ready)
        for name in ready:
            remaining.pop(name)
            done.add(name)
    return levels
