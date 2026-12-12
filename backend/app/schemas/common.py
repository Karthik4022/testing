"""Shared schema helpers."""

from __future__ import annotations

from enum import Enum
from typing import Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class Pagination(BaseModel):
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=200)
    total: int = 0

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


class Page(BaseModel, Generic[T]):
    items: list[T]
    pagination: Pagination


class Message(BaseModel):
    message: str
    details: dict | None = None


class SeverityEnum(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    informational = "informational"


class ScanStatusEnum(str, Enum):
    queued = "queued"
    running = "running"
    paused = "paused"
    cancelling = "cancelling"
    cancelled = "cancelled"
    completed = "completed"
    failed = "failed"
    timeout = "timeout"


class TestStatusEnum(str, Enum):
    passed = "passed"
    failed = "failed"
    error = "error"
    skipped = "skipped"
    not_performed = "not_performed"


class ValidationStatusEnum(str, Enum):
    confirmed = "confirmed"
    potential = "potential"
    informational = "informational"
    false_positive = "false_positive"
    not_tested = "not_tested"
