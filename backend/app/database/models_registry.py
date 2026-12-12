"""Import side-effect module so ``Base.metadata`` knows every table."""

from backend.app.database.models import (  # noqa: F401
    APIEndpoint,
    AuditLog,
    DiscoveredPage,
    EngineRun,
    Evidence,
    MLModel,
    ModelPrediction,
    PaymentIntegration,
    Project,
    Report,
    ScanConfiguration,
    ScanJob,
    ScanTask,
    Screenshot,
    TestCase,
    TestResult,
    User,
    Vulnerability,
    Website,
    WebsiteTechnology,
)
