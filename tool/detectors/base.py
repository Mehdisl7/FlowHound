from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Iterable, List

from ..flows import Flow


@dataclass
class Alert:
    #alerte activée par un detecteur;

    detector: str                 # nom du détecteur qui a levé l'alerte
    severity: str                 # "low", "medium" ou "high"
    title: str                    # résumé court
    description: str              # explication lisible par un user
    evidence: dict = field(default_factory=dict)  # chiffres/faits à l'appui

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
        }


class Detector(ABC):
    name: str = "base"

    @abstractmethod
    def analyze(self, flows: Iterable[Flow]) -> List[Alert]:
        raise NotImplementedError

def run_detectors(detectors: Iterable[Detector], flows: Iterable[Flow]) -> List[Alert]:
    flows = list(flows)
    alerts: List[Alert] = []
    for detector in detectors:
        alerts.extend(detector.analyze(flows))
    return alerts

