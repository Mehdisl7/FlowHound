"""Moteur de détection.

Chaque détecteur est une classe qui hérite de ``Detector`` (voir base.py) et
répond à une question ; "ce trafic contient il un comportement
suspect ??". Les détecteurs concrets sont , (scan de ports, DNS tunneling, beaconing)
"""

from .base import Alert, Detector

__all__ = ["Alert", "Detector"]
