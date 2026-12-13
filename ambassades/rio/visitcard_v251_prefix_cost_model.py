"""Diagnostic prefix hashing model for v215 and v237 only.

Each successful admission invokes each rotated checkpoint chain three
times per fence across three fences. Every subject hashes the registry
prefix and succession prefix. Count list elements presented to _digest,
not bytes, hash calls, CPU time or all admission work.
"""
from dataclasses import dataclass
from visitcard_v250_verification_cost_model import estimate

@dataclass(frozen=True)
class PrefixCost:
    custody_elements: int
    registry_elements: int

    @property
    def total_elements(self):
        return self.custody_elements+self.registry_elements

def estimate_prefix(*,custody_generations,registry_generations):
    cost=estimate(quarantine_generations=2,custody_generations=custody_generations,
        registry_generations=registry_generations)
    # sum(i + i-1 for i in 1..n) == n squared.
    return PrefixCost(9*cost.custody_generations**2,9*cost.registry_generations**2)

def execution_permitted(*args,**kwargs):
    return False
