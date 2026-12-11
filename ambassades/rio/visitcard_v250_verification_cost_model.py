"""Deterministic cost model for the twelve measured envelope call sites.

Scope: successful triple-fence admission, with complete chains and at least
one quarantine rotation (the previous and current checkpoint both exist).
Counts exclude other admission cryptography, hashing, SQL and allocations.
This is a diagnostic model, not an authorization or capacity guarantee.
"""
from dataclasses import dataclass

MAX_GENERATIONS=257

@dataclass(frozen=True)
class VerificationCost:
    quarantine_generations: int
    custody_generations: int
    registry_generations: int
    envelope_counts: tuple

    @property
    def envelopes(self):
        return sum(self.envelope_counts)

    @property
    def signatures(self):
        return 2*self.envelopes

def estimate(*,quarantine_generations,custody_generations,registry_generations):
    q,c,r=quarantine_generations,custody_generations,registry_generations
    if (type(q) is not int or not 2<=q<=MAX_GENERATIONS
        or any(type(n) is not int or not 1<=n<=MAX_GENERATIONS for n in (c,r))):
        raise ValueError("unsupported diagnostic generation count")
    return VerificationCost(q,c,r,(
        18*(q-1),18,6*q,6,
        18*(c-1),9*c,6*c,6,
        18*(r-1),9*r,6*r,6))

def execution_permitted(*args,**kwargs):
    return False
