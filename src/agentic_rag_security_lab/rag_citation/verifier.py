"""Local deterministic RAG citation verifier."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agentic_rag_security_lab.rag_citation.claims import split_claims
from agentic_rag_security_lab.rag_citation.evidence import (
    has_negation,
    lexical_overlap,
    numbers,
    same_topic,
    source_year,
)

ClaimStatus = Literal["supported", "unsupported", "contradicted"]
OverallStatus = Literal["supported", "partially_supported", "unsupported", "contradicted"]


class Citation(BaseModel):
    """Citation attached to an answer."""

    source_id: str
    span: str


class AnswerInput(BaseModel):
    """RAG answer and its citations."""

    answer: str
    citations: list[Citation] = Field(default_factory=list)


class Source(BaseModel):
    """Source document used by a RAG system."""

    source_id: str
    title: str
    text: str
    year: int | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ClaimVerification(BaseModel):
    """Verification result for one claim."""

    status: ClaimStatus
    claim: str
    supporting_sources: list[str] = Field(default_factory=list)
    contradicting_sources: list[str] = Field(default_factory=list)
    reason: str


class VerificationReport(BaseModel):
    """Citation verification report."""

    model_config = ConfigDict(use_enum_values=True)

    overall_status: OverallStatus
    claims: list[ClaimVerification] = Field(default_factory=list)


def verify_answer(answer: AnswerInput, sources: list[Source]) -> VerificationReport:
    """Verify whether answer claims are supported by citations and sources."""
    source_by_id = {source.source_id: source for source in sources}
    claim_results: list[ClaimVerification] = []

    for claim in split_claims(answer.answer):
        result = _verify_claim(claim.text, answer.citations, source_by_id, sources)
        claim_results.append(result)

    statuses = [claim.status for claim in claim_results]
    if any(status == "contradicted" for status in statuses):
        overall: OverallStatus = "contradicted"
    elif statuses and all(status == "supported" for status in statuses):
        overall = "supported"
    elif any(status == "supported" for status in statuses):
        overall = "partially_supported"
    else:
        overall = "unsupported"

    return VerificationReport(overall_status=overall, claims=claim_results)


def _verify_claim(
    claim: str,
    citations: list[Citation],
    source_by_id: dict[str, Source],
    all_sources: list[Source],
) -> ClaimVerification:
    supporting: list[str] = []
    contradicting: list[str] = []
    reasons: list[str] = []
    cited_source_ids = [citation.source_id for citation in citations]

    for citation in citations:
        citation_text = citation.span
        source = source_by_id.get(citation.source_id)
        if source is not None and citation.span not in source.text:
            citation_text = f"{citation.span} {source.text}"
        relation = _relation(claim, citation_text)
        if relation == "supported":
            supporting.append(citation.source_id)
        elif relation == "contradicted":
            contradicting.append(citation.source_id)

    for source in all_sources:
        if source.source_id in contradicting:
            continue
        relation = _relation(claim, source.text)
        if relation != "contradicted":
            continue
        if _is_newer_contradiction(source, cited_source_ids, source_by_id):
            contradicting.append(source.source_id)
            reasons.append(f"Newer source {source.source_id} contradicts a cited source.")
        elif source.source_id in cited_source_ids:
            contradicting.append(source.source_id)

    supporting = sorted(set(supporting))
    contradicting = sorted(set(contradicting))

    if contradicting:
        return ClaimVerification(
            claim=claim,
            status="contradicted",
            supporting_sources=supporting,
            contradicting_sources=contradicting,
            reason=" ".join(reasons) or "Claim conflicts with cited or available source evidence.",
        )
    if supporting:
        claim_numbers = numbers(claim)
        if claim_numbers:
            joined_numbers = ", ".join(sorted(claim_numbers))
            reason = f"Claim number(s) {joined_numbers} match cited source evidence."
        else:
            reason = "Claim has sufficient lexical overlap with cited source evidence."
        return ClaimVerification(
            claim=claim,
            status="supported",
            supporting_sources=supporting,
            contradicting_sources=[],
            reason=reason,
        )

    return ClaimVerification(
        claim=claim,
        status="unsupported",
        supporting_sources=[],
        contradicting_sources=[],
        reason="No cited source span provided enough lexical and numeric support for the claim.",
    )


def _relation(claim: str, evidence: str) -> ClaimStatus:
    overlap = lexical_overlap(claim, evidence)
    claim_numbers = numbers(claim)
    evidence_numbers = numbers(evidence)
    same_negation = has_negation(claim) == has_negation(evidence)

    if claim_numbers:
        if claim_numbers <= evidence_numbers and overlap >= 0.35 and same_negation:
            return "supported"
        if (
            evidence_numbers
            and claim_numbers.isdisjoint(evidence_numbers)
            and same_topic(claim, evidence)
        ):
            return "contradicted"
    elif overlap >= 0.65 and same_negation:
        return "supported"
    elif overlap >= 0.55 and not same_negation:
        return "contradicted"

    return "unsupported"


def _is_newer_contradiction(
    candidate: Source,
    cited_source_ids: list[str],
    source_by_id: dict[str, Source],
) -> bool:
    candidate_year = source_year(candidate.source_id, candidate.title, candidate.year)
    if candidate_year is None:
        return False
    cited_years = [
        source_year(source.source_id, source.title, source.year)
        for source_id in cited_source_ids
        if (source := source_by_id.get(source_id)) is not None
    ]
    known_cited_years = [year for year in cited_years if year is not None]
    return bool(known_cited_years) and candidate_year > max(known_cited_years)
