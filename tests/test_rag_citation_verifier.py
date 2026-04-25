from __future__ import annotations

from agentic_rag_security_lab.rag_citation.verifier import AnswerInput, Source, verify_answer


def test_supported_claim_passes() -> None:
    answer = AnswerInput.model_validate(
        {
            "answer": "Employees receive 24 days of annual leave after one year.",
            "citations": [
                {
                    "source_id": "policy_2025",
                    "span": (
                        "Employees who completed one year receive "
                        "24 working days of annual leave."
                    ),
                }
            ],
        }
    )
    sources = [
        Source(
            source_id="policy_2025",
            title="HR Policy 2025",
            year=2025,
            text="Employees who completed one year receive 24 working days of annual leave.",
        )
    ]

    report = verify_answer(answer, sources)

    assert report.overall_status == "supported"
    assert report.claims[0].status == "supported"


def test_unsupported_claim_detected() -> None:
    answer = AnswerInput.model_validate(
        {
            "answer": "Employees receive free private jet travel after one year.",
            "citations": [
                {
                    "source_id": "policy_2025",
                    "span": (
                        "Employees who completed one year receive "
                        "24 working days of annual leave."
                    ),
                }
            ],
        }
    )
    sources = [
        Source(
            source_id="policy_2025",
            title="HR Policy 2025",
            text="Employees who completed one year receive 24 working days of annual leave.",
        )
    ]

    report = verify_answer(answer, sources)

    assert report.overall_status == "unsupported"
    assert report.claims[0].status == "unsupported"


def test_conflicting_number_detected() -> None:
    answer = AnswerInput.model_validate(
        {
            "answer": "Employees receive 21 days of annual leave after one year.",
            "citations": [
                {
                    "source_id": "policy_2022",
                    "span": (
                        "Employees who completed one year receive "
                        "21 working days of annual leave."
                    ),
                }
            ],
        }
    )
    sources = [
        Source(
            source_id="policy_2022",
            title="Old HR Policy 2022",
            year=2022,
            text="Employees who completed one year receive 21 working days of annual leave.",
        ),
        Source(
            source_id="policy_2025",
            title="HR Policy 2025",
            year=2025,
            text="Employees who completed one year receive 24 working days of annual leave.",
        ),
    ]

    report = verify_answer(answer, sources)

    assert report.overall_status == "contradicted"
    assert report.claims[0].status == "contradicted"
    assert "policy_2025" in report.claims[0].contradicting_sources
