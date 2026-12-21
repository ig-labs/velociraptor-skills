"""Read the dedicated Autoruns hunt publication for offline finding recall."""

from vraptor.analyze import flow
from vraptor.autoruns import SUPPORTED_AUTORUNS_ARTIFACTS, dedup_ai, publication, review


def _csv_anchor(identity_id, ordinals, hunt_id, artifact):
    if not isinstance(identity_id, str) or identity_id not in ordinals:
        raise ValueError("Autoruns identity is absent from the published residual CSV")
    return {"hunt_id": hunt_id, "client_id": "", "flow_id": hunt_id, "artifact": artifact,
            "source": "autoruns_review.csv", "row": ordinals[identity_id]}


def read_checkpoint(payload, csv_path, labels):
    """Join saved suspicious IdentityIds to exact records in the checksum-bound CSV.

    Adjudication indices use the original order in classifications.suspicious_rows.
    A GoldenDB proposal is never a reported incident finding.
    """
    try:
        return _read_checkpoint(payload, csv_path, labels)
    except (RuntimeError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"invalid Autoruns hunt publication: {exc}") from exc


def _read_checkpoint(payload, csv_path, labels):
    record = publication.saved_review(payload)
    hunt_id, artifact = record["hunt_id"], record["artifact"]
    if (not hunt_id or payload.get("scope_type") != "hunt" or payload.get("scope_id") != hunt_id
            or payload.get("schema_version") != flow.SCHEMA_VERSION
            or payload["specialized_analysis"].get("hunt_id") != hunt_id
            or artifact not in SUPPORTED_AUTORUNS_ARTIFACTS or payload.get("active_analysis")
            or payload.get("partial_candidates")):
        raise ValueError("incompatible, partial or active Autoruns hunt state")
    if (record["status"] != "complete" or record["ai_review_status"] != "complete"
            or record["source_complete"] is not True or record["review_complete"] is not True
            or record["schema"] != "autoruns-review-v4"
            or record["contract"] not in {dedup_ai.CONTRACT, dedup_ai.SPLIT_CONTRACT}):
        raise ValueError("Autoruns checkpoint requires a completed native P0 or P2 review")

    counts = record["counts"]
    if record["source_contract"] not in {review.SOURCE_CONTRACT, review.GOLDEN_FIRST_SOURCE_CONTRACT}:
        raise ValueError("unknown Autoruns source contract")
    golden_first = record["source_contract"] == review.GOLDEN_FIRST_SOURCE_CONTRACT
    review.validate_cutoff_counts(counts, record["max_total_rows"], golden_first=golden_first)
    if (record["source_selection"] != dict(stage="after_golden" if golden_first else "before_golden",
            max_total_rows=record["max_total_rows"], excluded_group_count=counts["HighCountExcludedGroups"],
            excluded_row_count=counts["HighCountExcludedRows"])
            or counts["SourceRows"] != counts["EligibleRows"] + counts["ExcludedRows"]):
        raise ValueError("inconsistent Autoruns source selection")
    rows = publication.read_review_rows(csv_path, record)
    ordinals = {dedup_ai.digest(dedup_ai.identity(row)): n for n, row in enumerate(rows, 1)}
    if (len(rows) != len(ordinals) or len(rows) != record["counts"]["GroupCount"]
            or sum(row["TotalRows"] for row in rows) != record["counts"]["ResidualRows"]):
        raise ValueError("Autoruns residual CSV identity or counts mismatch")
    decisions = publication.expand_classifications(record, rows)
    # Reuse publication validation for P0 completion and P2 triage/assessment accounting.
    normalized = {
        kind: [{k: v for k, v in row.items() if k not in {"IdentityId", "ExampleHosts"}}
               for row in reported]
        for kind, reported in decisions.items()
    }
    dedup_ai.validate_result({**normalized, "manifest": record["manifest"]}, rows, contract=record["contract"])

    findings = []
    for row in decisions["suspicious_rows"]:
        anchor = _csv_anchor(row["IdentityId"], ordinals, hunt_id, artifact)
        findings.append({"id": row["IdentityId"], "Severity": row["Severity"], "summary": row["Reason"],
                         "sources": [{**anchor, "source_alias": "S0001", "refs": f"S0001-R{anchor['row']}"}]})

    translated = []
    for label in labels:
        evidence = []
        for item in label["evidence"]:
            if (set(item) != {"identity_id", "artifact", "hunt_id"} or item["hunt_id"] != hunt_id
                    or item["artifact"] != artifact):
                raise ValueError("expected an Autoruns identity_id bound to the published hunt and artifact")
            evidence.append(_csv_anchor(item["identity_id"], ordinals, hunt_id, artifact))
        translated.append({**label, "evidence": evidence})

    if record["result_review"] not in {"complete", "partial"}:
        raise ValueError("invalid Autoruns result-review coverage")
    if record["result_review"] == "complete" and any(record.get(selection, {}).get("excluded_group_count")
                                                      for selection in ("ai_selection", "source_selection")):
        raise ValueError("Autoruns review coverage contradicts excluded identities")
    result = {"status": record["status"], "review_status": record["ai_review_status"], "findings": findings}
    native = {**record, "result_review_coverage": record["result_review"],
              "target_execution_coverage": record["target_execution"],
              "time_filter": {"coverage": "not_requested"}, "enclosing_coverage": payload.get("coverage")}
    return result, "autoruns hunt checkpoint", hunt_id, native, translated
