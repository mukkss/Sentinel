def compute_final_risk(access_risk, llm_risk, sensitivity):

    explanation = []

    if access_risk > 0.6:
        explanation.append("Unusual data access behavior")

    if llm_risk > 0.6:
        explanation.append("Suspicious AI/LLM prompt usage")

    if sensitivity == 2:
        explanation.append("Sensitive data accessed")

    # base weighted score
    base_score = (
        0.4 * access_risk +
        0.4 * llm_risk +
        0.2 * (sensitivity / 2)
    )

    # correlation escalation
    if access_risk > 0.7 and llm_risk > 0.7:
        base_score += 0.15
        explanation.append("Correlated attack pattern detected")

    final_score = min(1.0, base_score)

    if final_score < 0.4:
        level = "LOW"
    elif final_score < 0.7:
        level = "MEDIUM"
    else:
        level = "HIGH"

    return final_score, level, explanation