from compliance_router.core import screen, redact, classify

def test_ssn_detected():
    findings = screen("Member SSN is 123-45-6789 for the claim.")
    assert any(f.type == "SSN" for f in findings)

def test_clean_text_has_no_findings():
    assert screen("Summarize our Q3 utilization trends by region.") == []

def test_mrn_detected():
    findings = screen("Patient record MRN: 84921735 was updated.")
    assert any(f.type == "MRN" for f in findings)

def test_redaction_removes_value():
    text = "Reach me at jane.doe@example.com please."
    red = redact(text, screen(text))
    assert "jane.doe@example.com" not in red and "[EMAIL]" in red

def test_classification_levels():
    assert classify(screen("SSN 123-45-6789")) == "restricted"
    assert classify(screen("Call (415) 555-0134")) == "sensitive"
    assert classify(screen("Hello world")) == "clean"

def test_appointment_date_is_not_dob():
    findings = screen("Appointment scheduled for 03/14/2026 at 2pm.")
    assert not any(f.type == "DOB" for f in findings)
