"""Pruebas deterministas globales y contextuales de PII (ING-06 e ING-02)."""

from __future__ import annotations

from pathlib import Path

from health_audit.checks.pii_global import (
    LEGAL_SCREENING_DISCLAIMER,
    is_trivial_pii_value,
    validate_br_cpf,
    validate_ca_sin,
    validate_chilean_rut,
    validate_es_dni_nie,
    validate_iban,
    validate_it_codice_fiscale,
    validate_mx_curp,
    validate_nl_bsn,
    validate_uk_nhs_number,
    validate_us_ssn,
)
from health_audit.cli import run_audit
from health_audit.ingest.anonymizer import anonymize_manuscript
from health_audit.models import Severity


def test_global_national_id_mathematical_validators() -> None:
    """Valida checksums reales y rechazos de IDs nacionales globales (CL, US, UK, ES, BR, MX, IT, NL, CA, IBAN)."""
    # Chile RUT/RUN (Mod 11)
    assert validate_chilean_rut("12.345.678-5") is True
    assert validate_chilean_rut("12.345.678-0") is False
    assert is_trivial_pii_value("RUT", "11.111.111-1") is True

    # EE. UU. SSN (excluyendo 000, 666, 900+, GG=00, SSSS=0000 y trivial 123-45-6789)
    assert validate_us_ssn("234-56-7890") is True
    assert validate_us_ssn("000-12-3456") is False
    assert validate_us_ssn("666-12-3456") is False
    assert validate_us_ssn("901-12-3456") is False
    assert validate_us_ssn("234-00-7890") is False
    assert validate_us_ssn("234-56-0000") is False
    assert is_trivial_pii_value("SSN", "123-45-6789") is True

    # UK NHS Number (Mod 11)
    assert validate_uk_nhs_number("943 476 5919") is True
    assert validate_uk_nhs_number("943 476 5918") is False

    # España DNI y NIE (Mod 23)
    assert validate_es_dni_nie("12345678Z") is True
    assert validate_es_dni_nie("X1234567L") is True
    assert validate_es_dni_nie("12345678A") is False

    # Brasil CPF (doble Mod 11)
    assert validate_br_cpf("529.982.247-25") is True
    assert validate_br_cpf("529.982.247-24") is False
    assert validate_br_cpf("000.000.000-00") is False
    assert is_trivial_pii_value("CPF", "000.000.000-00") is True

    # México CURP (estructura estricta + fecha válida)
    assert validate_mx_curp("GODE850412HDFRRL09") is True
    assert validate_mx_curp("GODE850231HDFRRL09") is False  # 31 de febrero inválido
    assert validate_mx_curp("GODE850412HXXRRL09") is False  # entidad XX inválida

    # Italia Codice Fiscale (16 chars + Mod 26)
    assert validate_it_codice_fiscale("RSSMRA85M01H501Q") is True
    assert validate_it_codice_fiscale("RSSMRA85M01H501A") is False

    # Países Bajos BSN (11-proef)
    assert validate_nl_bsn("123456782") is True
    assert validate_nl_bsn("123456783") is False

    # Canadá SIN (Luhn)
    assert validate_ca_sin("130-692-544") is True
    assert validate_ca_sin("130-692-545") is False
    assert validate_ca_sin("046-454-286") is False  # prefijo 0 inválido

    # IBAN internacional (ISO 13616 Mod 97)
    assert validate_iban("ES91 2100 0418 4502 0005 1332") is True
    assert validate_iban("DE89 3704 0044 0532 0130 00") is True
    assert validate_iban("GB29 NWBK 6016 1331 9268 19") is True
    assert validate_iban("ES91 2100 0418 4502 0005 1333") is False


def test_global_pii_in_attached_patient_csv_triggers_critical_and_masks_all_values(tmp_path: Path) -> None:
    """Detecta IDs globales (NHS, DNI, CPF, CURP, IBAN, MRN) y contacto/dirección en CSV adjunto como CRITICO y sin fugas crudas."""
    pkg_dir = tmp_path / "global_csv_pkg"
    pkg_dir.mkdir()
    (pkg_dir / "manuscript.md").write_text(
        "# International Observational Cohort Study\n\n"
        "Authors: Dr. Clara Ruiz (0000-0002-1825-0097)\n"
        "Department of Epidemiology, University of Oxford\n\n"
        "## Methods\n"
        "Observational cohort with IRB approval IRB-2026-01 and written informed consent.\n"
        "Funding: Public health grant. Conflict of interest: None declared.\n\n"
        "## Results\n"
        "Baseline clinical dataset is attached as CSV.\n\n"
        "## References\n"
        "1. Smith J (2023). Global cohort. doi:10.1000/abc123\n",
        encoding="utf-8",
    )

    raw_secrets = [
        "943 476 5919",
        "12345678Z",
        "529.982.247-25",
        "GODE850412HDFRRL09",
        "RSSMRA85M01H501Q",
        "123456782",
        "130-692-544",
        "ES91 2100 0418 4502 0005 1332",
        "MRN-8849201",
        "patient.alpha@clinicmail.uk",
        "+44 7700 900123",
        "142 Oak Street",
        "Carlos Mendoza",
    ]
    (pkg_dir / "patients_global.csv").write_text(
        "patient_id,patient_name,nhs_number,dni,cpf,curp,codice_fiscale,bsn,sin,iban,mrn,email,phone,address\n"
        "P01,Carlos Mendoza,943 476 5919,12345678Z,529.982.247-25,GODE850412HDFRRL09,"
        "RSSMRA85M01H501Q,123456782,130-692-544,ES91 2100 0418 4502 0005 1332,"
        "MRN-8849201,patient.alpha@clinicmail.uk,+44 7700 900123,142 Oak Street\n",
        encoding="utf-8",
    )

    manifest, run_dir = run_audit(
        input_path=pkg_dir,
        out_dir=tmp_path / "out",
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    ing06 = [f for f in manifest.findings if f["rule_id"] == "ING-06"]
    assert len(ing06) >= 12
    assert all(f["severity"] == Severity.CRITICO.value for f in ing06)
    assert all(LEGAL_SCREENING_DISCLAIMER in f["evidence"] for f in ing06)

    ev_joined = " ".join(f["evidence"] for f in ing06)
    for expected_tag in ("NHS", "DNI/NIE", "CPF", "CURP", "Codice Fiscale", "BSN", "SIN", "IBAN", "historia clínica", "Correo", "Teléfono", "Dirección"):
        assert expected_tag.lower() in ev_joined.lower(), f"Faltó detección de {expected_tag}"

    manifest_text = (run_dir / "audit_manifest.json").read_text(encoding="utf-8")
    html_text = (run_dir / "reporte_autor.html").read_text(encoding="utf-8")
    for secret in raw_secrets:
        assert secret not in manifest_text, f"PII cruda filtrada en audit_manifest.json: {secret}"
        assert secret not in html_text, f"PII cruda filtrada en reporte_autor.html: {secret}"


def test_patient_contact_and_address_in_prose_triggers_warning_with_human_review(tmp_path: Path) -> None:
    """Correo, teléfono y dirección domiciliaria en prosa de paciente disparan ING-06 ADVERTENCIA (human_review_required=True) enmascarados."""
    ms = tmp_path / "case_prose.md"
    raw_items = [
        "patient.case42@personalmail.org",
        "+34 612 345 678",
        "Calle Mayor 45",
        "MRN: HC-992841",
    ]
    ms.write_text(
        "# Case Report of Rare Cardiomyopathy\n\n"
        "Authors: Dr. Laura Vega (0000-0002-1825-0097)\n"
        "Department of Cardiology, Hospital Universitario Central\n"
        "Correspondence: l.vega@univ-med.es, +34 91 330 2000\n\n"
        "## Case Presentation\n"
        "A 54-year-old patient (MRN: HC-992841) residing at Calle Mayor 45 was followed remotely.\n"
        "The patient's personal email patient.case42@personalmail.org and personal phone +34 612 345 678 were logged.\n"
        "Written informed consent was obtained from the patient. Funding: None. Conflict of interest: None.\n\n"
        "## References\n"
        "1. Doe J (2022). Case series. doi:10.1000/case1\n",
        encoding="utf-8",
    )

    manifest, run_dir = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out",
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    ing06 = [f for f in manifest.findings if f["rule_id"] == "ING-06"]
    warnings = [f for f in ing06 if f["severity"] == Severity.ADVERTENCIA.value]
    # Email, teléfono y dirección en prosa -> ADVERTENCIA con human_review_required=True
    assert len(warnings) == 3
    assert all(f["human_review_required"] is True for f in warnings)
    # MRN en Reporte_de_caso -> CRITICO
    assert any(f["severity"] == Severity.CRITICO.value and "historia clínica" in f["evidence"].lower() for f in ing06)

    manifest_text = (run_dir / "audit_manifest.json").read_text(encoding="utf-8")
    html_text = (run_dir / "reporte_autor.html").read_text(encoding="utf-8")
    for secret in raw_items:
        assert secret not in manifest_text
        assert secret not in html_text

    # Anonymizer también redacta IDs globales y MRN en todas las secciones
    anon = anonymize_manuscript(ms.read_text(encoding="utf-8"), {"results": "Patient MRN: HC-992841, CPF 529.982.247-25, IBAN ES91 2100 0418 4502 0005 1332"})
    assert "HC-992841" not in anon.anonymized_sections["results"]
    assert "529.982.247-25" not in anon.anonymized_sections["results"]
    assert "ES91 2100 0418 4502 0005 1332" not in anon.anonymized_sections["results"]


def test_strict_negative_controls_author_affiliations_irb_examples_and_scientific_codes(tmp_path: Path) -> None:
    """Cero falsos positivos en afiliación del autor, comité de ética, ejemplos sintéticos y códigos NCT/ORCID/PMID/DOI."""
    ms = tmp_path / "clean_global_controls.md"
    ms.write_text(
        "# Randomized Controlled Trial of Digital Health Coaching\n\n"
        "Authors: Prof. Hannah Clarke (0000-0002-1825-0097)\n"
        "Faculty of Medicine, University of Oxford, 12 Parks Road, Oxford\n"
        "Corresponding author: hannah.clarke@med.ox.ac.uk, Tel: +44 1865 270000\n\n"
        "## Methods\n"
        "This randomized double-blind controlled trial (NCT01234567, ISRCTN12345678, PMID: 34567890) was approved "
        "by the Institutional Review Board and Ethics Committee at University Hospital, 450 Longwood Avenue, "
        "Boston (irb@university-hospital.edu, +1 617-432-1000). Written informed consent was obtained from all participants.\n"
        "To document the anonymization pipeline, we tested synthetic NHS 943 476 5919, dummy SSN 123-45-6789, "
        "fictitious CPF 000.000.000-00, placeholder RUT 11.111.111-1, e.g. CPF 529.982.247-25, and "
        "for example patient email john.doe@example.org.\n"
        "Funding: Public grant. Conflict of interest: None declared. No AI tools were used.\n\n"
        "## Results\n"
        "Primary outcome showed t(98) = 2.45, p = 0.016, Cohen's d = 0.49.\n\n"
        "## References\n"
        "1. Author A (2023). Trial report. doi:10.1000/12345678Z. ISBN 978-0-306-40615-7. Contact: editor@journal.org\n",
        encoding="utf-8",
    )

    manifest, _ = run_audit(
        input_path=ms,
        out_dir=tmp_path / "out",
        fixed_timestamp="2027-01-01T00:00:00Z",
    )

    ing06_reportable = [
        f for f in manifest.findings
        if f["rule_id"] == "ING-06" and f["severity"] in (Severity.CRITICO.value, Severity.ADVERTENCIA.value)
    ]
    assert ing06_reportable == [], f"Falsos positivos ING-06 detectados: {ing06_reportable}"
    assert "ING-06" in manifest.rules_passed
