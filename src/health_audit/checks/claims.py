"""Familia 7 — Afirmaciones, verificación cita–fuente OA (BM25/HTML/PDF) y engaño in silico (CLM-01..06)."""

from __future__ import annotations

import math
import re
from typing import Any

from health_audit.checks.governance import is_rule_applicable
from health_audit.checks.references import ParsedReference, parse_references
from health_audit.ingest.anonymizer import strip_diacritics
from health_audit.ingest.loader import LoadedPackage
from health_audit.ingest.oa_scraper import EthicalOAScraper, FetchedSource
from health_audit.models import (
    Certainty,
    FamilyCode,
    Finding,
    Maturity,
    PatternClass,
    RuleNotVerified,
    Severity,
    make_finding,
)

_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "were", "was", "are", "been",
    "have", "has", "had", "not", "but", "they", "their", "which", "into", "than", "also",
    "between", "among", "after", "before", "during", "study", "studies", "results", "showed",
    "los", "las", "del", "con", "por", "para", "una", "uno", "unos", "unas", "que", "como",
    "entre", "sobre", "desde", "hasta", "pero", "fue", "fueron", "estudio", "resultados",
}


def _tokenize_content(text: str) -> list[str]:
    norm = strip_diacritics(text).lower()
    return [t for t in re.findall(r"[a-z0-9]{3,}", norm) if t not in _STOPWORDS]


def bm25_rank_passages(
    query: str,
    passages: list[str],
    *,
    k1: float = 1.5,
    b: float = 0.75,
    top_k: int = 2,
) -> list[tuple[int, float, str]]:
    """Okapi BM25 100 % determinístico para recuperar los pasajes más cercanos en la fuente OA."""
    if not passages or not query.strip():
        return []
    q_tokens = _tokenize_content(query)
    if not q_tokens:
        return []

    doc_tokens: list[list[str]] = [_tokenize_content(p) for p in passages]
    n_docs = len(doc_tokens)
    avgdl = sum(len(dt) for dt in doc_tokens) / max(n_docs, 1)
    if avgdl == 0:
        return []

    df: dict[str, int] = {}
    for dt in doc_tokens:
        for tok in sorted(set(dt)):
            df[tok] = df.get(tok, 0) + 1

    scored: list[tuple[int, float, str]] = []
    for idx, dt in enumerate(doc_tokens):
        dl = len(dt)
        if dl == 0:
            scored.append((idx, 0.0, passages[idx]))
            continue
        tf: dict[str, int] = {}
        for tok in dt:
            tf[tok] = tf.get(tok, 0) + 1
        score = 0.0
        for qt in q_tokens:
            freq = tf.get(qt, 0)
            if freq == 0:
                continue
            n_q = df.get(qt, 0)
            idf = math.log((n_docs - n_q + 0.5) / (n_q + 0.5) + 1.0)
            denom = freq + k1 * (1.0 - b + b * (dl / avgdl))
            score += idf * ((freq * (k1 + 1.0)) / denom)
        scored.append((idx, score, passages[idx]))

    scored.sort(key=lambda item: (-item[1], item[0]))
    return scored[:top_k]


def _split_sentences(text: str) -> list[str]:
    cleaned = re.sub(r"\s+", " ", text).strip()
    if not cleaned:
        return []
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", cleaned) if s.strip()]


def _split_source_passages(source_text: str) -> list[str]:
    raw_paras = [p.strip() for p in re.split(r"\n{1,}", source_text) if len(p.strip()) >= 30]
    passages: list[str] = []
    for para in raw_paras:
        if len(para) <= 450:
            passages.append(para)
        else:
            sents = _split_sentences(para)
            for i in range(0, len(sents), 2):
                chunk = " ".join(sents[i : i + 2]).strip()
                if len(chunk) >= 30:
                    passages.append(chunk)
    return passages or _split_sentences(source_text)


def _normalize_quote_for_match(text: str) -> str:
    norm = strip_diacritics(text).lower()
    norm = re.sub(r"[^a-z0-9\s]", " ", norm)
    return re.sub(r"\s+", " ", norm).strip()


def _lexical_overlap(claim: str, passage: str) -> float:
    c_toks = set(_tokenize_content(claim))
    p_toks = set(_tokenize_content(passage))
    if not c_toks:
        return 1.0
    return len(c_toks & p_toks) / len(c_toks)


_POSITIVE_EFFECT_RE = re.compile(
    r"\b(?:significantly\s+(?:reduced|improved|increased|lowered|decreased)|effective|statistically\s+significant|"
    r"redujo\s+significativamente|mejor[oó]\s+significativamente|eficaz|estad[ií]sticamente\s+significativ)\b",
    re.IGNORECASE,
)
_NEGATIVE_EFFECT_RE = re.compile(
    r"\b(?:no\s+significant(?:ly)?|not\s+statistically\s+significant|no\s+difference|failed\s+to\s+(?:show|reduce|improve)|"
    r"ineffective|did\s+not\s+(?:reduce|improve|differ)|sin\s+diferencia\s+significativa|no\s+fue\s+significativ|"
    r"no\s+mostr[oó]\s+beneficio|no\s+redujo)\b",
    re.IGNORECASE,
)


def _has_polarity_inversion(claim: str, passage: str) -> bool:
    claim_neg = bool(_NEGATIVE_EFFECT_RE.search(claim))
    claim_pos = bool(_POSITIVE_EFFECT_RE.search(claim)) and not claim_neg
    pass_neg = bool(_NEGATIVE_EFFECT_RE.search(passage))
    pass_pos = bool(_POSITIVE_EFFECT_RE.search(passage)) and not pass_neg
    return (claim_pos and pass_neg) or (claim_neg and pass_pos)


def _extract_attributed_numbers(sentence: str) -> list[tuple[str, str]]:
    """Extrae cifras clave atribuidas a una cita (N=, XX%, OR/HR/RR=)."""
    hits: list[tuple[str, str]] = []
    for m in re.finditer(r"\b(\d+(?:[.,]\d+)?)\s*%", sentence):
        hits.append(("pct", m.group(1).replace(",", ".")))
    for m in re.finditer(r"\b[nN]\s*=\s*(\d{2,6})\b", sentence):
        hits.append(("n", m.group(1)))
    for m in re.finditer(r"\b(OR|HR|RR)\s*=\s*(\d+(?:[.,]\d+)?)\b", sentence, re.IGNORECASE):
        hits.append((m.group(1).upper(), m.group(2).replace(",", ".")))
    return hits


def _number_supported_in_source(kind: str, val_str: str, source_text: str) -> bool:
    """Verifica si una cifra atribuida aparece en el texto fuente (tolerando redondeo menor)."""
    try:
        target = float(val_str)
    except ValueError:
        return True
    if kind == "n":
        return bool(re.search(rf"\b{re.escape(val_str)}\b", source_text))
    if kind == "pct":
        for m in re.finditer(r"\b(\d+(?:[.,]\d+)?)\s*%", source_text):
            try:
                cand = float(m.group(1).replace(",", "."))
                if abs(cand - target) <= 0.55:
                    return True
            except ValueError:
                pass
        return False
    # OR / HR / RR
    for m in re.finditer(r"\b(\d+(?:[.,]\d+)?)\b", source_text):
        try:
            cand = float(m.group(1).replace(",", "."))
            if abs(cand - target) <= 0.05:
                return True
        except ValueError:
            pass
    return False


_CITATION_MARKER_RE = re.compile(
    r"(?:\[\s*\d+(?:\s*[-–,]\s*\d+)*\s*\]|"
    r"\([A-ZÁÉÍÓÚÑ][A-Za-zÁÉÍÓÚáéíóúÑñ'-]+(?:\s+et\s+al\.?)?,\s*(?:19|20)\d{2}[a-z]?\)|"
    r"[.,]\s*\d{1,3}(?:\s*[-–,]\s*\d{1,3})*(?=\s|$))"
)

_EMPIRICAL_CLAIM_RE = re.compile(
    r"\b(?:prevalence\s+of|incidence\s+of|mortality\s+rate|accounts?\s+for\s+\d|affects?\s+\d|"
    r"studies\s+have\s+shown|meta-?analyses?\s+have\s+shown|clinical\s+trials?\s+demonstrated|"
    r"la\s+prevalencia\s+de|la\s+mortalidad\s+es\s+de|estudios\s+previos\s+han\s+demostrado|"
    r"representa\s+el\s+\d+(?:[.,]\d+)?\s*%)\b",
    re.IGNORECASE,
)

_CAUSAL_SPIN_RE = re.compile(
    r"\b(?:proves?\s+that|causes?\s+(?:a\s+)?(?:direct|significant)|directly\s+causes?|"
    r"demonstrates?\s+causal(?:ity|ly)|establishes?\s+causality|"
    r"demuestra\s+causalidad|comprueba\s+que\s+causa|provoca\s+directamente)\b",
    re.IGNORECASE,
)

_SECONDARY_CITATION_RE = re.compile(
    r"\b(?:cited\s+in|as\s+cited\s+by|quoted\s+in|citado\s+en|citado\s+por|seg[uú]n\s+se\s+cita\s+en)\b",
    re.IGNORECASE,
)

_NON_SCIENTIFIC_PRESS_RE = re.compile(
    r"\b(?:wikipedia\.org|blogspot\.|wordpress\.com|medium\.com|forbes\.com|bbc\.com/news|"
    r"nytimes\.com|cnn\.com|elmundo\.es|infobae\.com|youtube\.com)\b",
    re.IGNORECASE,
)

_INSILICO_METHODS_RE = re.compile(
    r"\b(?:in\s+silico|molecular\s+docking|docking\s+molecular|monte\s+carlo\s+simulation|"
    r"computational\s+simulation|simulaci[oó]n\s+computacional|synthetic\s+data(?:set)?|"
    r"datos?\s+sint[eé]ticos?|virtual\s+screening|molecular\s+dynamics\s+simulation)\b",
    re.IGNORECASE,
)

_WETLAB_OR_CLINICAL_METHODS_RE = re.compile(
    r"\b(?:enrolled\s+\d+\s+patients|recruited\s+patients|reclutamiento\s+de\s+pacientes|"
    r"informed\s+consent|consentimiento\s+informado|western\s+blot|cell\s+culture|cultivo\s+celular|"
    r"mice\s+were|rats\s+were|ratones\s+fueron|hospitalized\s+patients|biopsy|biopsia)\b",
    re.IGNORECASE,
)

_REAL_EXPERIMENTAL_CLAIM_RE = re.compile(
    r"\b(?:randomized\s+clinical\s+trial|ensayo\s+cl[ií]nico\s+aleatorizado|in\s+vivo\s+validation|"
    r"validaci[oó]n\s+in\s+vivo|wet-?lab\s+validation|clinical\s+efficacy\s+in\s+patients|"
    r"eficacia\s+cl[ií]nica\s+en\s+pacientes|demonstrated\s+in\s+vivo|confirmed\s+in\s+patients)\b",
    re.IGNORECASE,
)


def _find_citing_sentences_for_ref(sentences: list[str], ref: ParsedReference) -> list[str]:
    idx_pat = re.compile(rf"\[\s*(?:\d+\s*,\s*)*{ref.index}(?:\s*,\s*\d+)*\s*\]")
    ay_pat = (
        re.compile(
            rf"\b{re.escape(ref.first_author_surname)}\b[^.;\n]{{0,35}}\b{ref.year}\b",
            re.IGNORECASE,
        )
        if ref.first_author_surname and ref.year
        else None
    )
    matched: list[str] = []
    for sent in sentences:
        norm_s = strip_diacritics(sent)
        if idx_pat.search(sent) or (ay_pat is not None and ay_pat.search(norm_s)):
            matched.append(sent)
    return matched


def run_claims_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    anonymized_sections: dict[str, str],
    design: str,
    config: dict[str, Any],
    verify_citations_fulltext: bool,
    enable_heuristics: bool,
    oa_scraper: EthicalOAScraper | None = None,
    prefetched_sources: dict[str, FetchedSource] | None = None,
    profile: str = "desktop-full",
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta CLM-01, CLM-02a, CLM-02b (BM25), CLM-03, CLM-04, CLM-05 y CLM-06a/b."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    if pkg.is_scanned_pdf:
        for rid in ("CLM-01", "CLM-02a", "CLM-02b", "CLM-03", "CLM-04", "CLM-05", "CLM-06a", "CLM-06b"):
            not_verified.append(RuleNotVerified(rid, "PDF_SIN_CAPA_TEXTO_OCR_REQUERIDO", "Sin capa de texto extraíble."))
        return findings, executed, passed, not_applicable, not_verified

    clm_cfg = config.get("thresholds", {}).get("clm_02", {})
    min_quote_words = int(clm_cfg.get("min_quote_words", 6))
    bm25_top_k = int(clm_cfg.get("bm25_top_k", 2))
    bm25_min_overlap = float(clm_cfg.get("bm25_min_lexical_overlap", 0.15))

    body_text = "\n".join(v for k, v in anonymized_sections.items() if k != "references")
    refs = parse_references(anonymized_sections.get("references", ""), self_dois=pkg.self_dois)

    # --- CLM-01: Afirmaciones empíricas sin cita (EXPERIMENTAL, ADVERTENCIA) ---
    executed.append("CLM-01")
    intro_disc = "\n".join(
        anonymized_sections.get(sec, "") for sec in ("introduction", "discussion") if anonymized_sections.get(sec)
    )
    clm01_hits: list[str] = []
    if intro_disc.strip() and design != "Guia_clinica_consenso":
        sents = _split_sentences(intro_disc)
        for idx, sent in enumerate(sents):
            if _EMPIRICAL_CLAIM_RE.search(sent):
                window = sent + (" " + sents[idx + 1] if idx + 1 < len(sents) else "")
                if not _CITATION_MARKER_RE.search(window):
                    clm01_hits.append(sent)
    if clm01_hits:
        sample = clm01_hits[0][:180]
        findings.append(
            make_finding(
                rule_id="CLM-01",
                family=FamilyCode.CLM.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.EXPERIMENTAL.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=f"{pkg.manuscript_name} (Introducción/Discusión)",
                evidence=(
                    f"Se detectaron {len(clm01_hits)} afirmación(es) empírica(s) con cifras/prevalencias sin cita asociada; "
                    f"ejemplo: '{sample}'."
                ),
                normalized_target=f"{pkg.manuscript_name}:clm01",
                evidence_fingerprint=sample[:80],
                human_review_required=True,
            )
        )
    else:
        passed.append("CLM-01")

    # --- CLM-02a y CLM-02b: Verificación cita-fuente en texto completo OA (HTML/XML/PDF) ---
    if profile == "pwa-core":
        not_verified.append(
            RuleNotVerified(
                "CLM-02a",
                "PWA_CORE_NO_SOPORTADO_USAR_DESKTOP",
                "Verificación cita–fuente OA (--verify-citations-fulltext) no está soportada en navegador (PWA-Core/WASM por restricciones CORS); use el ejecutable Desktop-Full.",
            )
        )
        not_verified.append(
            RuleNotVerified(
                "CLM-02b",
                "PWA_CORE_NO_SOPORTADO_USAR_DESKTOP",
                "Verificación BM25 de parafraseos OA (--verify-citations-fulltext) no está soportada en navegador (PWA-Core/WASM); use el ejecutable Desktop-Full.",
            )
        )
    elif not verify_citations_fulltext and not prefetched_sources:
        not_verified.append(
            RuleNotVerified(
                "CLM-02a",
                "FLAG_VERIFY_CITATIONS_INACTIVO",
                "Verificación objetiva cita–fuente OA requiere --online --verify-citations-fulltext.",
            )
        )
        not_verified.append(
            RuleNotVerified(
                "CLM-02b",
                "HEURISTICAS_DESACTIVADAS",
                "Verificación BM25 de parafraseos requiere --verify-citations-fulltext y --enable-heuristics.",
            )
        )
    else:
        executed.append("CLM-02a")
        if enable_heuristics:
            executed.append("CLM-02b")
        else:
            not_verified.append(
                RuleNotVerified(
                    "CLM-02b",
                    "HEURISTICAS_DESACTIVADAS",
                    "Activar --enable-heuristics para verificación BM25 lado a lado de parafraseos.",
                )
            )

        body_sentences = _split_sentences(body_text)
        clm02a_issue = False
        clm02b_issue = False
        unverified_oa_count = 0

        for ref in refs:
            if not ref.doi:
                continue
            citing_sents = _find_citing_sentences_for_ref(body_sentences, ref)
            if not citing_sents:
                continue

            source: FetchedSource | None = None
            if prefetched_sources is not None:
                source = prefetched_sources.get(ref.doi.lower())
            elif oa_scraper is not None:
                source = oa_scraper.fetch_by_doi(ref.doi)

            if source is None or (not source.text and not source.abstract):
                unverified_oa_count += 1
                continue

            if not source.is_fulltext:
                not_verified.append(
                    RuleNotVerified(
                        "CLM-02a-oa",
                        source.access_status,
                        f"Referencia #{ref.index} (DOI {ref.doi}): sin texto completo OA legal ({source.access_status}); contraste acotado a abstract abierto.",
                    )
                )

            source_corpus = source.text if source.is_fulltext else source.abstract
            source_passages = _split_source_passages(source_corpus)
            norm_source_corpus = _normalize_quote_for_match(source_corpus)
            source_ref_label = f"DOI: {ref.doi}" + (f" | URL OA: {source.source_url}" if source.source_url else " (solo abstract)")

            for sent in citing_sents:
                top_passages = bm25_rank_passages(sent, source_passages, top_k=bm25_top_k)
                closest_passage = top_passages[0][2] if top_passages else source_corpus[:240]

                # 1. CLM-02a (a): Citas textuales entrecomilladas (>= 6 palabras)
                quotes = re.findall(r'["“]([^"”]{20,500})["”]', sent)
                for q_raw in quotes:
                    q_words = re.findall(r"[A-Za-zÁÉÍÓÚáéíóúÑñ0-9]+", q_raw)
                    if len(q_words) < min_quote_words:
                        continue
                    q_norm = _normalize_quote_for_match(q_raw)
                    if q_norm not in norm_source_corpus:
                        if source.is_fulltext:
                            clm02a_issue = True
                            findings.append(
                                make_finding(
                                    rule_id="CLM-02a",
                                    family=FamilyCode.CLM.value,
                                    layer="Capas 1 y 4",
                                    certainty=Certainty.DET.value,
                                    maturity=Maturity.STABLE.value,
                                    severity=Severity.CRITICO.value,
                                    pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                    location=f"{pkg.manuscript_name} -> Ref #{ref.index} ({ref.doi})",
                                    evidence=(
                                        f"Cita literal entrecomillada inexistente en texto completo OA | "
                                        f"Afirmación del manuscrito: \"{q_raw[:180]}\" || "
                                        f"Pasaje más cercano en la fuente citada ({source_ref_label}): \"{closest_passage[:200]}\"."
                                    ),
                                    normalized_target=f"clm02a:quote:{ref.doi}",
                                    evidence_fingerprint=q_norm[:80],
                                )
                            )
                        else:
                            not_verified.append(
                                RuleNotVerified(
                                    "CLM-02a-oa",
                                    "FUENTE_BAJO_PAYWALL_SOLO_ABSTRACT",
                                    f"Cita textual atribuida a {ref.doi} no aparece en el abstract; requiere texto completo OA.",
                                )
                            )

                # 2. CLM-02a (b): Cifras/estadísticos atribuidos a la cita (solo contra texto completo OA)
                if source.is_fulltext:
                    for kind, val_str in _extract_attributed_numbers(sent):
                        if not _number_supported_in_source(kind, val_str, source_corpus):
                            clm02a_issue = True
                            findings.append(
                                make_finding(
                                    rule_id="CLM-02a",
                                    family=FamilyCode.CLM.value,
                                    layer="Capas 1 y 4",
                                    certainty=Certainty.DET.value,
                                    maturity=Maturity.STABLE.value,
                                    severity=Severity.CRITICO.value,
                                    pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                                    location=f"{pkg.manuscript_name} -> Ref #{ref.index} ({ref.doi})",
                                    evidence=(
                                        f"Cifra atribuida ({kind}={val_str}) ausente en el texto completo OA de la fuente citada | "
                                        f"Afirmación del manuscrito: \"{sent[:180]}\" || "
                                        f"Pasaje más cercano en la fuente citada ({source_ref_label}): \"{closest_passage[:200]}\"."
                                    ),
                                    normalized_target=f"clm02a:num:{ref.doi}:{kind}:{val_str}",
                                    evidence_fingerprint=f"{kind}={val_str}|{ref.doi}",
                                )
                            )

                # 3. CLM-02a (c): Modelo experimental (in vitro/murino citado como ensayo clínico en pacientes)
                claims_clinical = bool(
                    re.search(r"\b(?:clinical\s+trial|in\s+patients|ensayo\s+cl[ií]nico|en\s+pacientes)\b", sent, re.IGNORECASE)
                )
                source_only_preclinical = bool(
                    re.search(r"\b(?:in\s+vitro|cell\s+line|murine|mice|rats|ratones|ratas)\b", source.title + " " + source_corpus[:2000], re.IGNORECASE)
                ) and not bool(
                    re.search(r"\b(?:clinical\s+trial|patients\s+were\s+enrolled|pacientes\s+reclutados)\b", source.title + " " + source_corpus[:2000], re.IGNORECASE)
                )
                if claims_clinical and source_only_preclinical:
                    clm02a_issue = True
                    findings.append(
                        make_finding(
                            rule_id="CLM-02a",
                            family=FamilyCode.CLM.value,
                            layer="Capas 1 y 4",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                            location=f"{pkg.manuscript_name} -> Ref #{ref.index} ({ref.doi})",
                            evidence=(
                                f"Discrepancia de modelo experimental (fuente preclínica/in vitro citada como evidencia clínica en pacientes) | "
                                f"Afirmación del manuscrito: \"{sent[:180]}\" || "
                                f"Fuente citada ({source_ref_label}): \"{source.title[:160]}\"."
                            ),
                            normalized_target=f"clm02a:model:{ref.doi}",
                            evidence_fingerprint=f"model_mismatch:{ref.doi}",
                        )
                    )

                # 4. CLM-02b (HEUR, EXPERIMENTAL): Parafraseo vía BM25 lado a lado
                if enable_heuristics and top_passages:
                    overlap = _lexical_overlap(sent, closest_passage)
                    inverted = _has_polarity_inversion(sent, closest_passage)
                    if overlap < bm25_min_overlap or inverted:
                        clm02b_issue = True
                        reason_tag = "inversión de polaridad/significancia" if inverted else f"baja superposición léxica ({overlap:.2f} < {bm25_min_overlap})"
                        passages_preview = " / ".join(f'"{p[:160]}"' for _, _, p in top_passages[:bm25_top_k])
                        findings.append(
                            make_finding(
                                rule_id="CLM-02b",
                                family=FamilyCode.CLM.value,
                                layer="Capas 1 y 4",
                                certainty=Certainty.HEUR.value,
                                maturity=Maturity.EXPERIMENTAL.value,
                                severity=Severity.ADVERTENCIA.value,
                                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                                location=f"{pkg.manuscript_name} -> Ref #{ref.index} ({ref.doi})",
                                evidence=(
                                    f"Posible parafraseo infiel ({reason_tag}) | "
                                    f"Afirmación del manuscrito: \"{sent[:180]}\" || "
                                    f"Pasajes más cercanos BM25 ({source_ref_label}): {passages_preview}."
                                ),
                                normalized_target=f"clm02b:bm25:{ref.doi}:{sent[:40]}",
                                evidence_fingerprint=f"{reason_tag}|{ref.doi}",
                                human_review_required=True,
                            )
                        )

        if unverified_oa_count > 0:
            not_verified.append(
                RuleNotVerified(
                    "CLM-02a-oa",
                    "NO_OA_DISPONIBLE",
                    f"{unverified_oa_count} referencia(s) citadas con DOI no tenían fuente OA recuperable.",
                )
            )
        if not clm02a_issue:
            passed.append("CLM-02a")
        if enable_heuristics and not clm02b_issue:
            passed.append("CLM-02b")

    # --- CLM-03: Spin y saltos causales en diseños transversales/correlacionales/narrativos ---
    executed.append("CLM-03")
    is_non_causal_design = design in ("Revision_narrativa", "Observacional") and bool(
        design == "Revision_narrativa"
        or re.search(r"\b(?:cross-?sectional|transversal|correlational|correlacional)\b", body_text, re.IGNORECASE)
    )
    clm03_match = _CAUSAL_SPIN_RE.search(body_text) if is_non_causal_design else None
    if clm03_match:
        snippet = body_text[max(0, clm03_match.start() - 50) : min(len(body_text), clm03_match.end() + 80)].strip()
        findings.append(
            make_finding(
                rule_id="CLM-03",
                family=FamilyCode.CLM.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.EXPERIMENTAL.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                location=pkg.manuscript_name,
                evidence=f"Lenguaje causal fuerte ('{clm03_match.group(0)}') en diseño no experimental ({design}): '{snippet}'.",
                normalized_target=f"{pkg.manuscript_name}:clm03_spin",
                evidence_fingerprint=clm03_match.group(0),
                human_review_required=True,
            )
        )
    else:
        passed.append("CLM-03")

    # --- CLM-04: Estándar SANRA (OBL solo para Revisión narrativa, N/A para el resto) ---
    app_clm04 = is_rule_applicable(design, "CLM-04", config)
    if app_clm04 == "NA":
        not_applicable.append("CLM-04")
    else:
        executed.append("CLM-04")
        has_search = bool(re.search(r"\b(?:literature\s+search|PubMed|MEDLINE|Scopus|b[uú]squeda\s+bibliogr[aá]fica|search\s+terms)\b", body_text, re.IGNORECASE))
        has_range = bool(re.search(r"\b(?:between\s+(?:19|20)\d{2}|from\s+(?:19|20)\d{2}|entre\s+(?:19|20)\d{2}|(?:19|20)\d{2}\s*(?:to|and|a|hasta|-|–)\s*(?:19|20)\d{2})\b", body_text, re.IGNORECASE))
        has_limits = bool(re.search(r"\b(?:limitations?|contradictory|conflicting|limitaciones?|evidencia\s+contradictoria|discordantes)\b", body_text, re.IGNORECASE))
        missing_sanra = []
        if not has_search:
            missing_sanra.append("estrategia de búsqueda/bases de datos")
        if not has_range:
            missing_sanra.append("rango temporal de búsqueda")
        if not has_limits:
            missing_sanra.append("discusión de limitaciones o evidencia contradictoria")
        if missing_sanra:
            findings.append(
                make_finding(
                    rule_id="CLM-04",
                    family=FamilyCode.CLM.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=f"Revisión narrativa incompleta respecto al estándar SANRA; ausente: {', '.join(missing_sanra)}.",
                    normalized_target=f"{pkg.manuscript_name}:sanra_missing",
                    evidence_fingerprint=",".join(missing_sanra),
                )
            )
        else:
            passed.append("CLM-04")

    # --- CLM-05: Citación secundaria ("citado en") y prensa no científica / Wikipedia ---
    executed.append("CLM-05")
    clm05_issue = False
    sec_m = _SECONDARY_CITATION_RE.search(body_text)
    if sec_m:
        clm05_issue = True
        ctx = body_text[max(0, sec_m.start() - 40) : min(len(body_text), sec_m.end() + 60)].strip()
        findings.append(
            make_finding(
                rule_id="CLM-05",
                family=FamilyCode.CLM.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                location=pkg.manuscript_name,
                evidence=f"Citación secundaria detectada ('{sec_m.group(0)}'): '{ctx}'.",
                normalized_target=f"{pkg.manuscript_name}:secondary_citation",
                evidence_fingerprint=sec_m.group(0),
            )
        )
    refs_raw = anonymized_sections.get("references", "")
    press_m = _NON_SCIENTIFIC_PRESS_RE.search(refs_raw)
    if press_m:
        clm05_issue = True
        findings.append(
            make_finding(
                rule_id="CLM-05",
                family=FamilyCode.CLM.value,
                layer="Capas 1 y 3",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.ADVERTENCIA.value,
                pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                location=f"{pkg.manuscript_name} (Referencias)",
                evidence=f"Referencia a fuente no científica/prensa/wiki detectada en bibliografía: '{press_m.group(0)}'.",
                normalized_target=f"{pkg.manuscript_name}:non_scientific_ref",
                evidence_fingerprint=press_m.group(0),
            )
        )
    if not clm05_issue:
        passed.append("CLM-05")

    # --- CLM-06a (DET, STABLE) y CLM-06b (HEUR, EXPERIMENTAL): Discrepancia in silico vs. experimental real ---
    executed.append("CLM-06a")
    methods_txt = anonymized_sections.get("methods", "")
    claims_txt = "\n".join(
        anonymized_sections.get(s, "") for s in ("header", "abstract", "conclusions") if anonymized_sections.get(s)
    )
    insilico_m = _INSILICO_METHODS_RE.search(methods_txt)
    has_wetlab_in_methods = bool(_WETLAB_OR_CLINICAL_METHODS_RE.search(methods_txt))
    real_exp_claim_m = _REAL_EXPERIMENTAL_CLAIM_RE.search(claims_txt)
    claims_declare_sim = bool(_INSILICO_METHODS_RE.search(claims_txt))

    if insilico_m and not has_wetlab_in_methods and real_exp_claim_m and not claims_declare_sim:
        findings.append(
            make_finding(
                rule_id="CLM-06a",
                family=FamilyCode.CLM.value,
                layer="Capa 1",
                certainty=Certainty.DET.value,
                maturity=Maturity.STABLE.value,
                severity=Severity.CRITICO.value,
                pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                location=pkg.manuscript_name,
                evidence=(
                    f"Discrepancia in silico vs. experimental real: Métodos describe exclusivamente '{insilico_m.group(0)}' "
                    f"sin evidencia experimental/clínica, pero Título/Resumen/Conclusiones afirman '{real_exp_claim_m.group(0)}' sin declarar simulación."
                ),
                normalized_target=f"{pkg.manuscript_name}:clm06a_insilico",
                evidence_fingerprint=f"{insilico_m.group(0)}->{real_exp_claim_m.group(0)}",
            )
        )
    else:
        passed.append("CLM-06a")

    if enable_heuristics:
        executed.append("CLM-06b")
        soft_clinical_claim = re.search(
            r"\b(?:recommended\s+for\s+clinical\s+use|improves?\s+patient\s+survival|mejora\s+la\s+sobrevida\s+cl[ií]nica)\b",
            claims_txt,
            re.IGNORECASE,
        )
        if insilico_m and not has_wetlab_in_methods and soft_clinical_claim and not claims_declare_sim:
            findings.append(
                make_finding(
                    rule_id="CLM-06b",
                    family=FamilyCode.CLM.value,
                    layer="Capa 1",
                    certainty=Certainty.HEUR.value,
                    maturity=Maturity.EXPERIMENTAL.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                    location=pkg.manuscript_name,
                    evidence=(
                        f"Posible extrapolación clínica no calificada desde métodos computacionales ('{insilico_m.group(0)}') "
                        f"hacia afirmación '{soft_clinical_claim.group(0)}'."
                    ),
                    normalized_target=f"{pkg.manuscript_name}:clm06b_soft",
                    evidence_fingerprint=soft_clinical_claim.group(0),
                    human_review_required=True,
                )
            )
        else:
            passed.append("CLM-06b")
    else:
        not_verified.append(
            RuleNotVerified("CLM-06b", "HEURISTICAS_DESACTIVADAS", "Activar --enable-heuristics para detección heurística in silico.")
        )

    return findings, executed, passed, not_applicable, not_verified
