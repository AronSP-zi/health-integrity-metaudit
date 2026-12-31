"""Familia 2 — Forense de imágenes y figuras (IMG-01..07) con dHash/pHash, OpenCV ORB/RANSAC (seed=0) y EXIF/XMP."""

from __future__ import annotations

import io
import math
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image
from scipy.fft import dctn

from health_audit.checks.governance import is_rule_applicable
from health_audit.ingest.loader import LoadedPackage
from health_audit.ingest.security import SecurityError, parse_xml_safe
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

SUPPORTED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}


@dataclass
class ExtractedImage:
    name: str
    origin: str  # "standalone" | "pdf_embedded" | "docx_embedded"
    raw_bytes: bytes
    width: int
    height: int
    dpi: tuple[float, float] | None
    gray: np.ndarray
    rgb: np.ndarray
    is_photo_or_gel: bool
    dhash: int
    phash: int
    page: int | None = None


def compute_dhash(gray_arr: np.ndarray) -> int:
    """Hash perceptual por diferencias horizontales (64 bits, 100 % determinístico)."""
    pil_img = Image.fromarray(gray_arr).resize((9, 8), Image.Resampling.LANCZOS)
    arr = np.asarray(pil_img, dtype=np.int16)
    diff = arr[:, 1:] > arr[:, :-1]
    bits = 0
    for val in diff.ravel():
        bits = (bits << 1) | int(bool(val))
    return bits


def compute_phash(gray_arr: np.ndarray) -> int:
    """Hash perceptual DCT 2D (64 bits, 100 % determinístico)."""
    pil_img = Image.fromarray(gray_arr).resize((32, 32), Image.Resampling.LANCZOS)
    arr = np.asarray(pil_img, dtype=np.float64)
    dct_mat = dctn(arr, type=2, norm="ortho")
    low_freq = dct_mat[:8, :8].ravel()
    # Excluir componente DC (índice 0) para invariancia ante brillo global
    ac = low_freq[1:]
    med = float(np.median(ac))
    bits = 0
    for val in low_freq:
        bits = (bits << 1) | (1 if float(val) > med else 0)
    return bits


def hamming_distance(h1: int, h2: int) -> int:
    return (h1 ^ h2).bit_count()


def is_photographic_or_gel_raster(gray_arr: np.ndarray) -> bool:
    """Distingue regiones raster fotográficas/microscopía/geles de gráficos vectoriales/barras/diagramas/logos."""
    if gray_arr.size == 0 or gray_arr.shape[0] < 64 or gray_arr.shape[1] < 64:
        return False
    std_val = float(np.std(gray_arr))
    if std_val < 6.0:
        return False

    # Gráficos científicos (barras, líneas, diagramas, logos) presentan fondo blanco extenso (> 55 %)
    # o grandes regiones planas con gradiente exactamente nulo (dx == 0 y dy == 0) junto a fondo claro.
    white_frac = float(np.mean(gray_arr >= 245))
    if white_frac > 0.55:
        return False

    hist, _ = np.histogram(gray_arr, bins=32, range=(0, 256))
    top_4_bins_frac = float(np.sum(np.sort(hist)[-4:]) / max(gray_arr.size, 1))
    if top_4_bins_frac > 0.94:
        return False
    if white_frac >= 0.25 and top_4_bins_frac > 0.78:
        return False

    dx = np.abs(np.diff(gray_arr.astype(np.int16), axis=1))
    dy = np.abs(np.diff(gray_arr.astype(np.int16), axis=0))
    flat_x = float(np.mean(dx == 0))
    flat_y = float(np.mean(dy == 0))
    if white_frac >= 0.20 and flat_x >= 0.58 and flat_y >= 0.48:
        return False

    return True


def segment_photo_subpanels(
    gray_arr: np.ndarray,
    *,
    min_w: int = 120,
    min_h: int = 100,
    min_area_frac: float = 0.015,
    white_thresh: int = 238,
) -> list[tuple[int, int, int, int]]:
    """Segmenta sub-paneles fotográficos/microscopía/geles en figuras compuestas vía componentes conectados (100 % determinístico).

    Retorna lista ordenada de cajas `(y0, y1, x0, x1)` correspondientes exclusivamente a sub-paneles fotográficos/gel reales,
    excluyendo gráficos de barras/líneas y diagramas adyacentes.
    """
    from scipy import ndimage

    h, w = gray_arr.shape
    if w < 300 or h < 200:
        return []
    labeled, _ = ndimage.label(gray_arr < white_thresh)
    boxes: list[tuple[int, int, int, int]] = []
    min_area = min_area_frac * float(gray_arr.size)

    for sl in ndimage.find_objects(labeled):
        if sl is None:
            continue
        ys, xs = sl
        y0, y1 = int(ys.start), int(ys.stop)
        x0, x1 = int(xs.start), int(xs.stop)
        ph, pw = y1 - y0, x1 - x0
        if pw < min_w or ph < min_h or (pw * ph) < min_area:
            continue
        # Ignorar el lienzo completo si es un único bloque sin márgenes
        if pw >= int(0.95 * w) and ph >= int(0.95 * h):
            continue
        sub = gray_arr[y0:y1, x0:x1]
        if is_photographic_or_gel_raster(sub):
            boxes.append((y0, y1, x0, x1))

    # Eliminar cajas anidadas o fuertemente solapadas (>50 % de intersección sobre la caja menor)
    boxes.sort(key=lambda b: (b[1] - b[0]) * (b[3] - b[2]), reverse=True)
    deduped: list[tuple[int, int, int, int]] = []
    for cand in boxes:
        cy0, cy1, cx0, cx1 = cand
        c_area = float((cy1 - cy0) * (cx1 - cx0))
        nested = False
        for kept in deduped:
            ky0, ky1, kx0, kx1 = kept
            iy = max(0, min(cy1, ky1) - max(cy0, ky0))
            ix = max(0, min(cx1, kx1) - max(cx0, kx0))
            if c_area > 0 and (float(iy * ix) / c_area) >= 0.50:
                nested = True
                break
        if not nested:
            deduped.append(cand)

    deduped.sort()
    return deduped


def build_masked_subpanel_canvas(gray_arr: np.ndarray, boxes: list[tuple[int, int, int, int]]) -> np.ndarray:
    """Construye una vista de la figura compuesta conservando únicamente los sub-paneles fotográficos segmentados."""
    canvas = np.full_like(gray_arr, 255)
    for y0, y1, x0, x1 in boxes:
        canvas[y0:y1, x0:x1] = gray_arr[y0:y1, x0:x1]
    return canvas


def detect_subpanel_duplicates_sift(
    gray: np.ndarray,
    boxes: list[tuple[int, int, int, int]],
    *,
    min_inliers: int = 18,
) -> tuple[bool, int, tuple[int, int]]:
    """IMG-03 determinístico entre sub-paneles segmentados: SIFT + Lowe ratio (0.70) + RANSAC (cv2.setRNGSeed(0)).

    Rescata solapamientos parciales y ligeros cambios de brillo/escala entre paneles de microscopía o blots
    dentro de figuras compuestas que ORB por desplazamiento rígido no alcanza a alinear.
    """
    import cv2

    if len(boxes) < 2:
        return False, 0, (-1, -1)

    sift = cv2.SIFT_create(nfeatures=500)
    bf = cv2.BFMatcher(cv2.NORM_L2)
    descs: list[tuple[Any, Any]] = []
    for y0, y1, x0, x1 in boxes:
        # Recorte interno de 4 px para evitar bordes/marcos de sub-paneles
        crop = gray[y0 + 4 : max(y0 + 5, y1 - 4), x0 + 4 : max(x0 + 5, x1 - 4)]
        if min(crop.shape) < 32:
            descs.append((None, None))
            continue
        kp, des = sift.detectAndCompute(crop, None)
        descs.append((kp, des))

    best_inliers = 0
    best_pair = (-1, -1)
    for i in range(len(boxes)):
        kp1, d1 = descs[i]
        if d1 is None or len(kp1) < min_inliers:
            continue
        for j in range(i + 1, len(boxes)):
            kp2, d2 = descs[j]
            if d2 is None or len(kp2) < min_inliers:
                continue
            raw_m = bf.knnMatch(d1, d2, k=2)
            good = [
                m
                for pair in raw_m
                if len(pair) == 2
                for m, n in (pair,)
                if m.distance < 0.70 * n.distance
            ]
            if len(good) < min_inliers:
                continue
            pts1 = np.float32([kp1[m.queryIdx].pt for m in good]).reshape(-1, 1, 2)
            pts2 = np.float32([kp2[m.trainIdx].pt for m in good]).reshape(-1, 1, 2)
            cv2.setRNGSeed(0)
            H, mask = cv2.findHomography(pts1, pts2, cv2.RANSAC, 4.0)
            if H is None or mask is None:
                continue
            det = abs(float(np.linalg.det(H[:2, :2])))
            if not (0.20 < det < 5.0):
                continue
            inliers = int(np.sum(mask.ravel() > 0))
            if inliers > best_inliers:
                best_inliers = inliers
                best_pair = (i + 1, j + 1)

    return best_inliers >= min_inliers, best_inliers, best_pair


def _decode_image_bytes(
    raw_bytes: bytes,
    *,
    name: str,
    origin: str,
    min_dim: int,
    page: int | None = None,
) -> ExtractedImage | None:
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            w, h = img.size
            if w < min_dim or h < min_dim:
                return None
            dpi_info = img.info.get("dpi")
            dpi: tuple[float, float] | None = None
            if isinstance(dpi_info, (tuple, list)) and len(dpi_info) >= 2:
                try:
                    d0, d1 = float(dpi_info[0]), float(dpi_info[1])
                    if d0 > 1.0 and d1 > 1.0:
                        dpi = (d0, d1)
                except (TypeError, ValueError):
                    dpi = None
            rgb_img = img.convert("RGB")
            gray_img = img.convert("L")
            rgb_arr = np.asarray(rgb_img, dtype=np.uint8)
            gray_arr = np.asarray(gray_img, dtype=np.uint8)
    except Exception:
        return None

    # Descartar banners o bloques de color plano (desviación estándar casi cero)
    if float(np.std(gray_arr)) < 4.0:
        return None

    return ExtractedImage(
        name=name,
        origin=origin,
        raw_bytes=raw_bytes,
        width=w,
        height=h,
        dpi=dpi,
        gray=gray_arr,
        rgb=rgb_arr,
        is_photo_or_gel=is_photographic_or_gel_raster(gray_arr),
        dhash=compute_dhash(gray_arr),
        phash=compute_phash(gray_arr),
        page=page,
    )


def extract_images_from_package(
    pkg: LoadedPackage,
    min_dim: int = 100,
    *,
    prefer_pypdf: bool = False,
) -> list[ExtractedImage]:
    """Extrae imágenes de archivos sueltos, PDF (PyMuPDF o fallback puro Python pypdf) y DOCX (word/media/)."""
    import hashlib

    images: list[ExtractedImage] = []
    root = pkg.input_root if pkg.input_root.is_dir() else pkg.input_root.parent

    # 1. Archivos de imagen independientes en --input
    for fpath in sorted(pkg.all_input_files, key=lambda p: p.as_posix()):
        if fpath.suffix.lower() in SUPPORTED_IMAGE_EXTS:
            rel = fpath.relative_to(root).as_posix()
            decoded = _decode_image_bytes(
                fpath.read_bytes(),
                name=rel,
                origin="standalone",
                min_dim=min_dim,
            )
            if decoded is not None:
                images.append(decoded)

    # 2. Imágenes incrustadas en PDF (deduplicadas por xref o SHA-256)
    if pkg.file_format == "pdf":
        used_pymupdf = False
        if not prefer_pypdf:
            try:
                import pymupdf  # type: ignore[import-not-found]

                doc = pymupdf.open(str(pkg.manuscript_path))
                try:
                    seen_xrefs: set[int] = set()
                    for page_idx in range(len(doc)):
                        page = doc[page_idx]
                        page_num = page_idx + 1
                        for img_idx, img_info in enumerate(page.get_images(full=True), start=1):
                            xref = int(img_info[0])
                            if xref in seen_xrefs:
                                continue
                            seen_xrefs.add(xref)
                            extracted = doc.extract_image(xref)
                            raw = extracted.get("image")
                            if not raw:
                                continue
                            decoded = _decode_image_bytes(
                                raw,
                                name=f"{pkg.manuscript_name}:p{page_num}_img{img_idx}_xref{xref}",
                                origin="pdf_embedded",
                                min_dim=min_dim,
                                page=page_num,
                            )
                            if decoded is not None:
                                images.append(decoded)
                    used_pymupdf = True
                finally:
                    doc.close()
            except Exception:
                used_pymupdf = False

        if not used_pymupdf:
            try:
                from pypdf import PdfReader

                reader = PdfReader(str(pkg.manuscript_path))
                seen_hashes: set[str] = set()
                for page_idx, page in enumerate(reader.pages, start=1):
                    for img_idx, img_file in enumerate(getattr(page, "images", []), start=1):
                        raw = getattr(img_file, "data", b"")
                        if not raw:
                            continue
                        digest = hashlib.sha256(raw).hexdigest()
                        if digest in seen_hashes:
                            continue
                        seen_hashes.add(digest)
                        decoded = _decode_image_bytes(
                            raw,
                            name=f"{pkg.manuscript_name}:p{page_idx}_img{img_idx}_{digest[:8]}",
                            origin="pdf_embedded",
                            min_dim=min_dim,
                            page=page_idx,
                        )
                        if decoded is not None:
                            images.append(decoded)
            except Exception:
                pass

    # 3. Imágenes incrustadas en DOCX (word/media/*)
    elif pkg.file_format == "docx":
        try:
            with zipfile.ZipFile(pkg.manuscript_path, "r") as zf:
                media_names = sorted(
                    n for n in zf.namelist()
                    if n.startswith("word/media/") and Path(n).suffix.lower() in SUPPORTED_IMAGE_EXTS
                )
                for mname in media_names:
                    decoded = _decode_image_bytes(
                        zf.read(mname),
                        name=f"{pkg.manuscript_name}:{Path(mname).name}",
                        origin="docx_embedded",
                        min_dim=min_dim,
                    )
                    if decoded is not None:
                        images.append(decoded)
        except Exception:
            pass

    return images


def _extract_exif_and_xmp(raw_bytes: bytes) -> dict[str, str]:
    """Extrae metadatos EXIF y XMP (con defusedxml anti-XXE) de forma segura."""
    meta: dict[str, str] = {}
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            exif = img.getexif()
            if exif:
                # 305: Software, 306: DateTime, 36867: DateTimeOriginal
                for tag_id, label in ((305, "Software"), (306, "DateTime"), (36867, "DateTimeOriginal")):
                    val = exif.get(tag_id)
                    if val:
                        meta[label] = str(val).strip()
            for k in ("Software", "software", "CreatorTool"):
                if k in img.info and "Software" not in meta:
                    meta["Software"] = str(img.info[k]).strip()
    except Exception:
        pass

    # Buscar paquete XMP embebido (<x:xmpmeta ...>...</x:xmpmeta>) y parsear con defusedxml
    xmp_match = re.search(rb"<x:xmpmeta\b[^>]*>.*?</x:xmpmeta>", raw_bytes, re.DOTALL)
    if xmp_match:
        try:
            xmp_root = parse_xml_safe(xmp_match.group(0))
            for elem in xmp_root.iter():
                local = elem.tag.split("}")[-1]
                if local in ("CreatorTool", "SoftwareAgent") and elem.text and elem.text.strip():
                    meta.setdefault("Software", elem.text.strip())
                elif local in ("CreateDate", "ModifyDate") and elem.text and elem.text.strip():
                    meta.setdefault(local, elem.text.strip())
                for ak, av in elem.attrib.items():
                    ak_local = ak.split("}")[-1]
                    if ak_local in ("CreatorTool", "SoftwareAgent") and av.strip():
                        meta.setdefault("Software", av.strip())
        except SecurityError:
            meta["XMP_BLOCKED"] = "XXE_OR_INVALID_XMP"
    return meta


def _names_suggest_distinct_groups(name_a: str, name_b: str) -> bool:
    group_tokens = ("control", "treated", "treatment", "vehicle", "placebo", "wildtype", "wt", "mutant", "ko", "knockout", "group_a", "group_b", "grupo_a", "grupo_b", "sham")
    la, lb = name_a.lower(), name_b.lower()
    ta = {t for t in group_tokens if t in la}
    tb = {t for t in group_tokens if t in lb}
    return bool(ta and tb and ta != tb)


def detect_transformed_duplicate_orb(
    gray_a: np.ndarray,
    gray_b: np.ndarray,
    *,
    min_inliers: int = 20,
) -> tuple[bool, int, str]:
    """IMG-02 determinístico: ORB + Lowe ratio + RANSAC (cv2.setRNGSeed(0)) en original, flip H y flip V."""
    import cv2

    orb = cv2.ORB_create(nfeatures=1000)
    kp1, des1 = orb.detectAndCompute(gray_a, None)
    if des1 is None or len(kp1) < min_inliers:
        return False, 0, ""

    variants = [
        ("rotación/escala/contraste", gray_b),
        ("espejo horizontal", cv2.flip(gray_b, 1)),
        ("espejo vertical", cv2.flip(gray_b, 0)),
    ]
    bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
    best_inliers = 0
    best_mode = ""

    for mode_label, img_b in variants:
        kp2, des2 = orb.detectAndCompute(img_b, None)
        if des2 is None or len(kp2) < min_inliers:
            continue
        raw_matches = bf.knnMatch(des1, des2, k=2)
        good = []
        for pair in raw_matches:
            if len(pair) == 2:
                m, n = pair
                if m.distance < 0.75 * n.distance:
                    good.append(m)
        if len(good) < min_inliers:
            continue

        pts1 = np.float32([kp1[m.queryIdx].pt for m in good]).reshape(-1, 1, 2)
        pts2 = np.float32([kp2[m.trainIdx].pt for m in good]).reshape(-1, 1, 2)

        cv2.setRNGSeed(0)
        H, mask = cv2.findHomography(pts1, pts2, cv2.RANSAC, 5.0)
        if H is None or mask is None:
            continue
        det = abs(float(np.linalg.det(H[:2, :2])))
        if not (0.05 < det < 20.0):
            continue
        inliers = int(np.sum(mask.ravel() > 0))
        if inliers > best_inliers:
            best_inliers = inliers
            best_mode = mode_label

    return best_inliers >= min_inliers, best_inliers, best_mode


def detect_copy_move_intra_image(
    gray: np.ndarray,
    *,
    min_matches: int = 12,
    min_spatial_dist_px: float = 24.0,
) -> tuple[bool, int, tuple[int, int]]:
    """IMG-03 determinístico: clonado intra-imagen (copy-move) por agrupación de vectores de desplazamiento ORB."""
    import cv2

    cv2.setRNGSeed(0)
    orb = cv2.ORB_create(nfeatures=1500)
    kp, des = orb.detectAndCompute(gray, None)
    if des is None or len(kp) < min_matches * 2:
        return False, 0, (0, 0)

    bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
    knn = bf.knnMatch(des, des, k=4)
    shift_bins: dict[tuple[int, int], list[tuple[int, int]]] = {}

    for group in knn:
        for m in group:
            if m.queryIdx == m.trainIdx or m.queryIdx > m.trainIdx:
                continue
            if m.distance > 32:
                continue
            x1, y1 = kp[m.queryIdx].pt
            x2, y2 = kp[m.trainIdx].pt
            dist = math.hypot(x2 - x1, y2 - y1)
            if dist < min_spatial_dist_px:
                continue
            dx = int(round((x2 - x1) / 8.0)) * 8
            dy = int(round((y2 - y1) / 8.0)) * 8
            shift_bins.setdefault((dx, dy), []).append((m.queryIdx, m.trainIdx))

    best_shift = (0, 0)
    best_count = 0
    for shift_vec in sorted(shift_bins.keys()):
        pairs = shift_bins[shift_vec]
        unique_q = len({q for q, _ in pairs})
        if unique_q > best_count:
            best_count = unique_q
            best_shift = shift_vec

    return best_count >= min_matches, best_count, best_shift


def detect_western_blot_splice(
    gray: np.ndarray,
    *,
    zscore_threshold: float = 6.0,
    min_height_fraction: float = 0.60,
) -> tuple[bool, int, float]:
    """IMG-07 determinístico: detecta cortes/empalmes verticales abruptos en geles y Western blots."""
    h, w = gray.shape
    if w < 120 or h < 80:
        return False, -1, 0.0

    arr = gray.astype(np.float64)
    col_grad = np.abs(np.diff(arr, axis=1))  # shape (h, w-1)
    col_means = np.mean(col_grad, axis=0)

    margin = max(10, int(0.10 * w))
    global_med = float(np.median(col_grad))
    global_mad = max(float(np.median(np.abs(col_grad - global_med))), 0.25)

    best_x = -1
    best_z = 0.0
    for x in range(margin, (w - 1) - margin):
        # Ignorar divisores limpios entre paneles de figuras clínicas (bordes puros blancos >=245 o negros <=8)
        if (
            float(np.mean(arr[:, x] <= 8.0)) >= 0.35
            or float(np.mean(arr[:, x + 1] <= 8.0)) >= 0.35
            or float(np.mean(arr[:, x] >= 245.0)) >= 0.35
            or float(np.mean(arr[:, x + 1] >= 245.0)) >= 0.35
        ):
            continue
        lo = max(0, x - 12)
        hi = min(w - 1, x + 13)
        neighbors = np.concatenate([col_means[lo:x], col_means[x + 1 : hi]])
        if neighbors.size < 6:
            continue
        loc_med = float(np.median(neighbors))
        # Piso mínimo de MAD=0.25 para evitar z-scores infinitos en gráficos/bordes sin ruido de fondo
        loc_mad = max(float(np.median(np.abs(neighbors - loc_med))), 0.25)
        robust_z = (float(col_means[x]) - loc_med) / (1.4826 * loc_mad)
        if robust_z > zscore_threshold:
            # Verificar que la discontinuidad recorre al menos min_height_fraction de la altura del gel
            active_rows_frac = float(np.mean(col_grad[:, x] > (global_med + 2.5 * 1.4826 * global_mad)))
            if active_rows_frac >= min_height_fraction and robust_z > best_z:
                best_z = robust_z
                best_x = x

    return best_x >= 0, best_x, best_z


def run_image_checks(
    *,
    pkg: LoadedPackage,
    anonymized_text: str,
    design: str,
    config: dict[str, Any],
    profile: str = "desktop-full",
    prefer_pypdf: bool = False,
) -> tuple[list[Finding], list[str], list[str], list[str], list[RuleNotVerified]]:
    """Ejecuta IMG-01..07 sobre imágenes independientes e incrustadas en PDF/DOCX."""
    findings: list[Finding] = []
    executed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    not_verified: list[RuleNotVerified] = []

    app_img = is_rule_applicable(design, "IMG", config)
    img_cfg = config.get("thresholds", {}).get("img", {})
    max_hamming = int(img_cfg.get("hash_max_hamming", 4))
    min_inliers = int(img_cfg.get("orb_min_ransac_inliers", 20))
    cm_min_matches = int(img_cfg.get("copy_move_min_matches", 12))
    cm_min_dist = float(img_cfg.get("copy_move_min_spatial_dist_px", 24))
    min_dpi = float(img_cfg.get("min_dpi", 150))
    min_width = int(img_cfg.get("min_width_px", 600))
    min_raster_dim = int(img_cfg.get("min_raster_dim_px", 100))
    splice_z = float(img_cfg.get("splice_zscore_threshold", 6.0))
    splice_hfrac = float(img_cfg.get("splice_min_height_fraction", 0.60))

    images = extract_images_from_package(
        pkg,
        min_dim=min_raster_dim,
        prefer_pypdf=prefer_pypdf or (profile == "pwa-core"),
    )

    if not images:
        if profile == "pwa-core":
            if app_img == "NA":
                not_applicable.extend(["IMG-01", "IMG-04", "IMG-06"])
            else:
                for rid in ("IMG-01", "IMG-04", "IMG-06"):
                    not_verified.append(
                        RuleNotVerified(
                            rid,
                            "SIN_IMAGENES_RASTER",
                            "No se encontraron figuras raster >= 100x100 px para auditoría visual.",
                        )
                    )
            for rid in ("IMG-02", "IMG-03", "IMG-07"):
                not_verified.append(
                    RuleNotVerified(
                        rid,
                        "PWA_CORE_NO_SOPORTADO_USAR_DESKTOP",
                        "Regla forense visual con OpenCV no está soportada en navegador (PWA-Core/WASM); use el ejecutable Desktop-Full.",
                    )
                )
        elif app_img == "NA":
            not_applicable.extend(["IMG-01", "IMG-02", "IMG-03", "IMG-04", "IMG-05", "IMG-06", "IMG-07"])
        else:
            for rid in ("IMG-01", "IMG-02", "IMG-03", "IMG-04", "IMG-06", "IMG-07"):
                not_verified.append(
                    RuleNotVerified(rid, "SIN_IMAGENES_RASTER", "No se encontraron figuras raster >= 100x100 px para auditoría visual.")
                )
        # IMG-05 puede correr sobre pies de figura textuales si existen
        img05_f = _run_img05_caption_n_check(pkg, anonymized_text)
        executed.append("IMG-05")
        if img05_f:
            findings.extend(img05_f)
        else:
            passed.append("IMG-05")
        return findings, executed, passed, not_applicable, not_verified

    has_cv2 = False if profile == "pwa-core" else True
    if has_cv2:
        try:
            import cv2  # noqa: F401
        except ImportError:
            has_cv2 = False

    # --- IMG-01: Duplicado exacto/casi exacto (dHash / pHash <= 4 bits) ---
    executed.append("IMG-01")
    img01_hit = False
    exact_dup_pairs: set[tuple[int, int]] = set()
    for i in range(len(images)):
        for j in range(i + 1, len(images)):
            dh = hamming_distance(images[i].dhash, images[j].dhash)
            ph = hamming_distance(images[i].phash, images[j].phash)
            if dh <= max_hamming or ph <= max_hamming:
                # Si ambas son PDF embedded sin ser fotográficas (ej. mismo ícono de tabla), omitir
                if (
                    images[i].origin == "pdf_embedded"
                    and images[j].origin == "pdf_embedded"
                    and not (images[i].is_photo_or_gel or images[j].is_photo_or_gel)
                ):
                    continue
                img01_hit = True
                exact_dup_pairs.add((i, j))
                distinct_grp = _names_suggest_distinct_groups(images[i].name, images[j].name)
                findings.append(
                    make_finding(
                        rule_id="IMG-01",
                        family=FamilyCode.IMG.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.CRITICO.value,
                        pattern_class=(
                            PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value
                            if distinct_grp
                            else PatternClass.PROBABLE_ERROR_HONESTO.value
                        ),
                        location=f"{images[i].name} vs. {images[j].name}",
                        evidence=(
                            f"Duplicado visual detectado por hashing perceptual: "
                            f"dHash Hamming={dh} bits, pHash Hamming={ph} bits (umbral <= {max_hamming})."
                        ),
                        normalized_target=f"img01:{images[i].name}:{images[j].name}",
                        evidence_fingerprint=f"dh={dh}:ph={ph}",
                    )
                )
    if not img01_hit:
        passed.append("IMG-01")

    # --- IMG-02, IMG-03, IMG-07 (OpenCV, restringido a rasters fotográficos/microscopía/geles) ---
    if not has_cv2:
        reason_code = (
            "PWA_CORE_NO_SOPORTADO_USAR_DESKTOP"
            if profile == "pwa-core"
            else "OPENCV_NO_DISPONIBLE_USAR_DESKTOP"
        )
        for rid in ("IMG-02", "IMG-03", "IMG-07"):
            not_verified.append(
                RuleNotVerified(
                    rid,
                    reason_code,
                    "Regla forense visual con OpenCV no está soportada en navegador (PWA-Core/WASM); use el ejecutable Desktop-Full.",
                )
            )
    else:
        photo_indices = [idx for idx, im in enumerate(images) if im.is_photo_or_gel]

        # IMG-02: Duplicado transformado (ORB + RANSAC con cv2.setRNGSeed(0))
        executed.append("IMG-02")
        img02_hit = False
        for pi_idx in range(len(photo_indices)):
            i = photo_indices[pi_idx]
            for pj_idx in range(pi_idx + 1, len(photo_indices)):
                j = photo_indices[pj_idx]
                if (i, j) in exact_dup_pairs:
                    continue
                is_dup, inliers, mode_lbl = detect_transformed_duplicate_orb(
                    images[i].gray, images[j].gray, min_inliers=min_inliers
                )
                if is_dup:
                    img02_hit = True
                    findings.append(
                        make_finding(
                            rule_id="IMG-02",
                            family=FamilyCode.IMG.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.STABLE.value,
                            severity=Severity.CRITICO.value,
                            pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                            location=f"{images[i].name} vs. {images[j].name}",
                            evidence=(
                                f"Duplicado transformado ({mode_lbl}) detectado con OpenCV ORB+RANSAC (seed=0): "
                                f"{inliers} inliers geométricos (umbral >= {min_inliers})."
                            ),
                            normalized_target=f"img02:{images[i].name}:{images[j].name}",
                            evidence_fingerprint=f"inliers={inliers}:{mode_lbl}",
                        )
                    )
        if not img02_hit:
            passed.append("IMG-02")

        # IMG-03: Clonado intra-imagen (copy-move, EXPERIMENTAL)
        # En figuras fotográficas/gel completas usa ORB por desplazamiento coherente; en figuras compuestas
        # (>=2 sub-paneles fotográficos segmentados) usa SIFT+RANSAC entre sub-paneles (cv2.setRNGSeed(0))
        executed.append("IMG-03")
        img03_hit = False
        for idx, im in enumerate(images):
            if im.is_photo_or_gel:
                has_cm, cm_count, shift_vec = detect_copy_move_intra_image(
                    im.gray, min_matches=cm_min_matches, min_spatial_dist_px=cm_min_dist
                )
                if has_cm:
                    img03_hit = True
                    findings.append(
                        make_finding(
                            rule_id="IMG-03",
                            family=FamilyCode.IMG.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.EXPERIMENTAL.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                            location=im.name,
                            evidence=(
                                f"Posible clonado intra-imagen (copy-move): {cm_count} puntos clave ORB coherentes "
                                f"con vector de desplazamiento Δ={shift_vec} px."
                            ),
                            normalized_target=f"img03:{im.name}",
                            evidence_fingerprint=f"cm:{cm_count}:{shift_vec}",
                            human_review_required=True,
                        )
                    )
            else:
                sub_boxes = segment_photo_subpanels(im.gray)
                if len(sub_boxes) < 2:
                    continue
                has_sp, sp_inliers, sp_pair = detect_subpanel_duplicates_sift(
                    im.gray, sub_boxes, min_inliers=18
                )
                if has_sp:
                    img03_hit = True
                    findings.append(
                        make_finding(
                            rule_id="IMG-03",
                            family=FamilyCode.IMG.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.EXPERIMENTAL.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                            location=im.name,
                            evidence=(
                                f"Posible solapamiento/duplicación entre sub-paneles #{sp_pair[0]} y #{sp_pair[1]} "
                                f"(figura compuesta con {len(sub_boxes)} sub-paneles fotográficos segmentados): "
                                f"{sp_inliers} inliers geométricos SIFT+RANSAC (seed=0)."
                            ),
                            normalized_target=f"img03:{im.name}:subpanels:{sp_pair[0]}_{sp_pair[1]}",
                            evidence_fingerprint=f"sift_subpanel:{sp_inliers}:{sp_pair}",
                            human_review_required=True,
                        )
                    )
        if not img03_hit:
            passed.append("IMG-03")

        # IMG-07: Empalmes en Western blots y geles (EXPERIMENTAL)
        executed.append("IMG-07")
        img07_hit = False
        for idx in photo_indices:
            im = images[idx]
            has_splice, splice_x, z_val = detect_western_blot_splice(
                im.gray, zscore_threshold=splice_z, min_height_fraction=splice_hfrac
            )
            if has_splice:
                img07_hit = True
                findings.append(
                    make_finding(
                        rule_id="IMG-07",
                        family=FamilyCode.IMG.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.EXPERIMENTAL.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.COMPATIBLE_CON_MANIPULACION_O_FABRICACION.value,
                        location=f"{im.name} (columna x={splice_x})",
                        evidence=(
                            f"Posible empalme vertical abrupto en gel/blot en x={splice_x} px "
                            f"(discontinuidad robusta z={z_val:.2f} > {splice_z}, cubriendo >= {int(splice_hfrac * 100)} % de la altura)."
                        ),
                        normalized_target=f"img07:{im.name}:x={splice_x}",
                        evidence_fingerprint=f"splice:{splice_x}:{z_val:.1f}",
                        human_review_required=True,
                    )
                )
        if not img07_hit:
            passed.append("IMG-07")

    # --- IMG-04: Integridad visual básica (resolución/DPI en figuras independientes) ---
    executed.append("IMG-04")
    img04_hit = False
    for im in images:
        if im.origin != "standalone":
            continue
        low_dpi = im.dpi is not None and min(im.dpi) < min_dpi
        low_w = im.width < min_width
        if low_dpi or low_w:
            img04_hit = True
            detail_parts = []
            if low_dpi and im.dpi is not None:
                detail_parts.append(f"resolución {min(im.dpi):.0f} DPI (< {min_dpi:.0f} DPI)")
            if low_w:
                detail_parts.append(f"ancho {im.width} px (< {min_width} px)")
            findings.append(
                make_finding(
                    rule_id="IMG-04",
                    family=FamilyCode.IMG.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.ADVERTENCIA.value,
                    pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                    location=im.name,
                    evidence=f"Resolución insuficiente para figura científica: {', '.join(detail_parts)}.",
                    normalized_target=f"img04:{im.name}",
                    evidence_fingerprint=",".join(detail_parts),
                )
            )
    if not img04_hit:
        passed.append("IMG-04")

    # --- IMG-05: Coherencia texto–figura y N del pie vs. cuerpo (EXPERIMENTAL) ---
    executed.append("IMG-05")
    img05_findings = _run_img05_caption_n_check(pkg, anonymized_text)
    if img05_findings:
        findings.extend(img05_findings)
    else:
        passed.append("IMG-05")

    # --- IMG-06: Metadatos EXIF/XMP (v1.6.0: software gráfico es NEUTRO_INFORMATIVO, nunca ALTA_PRIORIDAD) ---
    executed.append("IMG-06")
    img06_warn = False
    edit_sw_re = re.compile(r"(?:photoshop|gimp|illustrator|affinity|coreldraw|imagej|fiji)", re.IGNORECASE)
    for im in images:
        meta = _extract_exif_and_xmp(im.raw_bytes)
        sw = meta.get("Software", "")
        if sw and edit_sw_re.search(sw):
            findings.append(
                make_finding(
                    rule_id="IMG-06",
                    family=FamilyCode.IMG.value,
                    layer="Capa 1",
                    certainty=Certainty.DET.value,
                    maturity=Maturity.STABLE.value,
                    severity=Severity.INFORMATIVO.value,
                    pattern_class=PatternClass.NEUTRO_INFORMATIVO.value,
                    location=im.name,
                    evidence=(
                        f"Metadato EXIF/XMP registra software de edición/maquetación gráfica ('{sw}'). "
                        "Informativo estándar; no implica manipulación por sí solo."
                    ),
                    normalized_target=f"img06:sw:{im.name}",
                    evidence_fingerprint=f"sw:{sw}",
                )
            )
        dt_orig = meta.get("DateTimeOriginal") or meta.get("CreateDate") or ""
        m_yr = re.search(r"\b(19\d{2}|20\d{2})\b", dt_orig)
        if m_yr:
            yr = int(m_yr.group(1))
            if yr > 2027 or yr < 1990:
                img06_warn = True
                findings.append(
                    make_finding(
                        rule_id="IMG-06",
                        family=FamilyCode.IMG.value,
                        layer="Capa 1",
                        certainty=Certainty.DET.value,
                        maturity=Maturity.STABLE.value,
                        severity=Severity.ADVERTENCIA.value,
                        pattern_class=PatternClass.FALLO_METODOLOGICO_O_REPORTE.value,
                        location=im.name,
                        evidence=f"Fecha de captura EXIF/XMP anómala o incompatible ('{dt_orig}').",
                        normalized_target=f"img06:date:{im.name}",
                        evidence_fingerprint=f"date:{dt_orig}",
                    )
                )
    if not img06_warn:
        passed.append("IMG-06")

    return findings, executed, passed, not_applicable, not_verified


def _run_img05_caption_n_check(pkg: LoadedPackage, anonymized_text: str) -> list[Finding]:
    """Compara N explícito en pies de figura ('Figure 1 ... (n = 20)') vs. mención en cuerpo ('Figure 1 ... n = 35')."""
    out: list[Finding] = []
    cap_re = re.compile(
        r"(?:^|\n)\s*(?:Figure|Fig\.|Figura)\s*(\d+)\s*[:.]\s*([^\n]{10,220})",
        re.IGNORECASE,
    )
    captions: dict[str, int] = {}
    for m in cap_re.finditer(anonymized_text):
        fig_num = m.group(1)
        n_m = re.search(r"\b[nN]\s*=\s*(\d{1,5})\b", m.group(2))
        if n_m:
            captions[fig_num] = int(n_m.group(1))

    for fig_num in sorted(captions.keys()):
        cap_n = captions[fig_num]
        body_mentions = re.finditer(
            rf"\((?:Figure|Fig\.|Figura)\s*{re.escape(fig_num)}\b[^)]*\)",
            anonymized_text,
            re.IGNORECASE,
        )
        for bm in body_mentions:
            ctx = anonymized_text[max(0, bm.start() - 80) : min(len(anonymized_text), bm.end() + 40)]
            n_body_m = re.search(r"\b[nN]\s*=\s*(\d{1,5})\b", ctx)
            if n_body_m:
                body_n = int(n_body_m.group(1))
                if body_n != cap_n:
                    out.append(
                        make_finding(
                            rule_id="IMG-05",
                            family=FamilyCode.IMG.value,
                            layer="Capa 1",
                            certainty=Certainty.DET.value,
                            maturity=Maturity.EXPERIMENTAL.value,
                            severity=Severity.ADVERTENCIA.value,
                            pattern_class=PatternClass.PROBABLE_ERROR_HONESTO.value,
                            location=f"{pkg.manuscript_name} (Figura {fig_num})",
                            evidence=f"Posible discrepancia de N entre pie de Figura {fig_num} (n={cap_n}) y mención en el texto (n={body_n}).",
                            normalized_target=f"img05:fig{fig_num}:{cap_n}:{body_n}",
                            evidence_fingerprint=f"fig{fig_num}:{cap_n}!={body_n}",
                            human_review_required=True,
                        )
                    )
                    break
    return out
