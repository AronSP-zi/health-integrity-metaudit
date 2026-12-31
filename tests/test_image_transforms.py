"""Pruebas unitarias deterministas para detección IMG-03 de espejo H/V, rotación, zoom, NCC y filtro IF multicanal."""

from __future__ import annotations

import cv2
import numpy as np

from health_audit.checks.images import (
    detect_intra_panel_mirror_sift,
    detect_subpanel_duplicates_sift_detailed,
    segment_photo_subpanels,
)


def _make_deterministic_cell_texture(h: int, w: int, seed_offset: int = 0) -> np.ndarray:
    """Genera una textura determinista tipo microscopía celular rica en puntos clave SIFT (sin aleatoriedad)."""
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float64)
    img = (
        90.0
        + 22.0 * np.sin((xx + seed_offset * 17.0) * 0.09) * np.cos((yy + seed_offset * 11.0) * 0.08)
        + 16.0 * np.sin((xx * 0.19 - yy * 0.15) + seed_offset * 0.7)
    )
    # Colocar "células / núcleos" asimétricos con radios, intensidades y posiciones deterministas (hash congruencial fijo)
    state = (1337 + seed_offset * 7919) & 0xFFFFFFFF
    n_blobs = max(45, (h * w) // 1600)
    for k in range(n_blobs):
        state = (1664525 * state + 1013904223) & 0xFFFFFFFF
        cx = 16 + (state % max(1, w - 32))
        state = (1664525 * state + 1013904223) & 0xFFFFFFFF
        cy = 16 + (state % max(1, h - 32))
        state = (1664525 * state + 1013904223) & 0xFFFFFFFF
        rx = 5.0 + float(state % 11)
        state = (1664525 * state + 1013904223) & 0xFFFFFFFF
        ry = 4.0 + float(state % 10)
        amp = 75.0 if (k % 2 == 0) else -65.0

        y0, y1 = max(0, int(cy - 3 * ry)), min(h, int(cy + 3 * ry) + 1)
        x0, x1 = max(0, int(cx - 3 * rx)), min(w, int(cx + 3 * rx) + 1)
        dy = (yy[y0:y1, x0:x1] - cy) / rx
        dx = (xx[y0:y1, x0:x1] - cx) / ry
        blob = amp * np.exp(-0.5 * (dx * dx + dy * dy))
        img[y0:y1, x0:x1] += blob

    return np.clip(img, 10.0, 235.0).astype(np.uint8)


def _compose_two_panels(panel_a: np.ndarray, panel_b: np.ndarray) -> tuple[np.ndarray, list[tuple[int, int, int, int]]]:
    """Ensambla 2 sub-paneles sobre lienzo blanco y los segmenta determinísticamente."""
    ha, wa = panel_a.shape[:2]
    hb, wb = panel_b.shape[:2]
    H = max(ha, hb) + 120
    W = wa + wb + 180
    if panel_a.ndim == 3:
        canvas = np.full((H, W, 3), 255, dtype=np.uint8)
        canvas[60 : 60 + ha, 50 : 50 + wa] = panel_a
        canvas[60 : 60 + hb, 120 + wa : 120 + wa + wb] = panel_b
        gray = cv2.cvtColor(canvas, cv2.COLOR_RGB2GRAY)
    else:
        canvas = np.full((H, W), 255, dtype=np.uint8)
        canvas[60 : 60 + ha, 50 : 50 + wa] = panel_a
        canvas[60 : 60 + hb, 120 + wa : 120 + wa + wb] = panel_b
        gray = canvas
    boxes = segment_photo_subpanels(gray)
    assert len(boxes) == 2
    return canvas, boxes


def test_img03_detects_horizontal_mirror_deterministically() -> None:
    """Detecta duplicación con espejo horizontal (cv2.flip(A, 1)) con inliers>=25, NCC>=0.72 y 100 % determinismo."""
    panel_a = _make_deterministic_cell_texture(260, 280, seed_offset=1)
    panel_b = cv2.flip(panel_a, 1)
    canvas, boxes = _compose_two_panels(panel_a, panel_b)

    r1 = detect_subpanel_duplicates_sift_detailed(canvas, boxes, min_inliers=25)
    r2 = detect_subpanel_duplicates_sift_detailed(canvas, boxes, min_inliers=25)
    assert r1 == r2
    assert r1.detected is True
    assert r1.flip_mode == "flip_h"
    assert r1.inliers >= 25
    assert r1.ncc >= 0.72
    assert r1.pair == (1, 2)
    assert "espejo_horizontal" in r1.transform_label
    assert "NCC=" in r1.transform_label


def test_img03_detects_vertical_mirror_via_fliph_plus_rot180() -> None:
    """Detecta espejo vertical (cv2.flip(A, 0)) mediante la identidad flip_h + rot_180°."""
    panel_a = _make_deterministic_cell_texture(260, 280, seed_offset=2)
    panel_b = cv2.flip(panel_a, 0)
    canvas, boxes = _compose_two_panels(panel_a, panel_b)

    res = detect_subpanel_duplicates_sift_detailed(canvas, boxes, min_inliers=25)
    assert res.detected is True
    assert res.flip_mode == "flip_h"
    assert abs(res.rotation_deg - 180.0) <= 2.0
    assert res.inliers >= 25
    assert res.ncc >= 0.72
    assert "espejo_vertical" in res.transform_label


def test_img03_detects_rot180_mirror_zoom_and_brightness_shift() -> None:
    """Detecta combinación difícil: giro 180° + espejo horizontal + zoom 1.15x + cambio de brillo/contraste."""
    base = _make_deterministic_cell_texture(320, 340, seed_offset=3)
    # Panel A: recorte central de 260x280
    panel_a = base[30:290, 30:310]

    # Panel B: espejo horizontal + giro 180° + zoom 1.15x + desplazamiento + cambio lineal de brillo/contraste
    flipped = cv2.flip(base, 1)
    rot180 = cv2.rotate(flipped, cv2.ROTATE_180)
    zoomed = cv2.resize(rot180, None, fx=1.15, fy=1.15, interpolation=cv2.INTER_LINEAR)
    zh, zw = zoomed.shape
    cy, cx = zh // 2, zw // 2
    cropped = zoomed[cy - 130 : cy + 130, cx - 140 : cx + 140]
    panel_b = np.clip(cropped.astype(np.float64) * 0.78 + 28.0, 10.0, 235.0).astype(np.uint8)

    canvas, boxes = _compose_two_panels(panel_a, panel_b)
    res = detect_subpanel_duplicates_sift_detailed(canvas, boxes, min_inliers=25)
    assert res.detected is True
    assert res.flip_mode == "flip_h"
    assert res.inliers >= 25
    assert res.ncc >= 0.72
    assert 0.75 <= res.scale <= 1.35
    assert "inliers=" in res.transform_label and "NCC=" in res.transform_label


def test_img03_negative_control_two_distinct_textures() -> None:
    """Control negativo estricto: 2 texturas celulares independientes jamás deben disparar IMG-03."""
    panel_a = _make_deterministic_cell_texture(260, 280, seed_offset=10)
    panel_b = _make_deterministic_cell_texture(260, 280, seed_offset=99)
    canvas, boxes = _compose_two_panels(panel_a, panel_b)

    res = detect_subpanel_duplicates_sift_detailed(canvas, boxes, min_inliers=25)
    assert res.detected is False
    assert res.inliers == 0


def test_img03_intra_panel_mirrored_copy_move_and_clean_control() -> None:
    """Detecta clonado espejado intra-panel en un panel grande y descarta panel limpio sin duplicación."""
    clean_panel = _make_deterministic_cell_texture(320, 460, seed_offset=21)
    clean_res = detect_intra_panel_mirror_sift(clean_panel, min_inliers=25)
    assert clean_res.detected is False

    tampered = clean_panel.copy()
    patch = tampered[40:260, 30:190]
    tampered[50:270, 260:420] = cv2.flip(patch, 1)

    hit = detect_intra_panel_mirror_sift(tampered, min_inliers=25)
    assert hit.detected is True
    assert hit.is_intra_panel is True
    assert hit.flip_mode == "flip_h"
    assert hit.inliers >= 25
    assert hit.ncc >= 0.72


def test_img03_multichannel_immunofluorescence_filter() -> None:
    """Descarta pares DAPI (azul) vs GFP (verde) alineados sin espejo/rotación, pero atrapa si hubo espejo o giro 90°."""
    base = _make_deterministic_cell_texture(260, 280, seed_offset=33)
    # Fondo oscuro tipo fluorescencia + señal intensa con dinámica realista
    signal = np.clip((base.astype(np.float64) - 45.0) * 1.55, 8.0, 250.0).astype(np.uint8)

    dapi_rgb = np.zeros((260, 280, 3), dtype=np.uint8)
    dapi_rgb[..., 2] = signal  # Canal azul DAPI dominante (B >> G, R)
    dapi_rgb[..., 1] = (signal * 0.42).astype(np.uint8)
    dapi_rgb[..., 0] = (signal * 0.08).astype(np.uint8)

    gfp_rgb = np.zeros((260, 280, 3), dtype=np.uint8)
    gfp_rgb[..., 1] = signal  # Canal verde GFP dominante (G >> R, B)
    gfp_rgb[..., 0] = (signal * 0.14).astype(np.uint8)
    gfp_rgb[..., 2] = (signal * 0.10).astype(np.uint8)

    # 1. Sin espejo ni rotación (mismo campo tisular multicanal) -> descartado
    canvas_if, boxes_if = _compose_two_panels(dapi_rgb, gfp_rgb)
    gray_if = cv2.cvtColor(canvas_if, cv2.COLOR_RGB2GRAY)
    res_if = detect_subpanel_duplicates_sift_detailed(gray_if, boxes_if, rgb=canvas_if, min_inliers=25)
    assert res_if.detected is False

    # 2. Mismo par DAPI vs GFP pero con espejo horizontal -> NUNCA descartar
    gfp_flipped = cv2.flip(gfp_rgb, 1)
    canvas_flip, boxes_flip = _compose_two_panels(dapi_rgb, gfp_flipped)
    gray_flip = cv2.cvtColor(canvas_flip, cv2.COLOR_RGB2GRAY)
    res_flip = detect_subpanel_duplicates_sift_detailed(gray_flip, boxes_flip, rgb=canvas_flip, min_inliers=25)
    assert res_flip.detected is True
    assert res_flip.flip_mode == "flip_h"

    # 3. Mismo par DAPI vs GFP pero rotado 90° -> NUNCA descartar
    gfp_rot90 = cv2.rotate(gfp_rgb, cv2.ROTATE_90_CLOCKWISE)
    canvas_rot, boxes_rot = _compose_two_panels(dapi_rgb, gfp_rot90)
    gray_rot = cv2.cvtColor(canvas_rot, cv2.COLOR_RGB2GRAY)
    res_rot = detect_subpanel_duplicates_sift_detailed(gray_rot, boxes_rot, rgb=canvas_rot, min_inliers=25)
    assert res_rot.detected is True
    assert 85.0 <= res_rot.rotation_deg <= 95.0 or 265.0 <= res_rot.rotation_deg <= 275.0
