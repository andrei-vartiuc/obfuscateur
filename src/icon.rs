//! Icône de l'application dessinée par calcul (aucune image externe).
//! Partagée entre l'app (icône de fenêtre + logo) et build.rs (icône du .exe).

/// Rend l'icône en RGBA (non prémultiplié), `size` x `size`, anticrénelée 4x4.
pub fn render(size: u32) -> Vec<u8> {
    const N: u32 = 4;
    let s = size as f32;
    let mut out = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let (mut r, mut g, mut b, mut a) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            for sy in 0..N {
                for sx in 0..N {
                    let u = (x as f32 + (sx as f32 + 0.5) / N as f32) / s;
                    let v = (y as f32 + (sy as f32 + 0.5) / N as f32) / s;
                    if let Some([cr, cg, cb]) = sample(u, v) {
                        r += cr;
                        g += cg;
                        b += cb;
                        a += 1.0;
                    }
                }
            }
            if a > 0.0 {
                let i = ((y * size + x) * 4) as usize;
                out[i] = (r / a).round() as u8;
                out[i + 1] = (g / a).round() as u8;
                out[i + 2] = (b / a).round() as u8;
                out[i + 3] = (a / (N * N) as f32 * 255.0).round() as u8;
            }
        }
    }
    out
}

const VIOLET: [f32; 3] = [128.0, 90.0, 245.0];
const WHITE: [f32; 3] = [255.0, 255.0, 255.0];
const INK: [f32; 3] = [30.0, 27.0, 75.0];

fn sample(u: f32, v: f32) -> Option<[f32; 3]> {
    if rrect(u, v, 0.5, 0.5, 0.47, 0.47, 0.22) > 0.0 {
        return None;
    }
    // Violet uni.
    let bg = VIOLET;

    let keyhole = circle(u, v, 0.5, 0.6, 0.042).min(rrect(u, v, 0.5, 0.665, 0.018, 0.06, 0.012));
    if keyhole < 0.0 {
        return Some(INK);
    }
    let body = rrect(u, v, 0.5, 0.63, 0.22, 0.17, 0.05);
    let (cx, cy, r, th) = (0.5, 0.43, 0.135, 0.042);
    let shackle = if v <= cy {
        (len(u - cx, v - cy) - r).abs() - th
    } else if v < 0.6 {
        ((u - cx).abs() - r).abs() - th
    } else {
        1.0
    };
    if body < 0.0 || shackle < 0.0 {
        return Some(WHITE);
    }
    Some(bg)
}

fn len(x: f32, y: f32) -> f32 {
    (x * x + y * y).sqrt()
}

fn circle(u: f32, v: f32, cx: f32, cy: f32, r: f32) -> f32 {
    len(u - cx, v - cy) - r
}

/// Distance signée à un rectangle arrondi (centre, demi-tailles, rayon).
fn rrect(u: f32, v: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let qx = (u - cx).abs() - hx + r;
    let qy = (v - cy).abs() - hy + r;
    len(qx.max(0.0), qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

