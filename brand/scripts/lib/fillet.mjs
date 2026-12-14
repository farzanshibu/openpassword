/**
 * Rounds every corner of a paper.js path with a true tangent arc, whatever meets there (line, arc or Bézier).
 * For each corner a circle of radius f tangent to both curves is solved for by Newton iteration on the two
 * offset curves; if the curves are too short for it, the radius shrinks until it fits.
 *
 *   const fillet = makeFillet(paper);
 *   fillet(shape, radius) → new Path / CompoundPath
 */
export function makeFillet(paper) {
  const turn = (A, B) => A.getTangentAtTime(1).getDirectedAngle(B.getTangentAtTime(0));

  function solve(A, B, f, side) {
    const off = (c, s) => {
      s = Math.max(0, Math.min(c.length, s));
      return c.getPointAt(s).add(c.getTangentAt(s).rotate(90 * side).multiply(f));
    };
    const h = 0.01;
    let a = A.length - f;
    let b = f;
    for (let i = 0; i < 40; i++) {
      const F = off(A, a).subtract(off(B, b));
      if (F.length < 1e-4) break;
      const da = off(A, a - h).subtract(off(A, a)).divide(-h);
      const db = off(B, b + h).subtract(off(B, b)).divide(h);
      const det = -da.x * db.y + db.x * da.y; // solve F + da·x − db·y = 0
      a = Math.max(0.01, Math.min(A.length - 0.01, a + (F.x * db.y - db.x * F.y) / det));
      b = Math.max(0.01, Math.min(B.length - 0.01, b + (-da.x * F.y + F.x * da.y) / det));
    }
    return { a, b, c: off(A, a), err: off(A, a).subtract(off(B, b)).length };
  }

  /** the control points of curve C between times t0 and t1 (de Casteljau) */
  function between(C, t0, t1) {
    const lerp = (p, q, t) => p.add(q.subtract(p).multiply(t));
    const split = ([a, b, c, d], t) => {
      const ab = lerp(a, b, t);
      const bc = lerp(b, c, t);
      const cd = lerp(c, d, t);
      const abc = lerp(ab, bc, t);
      const bcd = lerp(bc, cd, t);
      const m = lerp(abc, bcd, t);
      return [[a, ab, abc, m], [m, bcd, cd, d]];
    };
    let pts = [C.point1, C.point1.add(C.handle1), C.point2.add(C.handle2), C.point2];
    if (t1 < 1) pts = split(pts, t1)[0];
    if (t0 > 0) pts = split(pts, t0 / t1)[1];
    return pts;
  }

  function one(path, f) {
    const curves = path.curves.filter((c) => c.length > 0.01);
    const n = curves.length;
    const fillets = curves.map((A, i) => {
      const B = curves[(i + 1) % n];
      const angle = turn(A, B);
      if (Math.abs(angle) < 8) return null; // already smooth
      let r = f;
      for (let k = 0; k < 8; k++) {
        const s = solve(A, B, r, Math.sign(angle));
        if (s.err < 0.05 && s.a > A.length * 0.45 && s.b < B.length * 0.55) return { ...s, r };
        r *= 0.7;
      }
      return null;
    });
    const out = new paper.Path({ insert: false });
    for (let i = 0; i < n; i++) {
      const C = curves[i];
      const prev = fillets[(i - 1 + n) % n];
      const next = fillets[i];
      const [p0, c1, c2, p3] = between(C, prev ? C.getTimeAt(prev.b) : 0, next ? C.getTimeAt(next.a) : 1);
      if (out.isEmpty()) out.add(new paper.Segment(p0));
      out.lastSegment.handleOut = c1.subtract(p0);
      out.add(new paper.Segment(p3, c2.subtract(p3)));
      if (next) {
        const q = curves[(i + 1) % n].getPointAt(next.b);
        const through = next.c.add(p3.add(q).divide(2).subtract(next.c).normalize(next.r));
        out.arcTo(through, q);
      }
    }
    if (out.lastSegment.point.isClose(out.firstSegment.point, 0.5)) {
      out.firstSegment.handleIn = out.lastSegment.handleIn;
      out.lastSegment.remove();
    }
    out.closed = true;
    return out;
  }

  return (shape, f) =>
    shape.children ? new paper.CompoundPath({ children: shape.children.map((c) => one(c, f)), insert: false }) : one(shape, f);
}
