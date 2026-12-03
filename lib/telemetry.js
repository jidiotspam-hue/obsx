'use strict';

/**
 * Biometric Entropy & Behavioral Trajectory Evaluator
 * Evaluates physiological human tremor, kinematic jerk, and keystroke cadence.
 * Copyright (c) 2026 Alexis Grimmace - MIT License
 */

function calculateEntropy(values) {
  if (!Array.isArray(values) || values.length === 0) return 0;
  const counts = new Map();
  for (const v of values) {
    counts.set(v, (counts.get(v) || 0) + 1);
  }
  let entropy = 0;
  const len = values.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isFiniteNumeric(val) {
  return (typeof val === 'number' || (typeof val === 'string' && val.trim() !== '')) && Number.isFinite(Number(val));
}

function isPlainObject(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function isValidCoordinateSample(p) {
  return isPlainObject(p) && isFiniteNumeric(p.x) && isFiniteNumeric(p.y) && isFiniteNumeric(p.t);
}

function isValidTouchSample(touch) {
  return isValidCoordinateSample(touch) || (isPlainObject(touch) && (isFiniteNumeric(touch.f) || isFiniteNumeric(touch.r)));
}

function evaluatePointerDynamics(rawPoints) {
  // points = [{x, y, t}, ...]
  const points = Array.isArray(rawPoints)
    ? rawPoints
        .filter(isValidCoordinateSample)
        .map((p) => ({ x: Number(p.x), y: Number(p.y), t: Number(p.t) }))
    : [];
  if (points.length < 3) {
    return { valid: false, reason: 'insufficient_points', entropy: 0, isLinear: false, isInstant: false, isSyntheticJerk: false };
  }

  const angles = [];
  const velocities = [];
  const accelerations = [];
  const jerks = [];
  const dts = [];
  const dxs = [];
  const dys = [];
  let totalDist = 0;
  let nonMonotonicCount = 0;
  let zeroDtCount = 0;

  for (let i = 1; i < points.length; i++) {
    const p1 = points[i - 1];
    const p2 = points[i];
    const rawDt = p2.t - p1.t;
    if (rawDt < 0) nonMonotonicCount++;
    else if (rawDt === 0) zeroDtCount++;

    const dx = p2.x - p1.x;
    const dy = p2.y - p1.y;
    const dt = Math.max(1, rawDt);
    dts.push(dt);
    dxs.push(dx);
    dys.push(dy);

    const dist = Math.hypot(dx, dy);
    totalDist += dist;
    const vel = dist / dt;
    velocities.push(Math.round(vel * 100) / 100);

    const angle = Math.round((Math.atan2(dy, dx) * 180) / Math.PI);
    angles.push(angle);

    if (i >= 2) {
      const prevVel = velocities[i - 2];
      const accel = (vel - prevVel) / dt;
      accelerations.push(accel);

      if (i >= 3) {
        const prevAccel = accelerations[i - 3];
        const jerk = (accel - prevAccel) / dt;
        jerks.push(jerk);
      }
    }
  }

  const angleEntropy = calculateEntropy(angles);
  const velocityEntropy = calculateEntropy(velocities);

  // Perfectly linear movements (bots) have angle entropy close to 0
  const isLinear = angleEntropy < 0.5 && points.length > 5;
  // Constant speeds or instant jumps (> 50px/ms)
  const isInstant = velocities.some((v) => v > 50);

  // 3rd Derivative Kinematic Jerk Evaluation & Anti-Noise Checks
  // Human motor control exhibits natural timing jitter and coherent gross trajectory;
  // synthetic splines, fixed-interval timers, and naive random-jitter overlays fail these checks.
  let isSyntheticJerk = false;
  let jerkEntropy = 0;
  if (jerks.length >= 4) {
    const roundedJerks = jerks.map((j) => Math.round(j * 1000) / 1000);
    jerkEntropy = calculateEntropy(roundedJerks);
    // If there is movement across multiple points but jerk entropy is near zero, it's artificially generated
    if (jerkEntropy < 0.2 && points.length >= 8) {
      isSyntheticJerk = true;
    }
  }

  // Reject non-monotonic or frozen-clock synthetic trajectories
  if (nonMonotonicCount > 0 || (points.length >= 6 && zeroDtCount >= Math.floor(dts.length * 0.5))) {
    isSyntheticJerk = true;
  }

  // Detect synthetic uniform frame-interval generators (including spatial-noise-padded fixed-dt loops)
  if (dts.length >= 7) {
    const avgDt = dts.reduce((a, b) => a + b, 0) / dts.length;
    const dtVar = dts.reduce((a, b) => a + Math.pow(b - avgDt, 2), 0) / dts.length;
    if ((dtVar === 0 && angleEntropy < 1.2) || (dts.length >= 9 && dtVar < 1.5)) {
      isSyntheticJerk = true;
    }
  }

  // Detect 2D uncorrelated white-noise spoofing and constant-chord-speed lines with perpendicular jitter
  if (!isSyntheticJerk && points.length >= 12) {
    const netDx = points[points.length - 1].x - points[0].x;
    const netDy = points[points.length - 1].y - points[0].y;
    const netDisp = Math.hypot(netDx, netDy);
    const tortuosity = totalDist / Math.max(1, netDisp);
    let dxFlip = 0;
    let dyFlip = 0;
    for (let i = 1; i < dxs.length; i++) {
      if (dxs[i] * dxs[i - 1] < 0) dxFlip++;
      if (dys[i] * dys[i - 1] < 0) dyFlip++;
    }
    if (tortuosity > 2.0 && dxFlip >= 3 && dyFlip >= 3) {
      isSyntheticJerk = true;
    } else if (netDisp >= 30) {
      const ux = netDx / netDisp;
      const uy = netDy / netDisp;
      const projVels = dxs.map((dx, idx) => (dx * ux + dys[idx] * uy) / dts[idx]);
      const projAvg = projVels.reduce((a, b) => a + b, 0) / projVels.length;
      const projVar = projVels.reduce((a, b) => a + Math.pow(b - projAvg, 2), 0) / projVels.length;
      const projCv = projAvg > 0 ? Math.sqrt(projVar) / projAvg : 1;
      if (projAvg > 0.05 && projCv < 0.04) {
        isSyntheticJerk = true;
      }
    }
  }

  return {
    valid: !isLinear && !isInstant && !isSyntheticJerk,
    angleEntropy,
    velocityEntropy,
    jerkEntropy,
    isLinear,
    isInstant,
    isSyntheticJerk,
    pointCount: points.length,
  };
}

function evaluateKeystrokeCadence(rawIntervals) {
  // intervals = [dt1, dt2, ...] in ms
  const intervals = Array.isArray(rawIntervals)
    ? rawIntervals.filter((n) => isFiniteNumeric(n)).map((n) => Number(n)).filter((n) => n >= 0)
    : [];
  if (intervals.length < 2) {
    return { valid: true, variance: 1, count: intervals.length, isSyntheticCadence: false };
  }

  const avg = intervals.reduce((a, b) => a + b, 0) / intervals.length;
  const variance = intervals.reduce((a, b) => a + Math.pow(b - avg, 2), 0) / intervals.length;

  // Artificial scripts typing with sleep(50ms) or repeating fixed cadence patterns lack human entropy
  const cadenceEntropy = intervals.length >= 8
    ? calculateEntropy(intervals.map((n) => Math.round(n / 2) * 2))
    : 2;
  const isSyntheticCadence =
    (variance < 3 && intervals.length >= 4) ||
    (intervals.length >= 8 && cadenceEntropy < 1.1);

  return {
    valid: !isSyntheticCadence,
    averageMs: avg,
    variance,
    count: intervals.length,
    isSyntheticCadence,
  };
}

/**
 * Mobile Touch & Biometric Pressure Dynamics Evaluator
 * Verifies biological finger contact mechanics (pressure ramp and contact area micro-expansion).
 */
function evaluateTouchDynamics(rawTouches) {
  const touches = Array.isArray(rawTouches) ? rawTouches.filter(isValidTouchSample) : [];
  if (touches.length < 3) {
    return { valid: true, count: touches.length, touchCount: touches.length, isSyntheticTouch: false };
  }

  const forces = [];
  const radii = [];
  for (const touch of touches) {
    if (isFiniteNumeric(touch.f)) forces.push(Number(touch.f));
    if (isFiniteNumeric(touch.r)) radii.push(Number(touch.r));
  }

  // Check pressure and contact-radius variance
  let isSyntheticTouch = false;
  let forceVariance = 0;
  if (forces.length >= 4) {
    const avgForce = forces.reduce((a, b) => a + b, 0) / forces.length;
    forceVariance = forces.reduce((a, b) => a + Math.pow(b - avgForce, 2), 0) / forces.length;
    // Scripted touch synthesis (force locked at 1.0 or constant)
    if (forceVariance === 0 && forces.length >= 5) {
      isSyntheticTouch = true;
    }
  }
  if (!isSyntheticTouch && radii.length >= 5) {
    const avgRadius = radii.reduce((a, b) => a + b, 0) / radii.length;
    const radiusVariance = radii.reduce((a, b) => a + Math.pow(b - avgRadius, 2), 0) / radii.length;
    if (radiusVariance === 0 && (forces.length < 4 || forceVariance === 0)) {
      isSyntheticTouch = true;
    }
  }

  return {
    valid: !isSyntheticTouch,
    isSyntheticTouch,
    touchCount: touches.length,
  };
}

/**
 * Ephemeral GPU Renderer & Hardware Acceleration Validator
 * Detects headless software rasterizers (SwiftShader, llvmpipe) claiming to be real client hardware.
 */
function evaluateGpuRenderer(rendererString, userAgent = '') {
  if (!rendererString || typeof rendererString !== 'string') {
    return { isSoftwareRasterizer: false };
  }

  const isSoftware = /SwiftShader|llvmpipe|Mesa OffScreen|Software Rasterizer|Microsoft Basic Render Driver|VirtualBox|VMware SVGA|sw_rasterizer/i.test(rendererString);
  const isDesktopOrMobile = /Macintosh|iPhone|iPad|Android|Windows NT/i.test(userAgent);

  return {
    renderer: rendererString,
    isSoftwareRasterizer: isSoftware && isDesktopOrMobile,
  };
}

module.exports = {
  calculateEntropy,
  isFiniteNumeric,
  isValidCoordinateSample,
  isValidTouchSample,
  evaluatePointerDynamics,
  evaluateKeystrokeCadence,
  evaluateTouchDynamics,
  evaluateGpuRenderer,
};
